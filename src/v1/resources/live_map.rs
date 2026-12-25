//! Authenticated flat maps with an immutable resource base and bucketed trie delta.
//! Updates copy only the changed trie path; checkpoint merges only changed keys.
use super::{
    ArchiveBuilder, ArchiveReader, EntryKind, ExtentAccumulator, Feature, FileContents, Limits,
    Profile,
};
use crate::v1::{
    Error, ObjectRef, ObjectStore, Result,
    cbor::{self, Value as V},
    cbor_view, resources,
};
use std::collections::{BTreeMap, btree_map};
use std::iter::Peekable;
use std::sync::{Arc, Mutex, PoisonError};
#[doc(hidden)]
pub mod bucket;
mod value;
use bucket::BucketTrie;
#[doc(hidden)]
pub use value::Value;
/// Stable live-map snapshot profile and required capability.
pub const PROFILE: &str = "sac.live-map.v1";
/// Identifier of the capability that a snapshot with a live map declares.
pub const CAPABILITY: &str = "sac.live-map";
const LEGACY_PROFILE: &str = "org.sac.experimental.bucket-dual-map";
/// Largest key.
pub const MAX_KEY: usize = 4096;
/// Largest value.
pub const MAX_VALUE: usize = crate::v1::MAX_CHUNK_SIZE - 8;
const MAX_ENTRIES: u64 = 1_000_000;
/// Every reader of the trie visits at most this many entries.
const MAX_DELTA_ENTRIES: u64 = 1_000_000;
const MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Memory for edits that no trie page holds yet. When it is full they are merged
/// together, so an edit costs a share of a page instead of its whole path.
const WAITING_BYTES: usize = 8 * 1024 * 1024;
/// What an edit takes besides its key and its value.
const EDIT_OVERHEAD: usize = 128;
/// Configurable logical retention bounds for [`LiveMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveMapOptions {
    /// Maximum retained entries across base and delta layers (default 1,000,000).
    pub max_entries: u64,
    /// Maximum retained logical key+value bytes across base and delta layers (default 512 MiB).
    pub max_bytes: u64,
}
impl Default for LiveMapOptions {
    fn default() -> Self {
        Self {
            max_entries: MAX_ENTRIES,
            max_bytes: MAX_BYTES,
        }
    }
}
impl LiveMapOptions {
    fn resource_limits(self) -> Limits {
        Limits {
            max_entries: self.max_entries,
            max_logical_bytes: self.max_bytes,
            max_file_bytes: MAX_VALUE as u64,
            ..Limits::default()
        }
    }
    fn intersect_limits(self, limits: &Limits) -> Limits {
        Limits {
            max_entries: self.max_entries.min(limits.max_entries),
            max_logical_bytes: self.max_bytes.min(limits.max_logical_bytes),
            max_file_bytes: (MAX_VALUE as u64).min(limits.max_file_bytes),
            ..limits.clone()
        }
    }
    fn check(self, entries: u64, bytes: u64) -> Result<()> {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Err(Error::Limit("live map options"));
        }
        if entries > self.max_entries || bytes > self.max_bytes {
            return Err(Error::Limit("live map retained layers"));
        }
        Ok(())
    }
}
#[cfg(test)]
fn resource_limits() -> Limits {
    LiveMapOptions::default().resource_limits()
}
// Admit the entire owned outer surface, including the exact required capability.
// Generic resource readers must reject the live view instead of reporting an empty map.
fn admit_snapshot<S: ObjectStore + ?Sized>(
    store: &S,
    snapshot: ObjectRef,
    profile: &str,
    required: bool,
) -> Result<ObjectRef> {
    let object = store.get_verified_shared(snapshot)?;
    crate::v1::validate_core_object(&object)?;
    if object.kind != 2 || object.version != 1 || object.children.len() != 2 {
        return Err(bad("snapshot kind/children"));
    }
    let [directory_index, profiles, features] = cbor_view::view(&object.bytes)?.fields()?;
    let mut profiles = profiles.array()?;
    if profiles.len() != 1 {
        return Err(bad("sole profile required"));
    }
    let [id, version, index] = profiles.next().ok_or_else(|| bad("profile"))??.fields()?;
    if id.text()? != profile
        || version.uint()? != 1
        || directory_index.uint()? != 0
        || index.uint()? != 1
    {
        return Err(bad("profile declaration"));
    }
    let expected_features = if required {
        V::Array(vec![V::Array(vec![
            V::Null,
            V::text(CAPABILITY),
            V::Uint(1),
            V::Bool(true),
        ])])
    } else {
        V::Array(vec![])
    };
    if features.encoded() != cbor::encode(&expected_features) {
        return Err(Error::Unsupported("live map capabilities".into()));
    }
    let directory = store.get_verified_shared(object.children[0])?;
    if directory.kind != 3
        || directory.version != 1
        || !directory.children.is_empty()
        || cbor_view::view(&directory.bytes)?.array()?.len() != 0
    {
        return Err(bad("outer directory must be empty"));
    }
    Ok(object.children[1])
}
fn admit_bucket_snapshot<S: ObjectStore + ?Sized>(
    store: &S,
    snapshot: ObjectRef,
    profile: &str,
) -> Result<ObjectRef> {
    admit_snapshot(store, snapshot, profile, false)
}
struct FlatInfo {
    entries: u64,
    bytes: u64,
}
fn admit_flat<S: ObjectStore + ?Sized>(
    store: &S,
    root: ObjectRef,
    options: LiveMapOptions,
) -> Result<FlatInfo> {
    admit_flat_with_limits(store, root, options, &options.resource_limits())
}
fn admit_flat_with_limits<S: ObjectStore + ?Sized>(
    store: &S,
    root: ObjectRef,
    options: LiveMapOptions,
    limits: &Limits,
) -> Result<FlatInfo> {
    let effective = options.intersect_limits(limits);
    let reader = ArchiveReader::open(store, root, effective.clone())?;
    let mut budget = resources::Budget::new(effective);
    let object = budget.get(store, root)?;
    let [_, profiles, features] = cbor_view::view(&object.bytes)?.fields()?;
    if profiles.array()?.len() != 0 || features.array()?.len() != 0 {
        return Err(bad("layer must be a plain resource snapshot"));
    }
    let report = reader.verify()?;
    let mut retained = 0u64;
    reader.visit_entries(&mut |entry| {
        if entry.kind != EntryKind::File
            || entry.path.len() != 1
            || entry.metadata != V::Map(vec![])
            || !key_valid(&entry.path[0])
            || entry.length > MAX_VALUE as u64
        {
            return Err(bad(
                "layers must contain bounded flat files without metadata",
            ));
        }
        retained = retained
            .checked_add(entry.length + entry.path[0].len() as u64)
            .ok_or(Error::Limit("live map layer bytes"))?;
        if retained > options.max_bytes || retained > limits.max_logical_bytes {
            return Err(Error::Limit("live map layer bytes"));
        }
        Ok(())
    })?;
    Ok(FlatInfo {
        entries: report.files,
        bytes: retained,
    })
}
fn flat_values<S: ObjectStore + ?Sized>(
    store: &S,
    root: ObjectRef,
    options: LiveMapOptions,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    admit_flat(store, root, options)?;
    let reader = ArchiveReader::open(store, root, options.resource_limits())?;
    let mut values = BTreeMap::new();
    reader.visit_entries(&mut |entry| {
        let value = reader
            .read_file_bounded(&entry.path, MAX_VALUE)?
            .ok_or_else(|| bad("layer file"))?
            .1;
        values.insert(entry.path[0].clone(), value);
        Ok(())
    })?;
    Ok(values)
}

fn bad(message: &str) -> Error {
    Error::Corrupt(format!("live map: {message}"))
}
fn key_valid(key: &[u8]) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY
        && key != b"."
        && key != b".."
        && !key.contains(&0)
        && !key.contains(&b'/')
}
type Waiting = BTreeMap<Vec<u8>, Value>;

/// The changes on top of a base: a trie, and above it edits that are not in it.
#[derive(Clone, Default)]
struct Delta {
    trie: BucketTrie,
    waiting: Arc<Waiting>,
    /// Memory of the waiting edits.
    bytes: usize,
}
impl Delta {
    /// The length of a changed value, and whether it is a deletion.
    fn length<S: ObjectStore + ?Sized>(
        &self,
        store: &S,
        key: &[u8],
    ) -> Result<Option<(usize, bool)>> {
        match self.waiting.get(key) {
            Some(value) => Ok(Some((value.len(), value.is_tombstone()))),
            None => self.trie.entry_length(store, key),
        }
    }
    fn insert(&mut self, key: &[u8], value: Value) {
        let size = |value: &Value| match value {
            Value::Inline(bytes) => bytes.len(),
            _ => 0,
        };
        self.bytes += key.len() + size(&value) + EDIT_OVERHEAD;
        // Only a clone of the map or a reader still shares the edits.
        if let Some(old) = Arc::make_mut(&mut self.waiting).insert(key.to_vec(), value) {
            self.bytes -= key.len() + size(&old) + EDIT_OVERHEAD;
        }
    }
    /// Merge the waiting edits into the trie. They keep waiting if that fails.
    fn settle<S: ObjectStore + ?Sized>(&mut self, store: &mut S) -> Result<&BucketTrie> {
        if !self.waiting.is_empty() {
            let edits = self
                .waiting
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            self.trie.apply(store, edits)?;
            self.waiting = Arc::default();
            self.bytes = 0;
        }
        Ok(&self.trie)
    }
    /// All changes, with the references of large values resolved.
    fn entries<S: ObjectStore + ?Sized>(&self, store: &S) -> Result<Waiting> {
        let mut entries = self.trie.verified_entries(store)?;
        for (key, value) in self.waiting.iter() {
            let value = bucket::resolve(store, value.clone())?;
            value.validate(store)?;
            entries.insert(key.clone(), value);
        }
        Ok(entries)
    }
}

/// A retained, authenticated map editor. Keep this handle across edits to avoid
/// repeating full admission. Keys are flat resource names; values are bytes.
/// Limits charge both base and delta, including shadowed base values and
/// tombstones. Checkpoint merges updates and deletions into the base layer.
///
/// Edits wait in memory, up to 8 MiB of them, and a snapshot, a publication or a
/// full buffer writes them together. Values above 128 bytes are written at once.
/// Nothing is durable until a publication returns.
pub struct LiveMap {
    base: ObjectRef,
    // Taking a snapshot moves the waiting edits into the trie. That does not
    // change what the map holds, so it needs no exclusive access.
    delta: Mutex<Delta>,
    delta_entries: u64,
    base_entries: u64,
    base_bytes: u64,
    delta_bytes: u64,
    options: LiveMapOptions,
}
impl Clone for LiveMap {
    fn clone(&self) -> Self {
        Self {
            delta: Mutex::new(self.delta().clone()),
            ..*self
        }
    }
}
/// A read handle for one immutable map view. Construction does not preload keys.
pub struct LiveMapReader<'a, S: ObjectStore + ?Sized> {
    store: &'a S,
    base: ArchiveReader<'a, S>,
    delta: BucketTrie,
    waiting: Arc<Waiting>,
}
/// The changes of a delta in key order, each key once.
struct Changes<'a, S: ObjectStore + ?Sized> {
    store: &'a S,
    trie: bucket::DeltaCursor<'a, S>,
    next: Option<(Vec<u8>, Value)>,
    waiting: Peekable<btree_map::Iter<'a, Vec<u8>, Value>>,
}
impl<S: ObjectStore + ?Sized> Changes<'_, S> {
    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Value)>> {
        if self.next.is_none() {
            self.next = self.trie.next_entry()?;
        }
        if let Some((key, _)) = self.waiting.peek() {
            let order = self
                .next
                .as_ref()
                .map_or(std::cmp::Ordering::Less, |(stored, _)| (*key).cmp(stored));
            if order.is_eq() {
                self.next = None;
            }
            if order.is_le()
                && let Some((key, value)) = self.waiting.next()
            {
                let value = bucket::resolve(self.store, value.clone())?;
                return Ok(Some((key.clone(), value)));
            }
        }
        Ok(self.next.take())
    }
}
impl<S: ObjectStore + ?Sized> LiveMapReader<'_, S> {
    fn changes(&self) -> Changes<'_, S> {
        Changes {
            store: self.store,
            trie: self.delta.cursor(self.store),
            next: None,
            waiting: self.waiting.iter().peekable(),
        }
    }
    /// The value of a key.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if !key_valid(key) {
            return Err(bad("resource key"));
        }
        if let Some(value) = self.waiting.get(key) {
            if value.is_tombstone() {
                return Ok(None);
            }
            return bucket::resolve(self.store, value.clone())?
                .read(self.store)
                .map(Some);
        }
        if let Some(entry) = self.delta.get_entry(self.store, key)? {
            return Ok(entry);
        }
        self.base
            .read_file_bounded(&[key.to_vec()], MAX_VALUE)
            .map(|v| v.map(|(_, bytes)| bytes))
    }

    /// Stream every live `(key, value_byte_length)` in ascending key order
    /// without materializing the map or reading large external values.
    pub fn visit_keys(&self, visit: &mut impl FnMut(&[u8], u64) -> Result<()>) -> Result<()> {
        let mut cursor = self.changes();
        let mut pending = cursor.next_entry()?;
        self.base.visit_entries(&mut |entry| {
            let base_key = &entry.path[0];
            while let Some((delta_key, _)) = &pending {
                match delta_key.as_slice().cmp(base_key.as_slice()) {
                    std::cmp::Ordering::Less => {
                        let (k, v) = pending.take().unwrap();
                        pending = cursor.next_entry()?;
                        if !v.is_tombstone() {
                            visit(&k, v.len() as u64)?;
                        }
                    }
                    std::cmp::Ordering::Equal => {
                        let (k, v) = pending.take().unwrap();
                        pending = cursor.next_entry()?;
                        if !v.is_tombstone() {
                            visit(&k, v.len() as u64)?;
                        }
                        return Ok(());
                    }
                    std::cmp::Ordering::Greater => break,
                }
            }
            visit(base_key, entry.length)
        })?;
        while let Some((k, v)) = pending {
            pending = cursor.next_entry()?;
            if !v.is_tombstone() {
                visit(&k, v.len() as u64)?;
            }
        }
        Ok(())
    }

    /// Stream every live `(key, value)` in ascending key order without
    /// materializing the full map in memory.
    pub fn visit_entries(&self, visit: &mut impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let mut cursor = self.changes();
        let mut pending = cursor.next_entry()?;
        self.base.visit_entries(&mut |entry| {
            let base_key = &entry.path[0];
            while let Some((delta_key, _)) = &pending {
                match delta_key.as_slice().cmp(base_key.as_slice()) {
                    std::cmp::Ordering::Less => {
                        let (k, v) = pending.take().unwrap();
                        pending = cursor.next_entry()?;
                        if !v.is_tombstone() {
                            let bytes = v.read(self.store)?;
                            visit(&k, &bytes)?;
                        }
                    }
                    std::cmp::Ordering::Equal => {
                        let (k, v) = pending.take().unwrap();
                        pending = cursor.next_entry()?;
                        if !v.is_tombstone() {
                            let bytes = v.read(self.store)?;
                            visit(&k, &bytes)?;
                        }
                        return Ok(());
                    }
                    std::cmp::Ordering::Greater => break,
                }
            }
            let bytes = self
                .base
                .read_file_bounded(&entry.path, MAX_VALUE)?
                .ok_or_else(|| bad("layer file"))?
                .1;
            visit(base_key, &bytes)
        })?;
        while let Some((k, v)) = pending {
            pending = cursor.next_entry()?;
            if !v.is_tombstone() {
                let bytes = v.read(self.store)?;
                visit(&k, &bytes)?;
            }
        }
        Ok(())
    }

    /// Count live keys without reading large external values.
    pub fn len(&self) -> Result<u64> {
        let mut count = 0u64;
        self.visit_keys(&mut |_, _| {
            count += 1;
            Ok(())
        })?;
        Ok(count)
    }

    /// Whether the logical map currently contains no live keys.
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
}
impl LiveMap {
    /// An empty map with default limits.
    pub fn new<S: ObjectStore + ?Sized>(store: &mut S) -> Result<Self> {
        Self::with_options(store, LiveMapOptions::default())
    }
    /// An empty map with caller-selected logical limits.
    pub fn with_options<S: ObjectStore + ?Sized>(
        store: &mut S,
        options: LiveMapOptions,
    ) -> Result<Self> {
        options.check(0, 0)?;
        let base = ArchiveBuilder::new(store).finish()?;
        Self::from_base_with_options(store, base, options)
    }
    /// Import an ordinary flat resource snapshot, fully authenticating its contents.
    pub fn from_base<S: ObjectStore + ?Sized>(store: &S, base: ObjectRef) -> Result<Self> {
        Self::from_base_with_options(store, base, LiveMapOptions::default())
    }
    /// Import an ordinary flat resource snapshot with caller-selected limits.
    pub fn from_base_with_options<S: ObjectStore + ?Sized>(
        store: &S,
        base: ObjectRef,
        options: LiveMapOptions,
    ) -> Result<Self> {
        let info = admit_flat(store, base, options)?;
        options.check(info.entries, info.bytes)?;
        Ok(Self {
            base,
            delta: Mutex::default(),
            delta_entries: 0,
            base_entries: info.entries,
            base_bytes: info.bytes,
            delta_bytes: 0,
            options,
        })
    }
    /// Authenticate and admit a live snapshot, an ordinary flat snapshot, or the
    /// previously qualified experimental bucket-dual snapshot. Unknown surfaces fail.
    pub fn open<S: ObjectStore + ?Sized>(store: &S, snapshot: ObjectRef) -> Result<Self> {
        Self::open_with_options(store, snapshot, LiveMapOptions::default())
    }
    /// Like [`Self::open`], applying caller-selected logical retention limits.
    pub fn open_with_options<S: ObjectStore + ?Sized>(
        store: &S,
        snapshot: ObjectRef,
        options: LiveMapOptions,
    ) -> Result<Self> {
        let object = store.get_verified_shared(snapshot)?;
        if object.kind != 2 || object.version != 1 {
            return Err(bad("snapshot kind"));
        }
        let [_, profiles, _] = cbor_view::view(&object.bytes)?.fields()?;
        let mut declarations = profiles.array()?;
        if declarations.len() == 0 {
            return Self::from_base_with_options(store, snapshot, options);
        }
        let [id, _, _] = declarations
            .next()
            .ok_or_else(|| bad("profile"))??
            .fields()?;
        let profile = id.text()?;
        if profile != PROFILE && profile != LEGACY_PROFILE {
            return Err(Error::Unsupported("live map profile".into()));
        }
        let root = store.get_verified_shared(admit_snapshot(
            store,
            snapshot,
            profile,
            profile == PROFILE,
        )?)?;
        if root.kind != 8 || root.version != 1 || root.children.len() != 2 {
            return Err(bad("root kind/children"));
        }
        let [namespace, typ, version, payload] = cbor_view::view(&root.bytes)?.fields()?;
        let [base_index, delta_index] = cbor_view::view(payload.bytes()?)?.fields()?;
        if namespace.text()? != profile
            || typ.text()? != "root"
            || version.uint()? != 1
            || base_index.uint()? != 0
            || delta_index.uint()? != 1
        {
            return Err(bad("root fields"));
        }
        let mut map = Self::from_base_with_options(store, root.children[0], options)?;
        let trie = BucketTrie::from_profile_root(store, root.children[1])?;
        for (key, value) in trie.verified_entries(store)? {
            if !key_valid(&key) {
                return Err(bad("delta key"));
            }
            map.delta_bytes = map
                .delta_bytes
                .checked_add((key.len() + value.len()) as u64)
                .ok_or(Error::Limit("live map bytes"))?;
        }
        map.delta_entries = trie.len();
        map.delta = Mutex::new(Delta {
            trie,
            ..Delta::default()
        });
        options.check(
            map.base_entries + map.delta_entries,
            map.base_bytes + map.delta_bytes,
        )?;
        Ok(map)
    }
    /// Entries stored in the immutable base layer before delta overlay edits.
    pub fn base_len(&self) -> u64 {
        self.base_entries
    }
    /// Changes (updates and tombstones) not yet merged into the base map.
    pub fn overlay_len(&self) -> u64 {
        self.delta_entries
    }
    fn delta(&self) -> std::sync::MutexGuard<'_, Delta> {
        // Every change of it is complete or did not happen.
        self.delta.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Active retention limits for this map.
    pub fn options(&self) -> LiveMapOptions {
        self.options
    }
    /// Set a value. An error leaves the map as it was.
    pub fn set<S: ObjectStore + ?Sized>(
        &mut self,
        store: &mut S,
        key: &[u8],
        value: &[u8],
    ) -> Result<()> {
        if !key_valid(key) {
            return Err(bad("resource key"));
        }
        if value.len() > MAX_VALUE {
            return Err(Error::Limit("bucket key/value"));
        }
        let previous = self.delta().length(store, key)?;
        self.edit(store, key, previous, value.len(), |store| {
            bucket::store_value(store, value)
        })
    }
    /// Delete a key from the logical map by recording a tombstone in the delta
    /// layer. Returns `true` if the key existed, or `false` if it was already
    /// absent (leaving the delta untouched).
    pub fn remove<S: ObjectStore + ?Sized>(&mut self, store: &mut S, key: &[u8]) -> Result<bool> {
        if !key_valid(key) {
            return Err(bad("resource key"));
        }
        let previous = self.delta().length(store, key)?;
        match previous {
            Some((_, true)) => return Ok(false),
            Some((_, false)) => {}
            None => {
                let base_reader =
                    ArchiveReader::open(store, self.base, self.options.resource_limits())?;
                if base_reader.lookup_shared(&[key.to_vec()])?.is_none() {
                    return Ok(false);
                }
            }
        }
        self.edit(store, key, previous, 0, |_| Ok(Value::Tombstone))?;
        Ok(true)
    }
    fn edit<S: ObjectStore + ?Sized>(
        &mut self,
        store: &mut S,
        key: &[u8],
        previous: Option<(usize, bool)>,
        length: usize,
        value: impl FnOnce(&mut S) -> Result<Value>,
    ) -> Result<()> {
        // A changed key is charged once, and each value while it is current.
        let charged = previous.map_or(0, |(length, _)| length as u64);
        let added = length as u64 + previous.map_or(key.len() as u64, |_| 0);
        let delta_bytes = self
            .delta_bytes
            .checked_sub(charged)
            .and_then(|bytes| bytes.checked_add(added))
            .ok_or(Error::Limit("live map bytes"))?;
        let delta_entries = self.delta_entries + u64::from(previous.is_none());
        self.options.check(
            self.base_entries + delta_entries,
            self.base_bytes + delta_bytes,
        )?;
        if delta_entries > MAX_DELTA_ENTRIES {
            return Err(Error::Limit("bucket entries"));
        }
        let value = value(store)?;
        let delta = self.delta.get_mut().unwrap_or_else(PoisonError::into_inner);
        if delta.bytes >= WAITING_BYTES {
            delta.settle(store)?;
        }
        delta.insert(key, value);
        self.delta_entries = delta_entries;
        self.delta_bytes = delta_bytes;
        Ok(())
    }
    /// Read the map from a store that holds its objects.
    pub fn reader<'a, S: ObjectStore + ?Sized>(
        &self,
        store: &'a S,
    ) -> Result<LiveMapReader<'a, S>> {
        let delta = self.delta();
        Ok(LiveMapReader {
            store,
            base: ArchiveReader::open(store, self.base, self.options.resource_limits())?,
            delta: delta.trie.clone(),
            waiting: delta.waiting.clone(),
        })
    }
    /// Append an authenticated map snapshot. This alone does not publish durably.
    pub fn snapshot<S: ObjectStore + ?Sized>(&self, store: &mut S) -> Result<ObjectRef> {
        let delta = self.delta().settle(store)?.profile_root(store)?;
        let root = store.put(
            8,
            1,
            &cbor::encode(&V::Array(vec![
                V::text(PROFILE),
                V::text("root"),
                V::Uint(1),
                V::Bytes(cbor::encode(&V::Array(vec![V::Uint(0), V::Uint(1)]))),
            ])),
            &[self.base, delta],
        )?;
        let directory = ArchiveBuilder::new(store).finish_directory()?;
        resources::snapshot(
            store,
            directory,
            vec![Profile {
                id: PROFILE.into(),
                version: 1,
                root,
            }],
            vec![Feature {
                scope: None,
                id: CAPABILITY.into(),
                version: 1,
                required: true,
            }],
        )
    }
    /// Durably publish through the native store's normal chunk and root-slot barriers.
    #[cfg(feature = "native")]
    pub fn publish(
        &self,
        store: &mut crate::v1::native::NativeStore,
    ) -> Result<crate::v1::Publication> {
        let snapshot = self.snapshot(store)?;
        store.publish(snapshot)
    }
    /// Materialize and verify the complete logical view (bounded by retained limits).
    pub fn verify<S: ObjectStore + ?Sized>(&self, store: &S) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut output = flat_values(store, self.base, self.options)?;
        for (key, value) in self.delta().entries(store)? {
            if value.is_tombstone() {
                output.remove(&key);
            } else {
                output.insert(key, value.read(store)?);
            }
        }
        Ok(output)
    }
    /// Fold only changed keys (and tombstones) into the immutable base. Large
    /// delta byte objects become shared extent descriptors; untouched base pages
    /// and payloads retain their exact references. Commit the pair of roots only
    /// after all batches and the replacement snapshot have been written successfully.
    pub fn checkpoint<S: ObjectStore + ?Sized>(&mut self, store: &mut S) -> Result<ObjectRef> {
        if self.delta_entries == 0 {
            return Ok(self.base);
        }
        // Edits that still wait go into the base without passing the trie.
        let edits = self.delta().entries(store)?;
        let reader = ArchiveReader::open(store, self.base, self.options.resource_limits())?;
        let directory = reader.directory_root();
        let (mut next_entries, mut next_bytes) = (self.base_entries, self.base_bytes);
        let mut changes = Vec::with_capacity(edits.len());
        for (key, value) in edits {
            if !key_valid(&key) {
                return Err(bad("overlay resource key"));
            }
            let existing = reader.lookup_shared(std::slice::from_ref(&key))?;
            if value.is_tombstone() {
                if let Some(previous) = existing {
                    let prev_len = previous
                        .file_length()
                        .ok_or_else(|| bad("base file role"))?;
                    next_entries = next_entries
                        .checked_sub(1)
                        .ok_or_else(|| bad("base accounting"))?;
                    next_bytes = next_bytes
                        .checked_sub(key.len() as u64 + prev_len)
                        .ok_or_else(|| bad("base accounting"))?;
                    changes.push((vec![key], None));
                }
            } else {
                if let Some(previous) = existing {
                    next_bytes = next_bytes
                        .checked_sub(
                            previous
                                .file_length()
                                .ok_or_else(|| bad("base file role"))?,
                        )
                        .ok_or_else(|| bad("base accounting"))?;
                } else {
                    next_entries += 1;
                    next_bytes += key.len() as u64;
                }
                next_bytes = next_bytes
                    .checked_add(value.len() as u64)
                    .ok_or(Error::Limit("dual merge bytes"))?;
                changes.push((vec![key], Some(value)));
            }
        }
        if next_entries > self.options.max_entries || next_bytes > self.options.max_bytes {
            return Err(Error::Limit("dual merge memory"));
        }
        drop(reader);
        let mut root = directory;
        let rl = self.options.resource_limits();
        let metadata = V::Map(vec![]);
        // Each touched page of the base is written once for a batch, whether its
        // files change or go.
        for batch in changes.chunks(512) {
            let mut prepared = Vec::with_capacity(batch.len());
            for (path, value) in batch {
                let contents = match value {
                    None | Some(Value::Tombstone) => None,
                    Some(Value::Inline(bytes)) => Some(FileContents::Inline(bytes)),
                    Some(Value::Blob { length, reference }) => {
                        let mut extents = ExtentAccumulator::new();
                        extents.push(store, *length as u64, Some(*reference))?;
                        Some(FileContents::Extents {
                            length: *length as u64,
                            root: extents.finish(store)?.ok_or_else(|| bad("empty extent"))?,
                        })
                    }
                };
                prepared.push((path, contents.map(|contents| (contents, &metadata))));
            }
            let mut builder = ArchiveBuilder::from_directory(store, root, rl.clone());
            builder.apply_file_batch(prepared.into_iter())?;
            root = builder.finish_directory()?;
        }
        let next = resources::snapshot(store, root, vec![], vec![])?;
        self.delta_bytes = 0;
        self.base = next;
        self.delta = Mutex::default();
        self.delta_entries = 0;
        self.base_entries = next_entries;
        self.base_bytes = next_bytes;
        Ok(next)
    }
}

/// Semantic validator for `sac.live-map.v1`.
pub struct LiveMapValidator;

impl<S: ObjectStore + ?Sized> crate::v1::profiles::ProfileValidator<S> for LiveMapValidator {
    fn id(&self) -> &str {
        PROFILE
    }
    fn version(&self) -> u32 {
        1
    }
    fn supports_core_feature(&self, feature: &Feature) -> bool {
        feature.scope.is_none() && feature.id == CAPABILITY && feature.version == 1
    }
    fn validate(
        &self,
        store: &S,
        snapshot: &crate::v1::profiles::SnapshotProfiles,
        root: &crate::v1::profiles::ProfileRoot,
        limits: &Limits,
    ) -> Result<()> {
        let options = LiveMapOptions {
            max_entries: MAX_ENTRIES.min(limits.max_entries),
            max_bytes: MAX_BYTES.min(limits.max_logical_bytes),
        };
        let mut budget = resources::Budget::new(options.intersect_limits(limits));
        // Enforce the strict outer snapshot invariants (`sac.live-map` required
        // capability, empty outer directory, sole profile).
        let outer = admit_snapshot(store, snapshot.snapshot(), PROFILE, true)?;
        if snapshot
            .profile(PROFILE)
            .is_none_or(|p| p.root.hash != outer.hash)
        {
            return Err(bad("profile root mismatch"));
        }
        if root.children().len() != 2 {
            return Err(bad("root kind/children"));
        }
        let [base_index, delta_index] = cbor_view::view(root.payload())?.fields()?;
        if base_index.uint()? != 0 || delta_index.uint()? != 1 {
            return Err(bad("root fields"));
        }
        let base_info = admit_flat_with_limits(store, root.children()[0], options, limits)?;
        budget.edge()?;
        let _ = budget.get(store, root.children()[1])?;
        let delta = BucketTrie::from_profile_root(store, root.children()[1])?;
        let (delta_entries, delta_bytes) = delta.validate_with_budget(store, &mut budget)?;
        let total_entries = base_info
            .entries
            .checked_add(delta_entries)
            .ok_or(Error::Limit("live map entries"))?;
        let total_bytes = base_info
            .bytes
            .checked_add(delta_bytes)
            .ok_or(Error::Limit("live map bytes"))?;
        options.check(total_entries, total_bytes)?;
        if total_entries > limits.max_entries || total_bytes > limits.max_logical_bytes {
            return Err(Error::Limit("live map retained layers"));
        }
        budget.time()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn random(state: &mut u64, limit: u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*state >> 33) % limit
    }

    #[test]
    fn a_trie_does_not_depend_on_how_its_edits_were_grouped() {
        // Few distinct bytes give long shared prefixes, keys that are prefixes
        // of others, and branches with a value of their own.
        for (seed, letters, longest) in [(1, 2, 24), (2, 3, 9), (3, 200, 3), (4, 1, 60)] {
            let mut state = seed;
            let mut single = crate::v1::MemoryStore::sealed();
            let mut grouped = crate::v1::MemoryStore::sealed();
            let (mut one, mut many) = (BucketTrie::default(), BucketTrie::default());
            let mut model = BTreeMap::new();
            for group in [1, 2, 17, 40, 300, 700, 5] {
                let mut edits = BTreeMap::new();
                for _ in 0..group {
                    let length = 1 + random(&mut state, longest);
                    let key: Vec<u8> = (0..length)
                        .map(|_| b'0' + random(&mut state, letters) as u8)
                        .collect();
                    let value = vec![state as u8; random(&mut state, 100) as usize];
                    one.set(&mut single, &key, &value).unwrap();
                    edits.insert(key, value);
                }
                let batch = edits
                    .iter()
                    .map(|(key, value)| (key.clone(), Value::Inline(value.clone())))
                    .collect();
                many.apply(&mut grouped, batch).unwrap();
                model.extend(edits);
                assert_eq!(one.len(), model.len() as u64);
                assert_eq!(many.len(), one.len());
                assert_eq!(
                    many.profile_root(&mut grouped).unwrap().hash,
                    one.profile_root(&mut single).unwrap().hash
                );
            }
            assert_eq!(many.verify(&grouped).unwrap(), model);
        }
    }

    #[test]
    fn keys_that_nest_as_deep_as_they_can_need_no_deep_stack() {
        let worker = std::thread::Builder::new().stack_size(256 * 1024);
        let work = worker.spawn(|| {
            let mut store = crate::v1::MemoryStore::sealed();
            let edits: Vec<_> = (1..=MAX_KEY)
                .map(|length| (vec![b'a'; length], Value::Inline(vec![1])))
                .collect();
            let mut trie = BucketTrie::default();
            trie.apply(&mut store, edits).unwrap();
            assert_eq!(trie.len(), MAX_KEY as u64);
            // Edits at both ends of the longest path.
            trie.set(&mut store, b"a", b"first").unwrap();
            trie.set(&mut store, &[b'a'; MAX_KEY], b"last").unwrap();
            assert_eq!(trie.len(), MAX_KEY as u64);
            assert_eq!(trie.get(&store, b"a").unwrap().unwrap(), b"first");
            let last = trie.get(&store, &[b'a'; MAX_KEY]).unwrap();
            assert_eq!(last.unwrap(), b"last");
        });
        work.unwrap().join().unwrap();
    }

    #[test]
    fn waiting_edits_agree_with_a_map_through_every_operation() {
        for seed in 1..4 {
            let mut state = seed;
            let mut store = crate::v1::MemoryStore::sealed();
            let mut map = LiveMap::new(&mut store).unwrap();
            let mut model = BTreeMap::new();
            for step in 0..400u64 {
                let key = format!("k{}", random(&mut state, 60)).into_bytes();
                match random(&mut state, 12) {
                    0..6 => {
                        let length = [0, 5, 128, 129, 50_000][random(&mut state, 5) as usize];
                        let value = vec![step as u8; length];
                        map.set(&mut store, &key, &value).unwrap();
                        model.insert(key, value);
                    }
                    6..9 => {
                        let existed = map.remove(&mut store, &key).unwrap();
                        assert_eq!(existed, model.remove(&key).is_some());
                    }
                    9 => {
                        let snapshot = map.snapshot(&mut store).unwrap();
                        assert_eq!(snapshot, map.snapshot(&mut store).unwrap());
                        let reopened = LiveMap::open(&store, snapshot).unwrap();
                        assert_eq!(reopened.delta_bytes, map.delta_bytes);
                        assert_eq!(reopened.overlay_len(), map.overlay_len());
                        map = reopened;
                    }
                    10 => drop(map.checkpoint(&mut store).unwrap()),
                    _ => map = map.clone(),
                }
                let reader = map.reader(&store).unwrap();
                let key = format!("k{}", random(&mut state, 60)).into_bytes();
                assert_eq!(reader.get(&key).unwrap(), model.get(&key).cloned());
                if step % 8 == 0 {
                    let mut entries = BTreeMap::new();
                    let mut last = Vec::new();
                    reader
                        .visit_entries(&mut |key, value| {
                            assert!(last.as_slice() < key);
                            last = key.to_vec();
                            entries.insert(key.to_vec(), value.to_vec());
                            Ok(())
                        })
                        .unwrap();
                    assert!(entries == model, "seed {seed}, step {step}");
                    assert!(map.verify(&store).unwrap() == model);
                    assert_eq!(reader.len().unwrap(), model.len() as u64);
                }
            }
        }
    }

    #[test]
    fn many_small_edits_write_a_small_multiple_of_the_trie() {
        let mut store = crate::v1::MemoryStore::sealed();
        let mut map = LiveMap::new(&mut store).unwrap();
        let key = |i: u64| format!("{:016x}", i.wrapping_mul(0x9E3779B97F4A7C15)).into_bytes();
        for i in 0..20_000 {
            map.set(&mut store, &key(i), b"0123456789").unwrap();
        }
        map.snapshot(&mut store).unwrap();
        let written = store.as_bytes().len();
        // One path for each edit takes 51 MB.
        assert!(
            written < 8 * 1024 * 1024,
            "20,000 edits wrote {written} bytes"
        );
        // More than fits into the buffer, so that it is merged on the way.
        for i in 0..70_000 {
            map.set(&mut store, &key(i), b"9876543210").unwrap();
        }
        assert!(map.delta().bytes < WAITING_BYTES);
        assert!(map.delta().trie.len() >= 20_000);
        assert_eq!(map.overlay_len(), 70_000);
    }

    #[test]
    fn quota_failures_leave_delta_root_count_and_charge_unchanged() {
        for entry_limit in [false, true] {
            let mut store = crate::v1::MemoryStore::sealed();
            let mut map = LiveMap::new(&mut store).unwrap();
            map.set(&mut store, b"old", b"v").unwrap();
            if entry_limit {
                map.base_entries = MAX_ENTRIES - 1;
            } else {
                map.base_bytes = MAX_BYTES - map.delta_bytes;
            }
            let before = map.snapshot(&mut store).unwrap();
            let charge = map.delta_bytes;
            assert!(map.set(&mut store, b"new", b"v").is_err());
            assert_eq!(map.snapshot(&mut store).unwrap(), before);
            assert_eq!(map.delta_bytes, charge);
            assert_eq!(map.overlay_len(), 1);
        }
    }

    #[test]
    fn remove_tombstones_streaming_visit_and_custom_options_work_end_to_end() {
        let mut store = crate::v1::MemoryStore::sealed();
        let mut map = LiveMap::with_options(
            &mut store,
            LiveMapOptions {
                max_entries: 64,
                max_bytes: 256 * 1024,
            },
        )
        .unwrap();
        let big = vec![0x77u8; 60 * 1024];
        map.set(&mut store, b"b-base", b"orig-b").unwrap();
        map.set(&mut store, b"d-del", b"to-remove").unwrap();
        map.set(&mut store, b"f-big", &big).unwrap();
        map.checkpoint(&mut store).unwrap();
        assert_eq!(map.base_len(), 3);
        assert_eq!(map.overlay_len(), 0);

        // Removing absent key is a no-op returning false.
        assert!(!map.remove(&mut store, b"missing").unwrap());
        assert_eq!(map.overlay_len(), 0);

        // Delta adds, updates, and deletes across base & delta.
        map.set(&mut store, b"a-new", b"alpha").unwrap();
        map.set(&mut store, b"b-base", b"updated-b").unwrap();
        assert!(map.remove(&mut store, b"d-del").unwrap());
        assert!(!map.remove(&mut store, b"d-del").unwrap());
        map.set(&mut store, b"e-temp", b"ephemeral").unwrap();
        assert!(map.remove(&mut store, b"e-temp").unwrap());
        map.set(&mut store, b"z-tail", b"omega").unwrap();

        let reader = map.reader(&store).unwrap();
        assert_eq!(reader.get(b"d-del").unwrap(), None);
        assert_eq!(reader.get(b"e-temp").unwrap(), None);
        assert_eq!(reader.get(b"b-base").unwrap(), Some(b"updated-b".to_vec()));
        assert_eq!(reader.len().unwrap(), 4);
        assert!(!reader.is_empty().unwrap());

        let mut keys = Vec::new();
        reader
            .visit_keys(&mut |k, len| {
                keys.push((k.to_vec(), len));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            keys,
            vec![
                (b"a-new".to_vec(), 5),
                (b"b-base".to_vec(), 9),
                (b"f-big".to_vec(), big.len() as u64),
                (b"z-tail".to_vec(), 5),
            ]
        );

        let mut entries = Vec::new();
        reader
            .visit_entries(&mut |k, v| {
                entries.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        let verified = map.verify(&store).unwrap();
        assert_eq!(entries, verified.into_iter().collect::<Vec<_>>());

        // Round-trip snapshot + open with tombstones intact before checkpoint.
        let snap = map.snapshot(&mut store).unwrap();
        let reopened = LiveMap::open(&store, snap).unwrap();
        assert_eq!(
            reopened.reader(&store).unwrap().get(b"d-del").unwrap(),
            None
        );
        assert_eq!(reopened.reader(&store).unwrap().len().unwrap(), 4);

        // Checkpoint folds updates & physically removes tombstoned keys from base.
        let mut reopened = reopened;
        let exported = reopened.checkpoint(&mut store).unwrap();
        assert_eq!(reopened.overlay_len(), 0);
        assert_eq!(reopened.base_len(), 4);
        let plain = ArchiveReader::open(&store, exported, resource_limits()).unwrap();
        assert!(
            plain
                .read_file_bounded(&[b"d-del".to_vec()], 64)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            plain
                .read_file_bounded(&[b"b-base".to_vec()], 64)
                .unwrap()
                .unwrap()
                .1,
            b"updated-b"
        );

        // Re-inserting a previously removed key works cleanly.
        reopened.set(&mut store, b"d-del", b"reborn").unwrap();
        assert_eq!(
            reopened.reader(&store).unwrap().get(b"d-del").unwrap(),
            Some(b"reborn".to_vec())
        );

        // Custom entry cap is enforced.
        let mut tiny = LiveMap::with_options(
            &mut store,
            LiveMapOptions {
                max_entries: 1,
                max_bytes: 1024,
            },
        )
        .unwrap();
        tiny.set(&mut store, b"k1", b"v1").unwrap();
        assert!(matches!(
            tiny.set(&mut store, b"k2", b"v2"),
            Err(Error::Limit(_))
        ));
    }
}
