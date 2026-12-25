//! Bounded Patricia leaf buckets: small shared records, external large values.
use super::{MAX_KEY, MAX_VALUE, Value, admit_bucket_snapshot};
use crate::v1::cbor::{self, Value as V};
use crate::v1::cbor_view;
use crate::v1::{CanonicalObject, Error, ObjectRef, ObjectStore, Result, resources};
use std::collections::BTreeMap;

// Frozen wire identifier: promotion preserves references from the qualified prototype.
pub const PROFILE: &str = "org.sac.experimental.bucket-trie";
const INLINE: usize = 128;
const VALUE_INLINE: usize = 48 * 1024;
const ROWS: usize = 16;
const KEY_BYTES: usize = 1024;
const VISITS: usize = 1_000_000;
fn bad(s: &str) -> Error {
    Error::Corrupt(format!("experimental bucket trie: {s}"))
}
fn record<S: ObjectStore + ?Sized>(
    store: &mut S,
    typ: &str,
    payload: V,
    children: &[ObjectRef],
) -> Result<ObjectRef> {
    store.put(
        8,
        1,
        &cbor::encode(&V::Array(vec![
            V::text(PROFILE),
            V::text(typ),
            V::Uint(1),
            V::Bytes(cbor::encode(&payload)),
        ])),
        children,
    )
}
fn body<'a>(object: &'a CanonicalObject, typ: &str) -> Result<cbor_view::Item<'a>> {
    if object.kind != 8 || object.version != 1 || object.canonical_len() > 65536 {
        return Err(bad("record kind/size"));
    }
    let [namespace, actual, version, payload] = cbor_view::view(&object.bytes)?.fields()?;
    if namespace.text()? != PROFILE || actual.text()? != typ || version.uint()? != 1 {
        return Err(bad("record envelope"));
    }
    cbor_view::view(payload.bytes()?)
}
#[derive(Clone, Copy)]
enum ValueView<'a> {
    Inline(&'a [u8]),
    Blob { length: usize, reference: ObjectRef },
    Tombstone,
}
impl ValueView<'_> {
    fn len(self) -> usize {
        match self {
            Self::Inline(bytes) => bytes.len(),
            Self::Blob { length, .. } => length,
            Self::Tombstone => 0,
        }
    }
    fn owned(self) -> Value {
        match self {
            Self::Inline(v) => Value::Inline(v.to_vec()),
            Self::Blob { length, reference } => Value::Blob { length, reference },
            Self::Tombstone => Value::Tombstone,
        }
    }
    fn read_optional<S: ObjectStore + ?Sized>(self, store: &S) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Tombstone => Ok(None),
            Self::Inline(v) => Ok(Some(v.to_vec())),
            Self::Blob { length, reference } => {
                let object = store.get_verified_shared(reference)?;
                match resolve_view(&object, length)? {
                    ValueView::Inline(bytes) => Ok(Some(bytes.to_vec())),
                    ValueView::Blob { length, reference } => {
                        Ok(Some(Value::Blob { length, reference }.read(store)?))
                    }
                    ValueView::Tombstone => Ok(None),
                }
            }
        }
    }
}
// Buckets point to separate value records. Medium values live individually
// inline; large values use small descriptors. Ordinary put admission checks
// those immediate records without repeatedly reading their large byte children.
fn resolve_view(object: &CanonicalObject, length: usize) -> Result<ValueView<'_>> {
    let [declared, storage, data] = body(object, "value")?.fields()?;
    if declared.uint()? != length as u64 {
        return Err(bad("value length"));
    }
    match storage.uint()? {
        0 if length <= VALUE_INLINE && object.children.is_empty() => {
            let bytes = data.bytes()?;
            if bytes.len() != length {
                return Err(bad("inline value length"));
            }
            Ok(ValueView::Inline(bytes))
        }
        1 if length > VALUE_INLINE && data.uint()? == 0 && object.children.len() == 1 => {
            Ok(ValueView::Blob {
                length,
                reference: object.children[0],
            })
        }
        _ => Err(bad("value storage/children")),
    }
}
/// Store a value unless it fits into the bucket of its key.
pub(super) fn store_value<S: ObjectStore + ?Sized>(store: &mut S, bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_VALUE {
        return Err(Error::Limit("bucket key/value"));
    }
    if bytes.len() <= INLINE {
        return Ok(Value::Inline(bytes.to_vec()));
    }
    let length = V::Uint(bytes.len() as u64);
    let reference = if bytes.len() <= VALUE_INLINE {
        let fields = vec![length, V::Uint(0), V::Bytes(bytes.to_vec())];
        record(store, "value", V::Array(fields), &[])?
    } else {
        let blob = store.put(7, 1, bytes, &[])?;
        let fields = vec![length, V::Uint(1), V::Uint(0)];
        record(store, "value", V::Array(fields), &[blob])?
    };
    Ok(Value::Blob {
        length: bytes.len(),
        reference,
    })
}
pub(super) fn resolve<S: ObjectStore + ?Sized>(store: &S, value: Value) -> Result<Value> {
    match value {
        Value::Inline(_) | Value::Tombstone => Ok(value),
        Value::Blob { length, reference } => {
            let object = store.get_verified_shared(reference)?;
            Ok(resolve_view(&object, length)?.owned())
        }
    }
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(bad("truncated node"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize)
    }
    fn value(&mut self, children: &[ObjectRef], used: &mut usize) -> Result<ValueView<'a>> {
        match self.byte()? {
            n @ 0..=128 => Ok(ValueView::Inline(self.take(n as usize)?)),
            254 => Ok(ValueView::Tombstone),
            255 => {
                let length = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
                if !(INLINE + 1..=MAX_VALUE).contains(&length) {
                    return Err(bad("blob length"));
                }
                let reference = *children.get(*used).ok_or_else(|| bad("value child"))?;
                *used += 1;
                Ok(ValueView::Blob { length, reference })
            }
            _ => Err(bad("value tag")),
        }
    }
}
fn encode_value(value: &Value, bytes: &mut Vec<u8>, children: &mut Vec<ObjectRef>) {
    match value {
        Value::Inline(v) => {
            bytes.push(v.len() as u8);
            bytes.extend(v);
        }
        Value::Blob { length, reference } => {
            bytes.push(255);
            bytes.extend((*length as u32).to_le_bytes());
            children.push(*reference);
        }
        Value::Tombstone => {
            bytes.push(254);
        }
    }
}
enum View<'a> {
    Bucket {
        prefix: &'a [u8],
        rows: Vec<(&'a [u8], ValueView<'a>)>,
    },
    Branch {
        prefix: &'a [u8],
        terminal: Option<ValueView<'a>>,
        edges: Vec<(u8, ObjectRef)>,
    },
}
impl<'a> View<'a> {
    fn parse(object: &'a CanonicalObject) -> Result<Self> {
        if object.kind != 8 || object.version != 1 || object.canonical_len() > 16384 {
            return Err(bad("node kind/size"));
        }
        let [namespace, typ, version, payload] = cbor_view::view(&object.bytes)?.fields()?;
        if namespace.text()? != PROFILE || version.uint()? != 1 {
            return Err(bad("node envelope"));
        }
        let mut cursor = Cursor(cbor_view::view(payload.bytes()?)?.bytes()?);
        let prefix_len = cursor.u16()?;
        let prefix = cursor.take(prefix_len)?;
        if prefix.len() > MAX_KEY {
            return Err(bad("node prefix"));
        }
        let mut used = 0;
        let result = match typ.text()? {
            "bucket" => {
                let count = cursor.byte()? as usize;
                if count == 0 || count > ROWS {
                    return Err(bad("bucket bounds"));
                }
                let mut rows = Vec::with_capacity(count);
                let mut key_bytes = 0;
                for _ in 0..count {
                    let n = cursor.u16()?;
                    let suffix = cursor.take(n)?;
                    key_bytes += n;
                    if prefix.len() + n > MAX_KEY
                        || key_bytes > KEY_BYTES
                        || rows.last().is_some_and(|(p, _)| *p >= suffix)
                    {
                        return Err(bad("bucket keys"));
                    }
                    rows.push((suffix, cursor.value(&object.children, &mut used)?));
                }
                if rows.len() == 1 && !rows[0].0.is_empty()
                    || rows.len() > 1
                        && !rows[0].0.is_empty()
                        && rows[0].0.first() == rows.last().unwrap().0.first()
                {
                    return Err(bad("bucket prefix"));
                }
                Self::Bucket { prefix, rows }
            }
            "branch" => {
                let terminal = match cursor.byte()? {
                    0 => None,
                    1 => Some(cursor.value(&object.children, &mut used)?),
                    _ => return Err(bad("terminal flag")),
                };
                let count = cursor.u16()?;
                if count > 256 || count + usize::from(terminal.is_some()) < 2 {
                    return Err(bad("branch arity"));
                }
                let mut edges = Vec::with_capacity(count);
                for _ in 0..count {
                    let label = cursor.byte()?;
                    if edges.last().is_some_and(|(p, _)| *p >= label) {
                        return Err(bad("branch order"));
                    }
                    let child = *object
                        .children
                        .get(used)
                        .ok_or_else(|| bad("branch child"))?;
                    used += 1;
                    edges.push((label, child));
                }
                Self::Branch {
                    prefix,
                    terminal,
                    edges,
                }
            }
            _ => return Err(bad("node type")),
        };
        if !cursor.0.is_empty() || used != object.children.len() {
            return Err(bad("trailing bytes/unused children"));
        }
        Ok(result)
    }
    fn owned(self) -> Node {
        match self {
            Self::Bucket { prefix, rows } => Node::Bucket {
                prefix: prefix.to_vec(),
                rows: rows
                    .into_iter()
                    .map(|(k, v)| (k.to_vec(), v.owned()))
                    .collect(),
            },
            Self::Branch {
                prefix,
                terminal,
                edges,
            } => Node::Branch {
                prefix: prefix.to_vec(),
                terminal: terminal.map(ValueView::owned),
                edges,
            },
        }
    }
}
#[derive(Clone)]
enum Node {
    Bucket {
        prefix: Vec<u8>,
        rows: Vec<(Vec<u8>, Value)>,
    },
    Branch {
        prefix: Vec<u8>,
        terminal: Option<Value>,
        edges: Vec<(u8, ObjectRef)>,
    },
}
impl Node {
    fn read<S: ObjectStore + ?Sized>(store: &S, reference: ObjectRef) -> Result<Self> {
        let object = store.get_verified_shared(reference)?;
        Ok(View::parse(&object)?.owned())
    }
    fn write<S: ObjectStore + ?Sized>(&self, store: &mut S) -> Result<ObjectRef> {
        let mut children = Vec::new();
        let mut bytes = Vec::new();
        let (prefix, typ) = match self {
            Self::Bucket { prefix, .. } => (prefix, "bucket"),
            Self::Branch { prefix, .. } => (prefix, "branch"),
        };
        bytes.extend((prefix.len() as u16).to_le_bytes());
        bytes.extend(prefix);
        match self {
            Self::Bucket { rows, .. } => {
                bytes.push(rows.len() as u8);
                for (key, value) in rows {
                    bytes.extend((key.len() as u16).to_le_bytes());
                    bytes.extend(key);
                    encode_value(value, &mut bytes, &mut children);
                }
            }
            Self::Branch {
                terminal, edges, ..
            } => {
                bytes.push(u8::from(terminal.is_some()));
                if let Some(value) = terminal {
                    encode_value(value, &mut bytes, &mut children);
                }
                bytes.extend((edges.len() as u16).to_le_bytes());
                for (label, reference) in edges {
                    bytes.push(*label);
                    children.push(*reference);
                }
            }
        }
        record(store, typ, V::Bytes(bytes), &children)
    }
}
/// Changes in ascending order of their keys, each key once.
type Edits = Vec<(Vec<u8>, Value)>;

/// What one place of the trie holds before a merge.
enum Place {
    /// Nothing. `counted` says whether the edits for it are old entries of a
    /// bucket that becomes a branch.
    Empty {
        counted: bool,
    },
    Stored(ObjectRef),
    /// The lower part of a branch whose prefix is being split.
    Open(Node),
}
/// A branch that waits for its children.
struct Unfinished {
    prefix: Vec<u8>,
    terminal: Option<Value>,
    edges: Vec<(u8, ObjectRef)>,
    todo: std::collections::btree_map::IntoIter<u8, (Place, Edits)>,
    label: u8,
}
enum Merged {
    Written(ObjectRef),
    Below(Unfinished),
}
fn shared_length(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| a == b).count()
}

/// Merge edits into one place, down to its children.
fn merge_node<S: ObjectStore + ?Sized>(
    store: &mut S,
    place: Place,
    edits: Edits,
    inserted: &mut u64,
) -> Result<Merged> {
    let node = match place {
        Place::Stored(reference) if edits.is_empty() => return Ok(Merged::Written(reference)),
        Place::Open(node) if edits.is_empty() => return node.write(store).map(Merged::Written),
        Place::Stored(reference) => Node::read(store, reference)?,
        Place::Open(node) => node,
        Place::Empty { counted } => {
            if !counted {
                *inserted += edits.len() as u64;
            }
            return build(store, edits);
        }
    };
    let (prefix, mut terminal, edges) = match node {
        Node::Bucket { prefix, rows } => {
            let mut entries: BTreeMap<_, _> = rows
                .into_iter()
                .map(|(suffix, value)| ([prefix.as_slice(), &suffix].concat(), value))
                .collect();
            for (key, value) in edits {
                *inserted += u64::from(entries.insert(key, value).is_none());
            }
            return build(store, entries.into_iter().collect());
        }
        Node::Branch {
            prefix,
            terminal,
            edges,
        } => (prefix, terminal, edges),
    };
    // The keys are sorted, so the first and the last bound what all share.
    let (first, last) = (&edits[0].0, &edits[edits.len() - 1].0);
    let shared = shared_length(&prefix, first).min(shared_length(&prefix, last));
    let mut todo = BTreeMap::new();
    let prefix = if shared < prefix.len() {
        let below = Node::Branch {
            prefix: prefix[shared + 1..].to_vec(),
            terminal: terminal.take(),
            edges,
        };
        todo.insert(prefix[shared], (Place::Open(below), Edits::new()));
        prefix[..shared].to_vec()
    } else {
        for (label, reference) in edges {
            todo.insert(label, (Place::Stored(reference), Edits::new()));
        }
        prefix
    };
    for (key, value) in edits {
        match key.get(prefix.len()) {
            None => *inserted += u64::from(terminal.replace(value).is_none()),
            Some(label) => todo
                .entry(*label)
                .or_insert_with(|| (Place::Empty { counted: false }, Edits::new()))
                .1
                .push((key[prefix.len() + 1..].to_vec(), value)),
        }
    }
    Ok(Merged::Below(Unfinished {
        prefix,
        terminal,
        edges: Vec::with_capacity(todo.len()),
        todo: todo.into_iter(),
        label: 0,
    }))
}
/// Entries become one bucket if they fit, and otherwise a branch. This depends on
/// the entries only, so a map has the same trie however its edits were grouped.
fn build<S: ObjectStore + ?Sized>(store: &mut S, entries: Edits) -> Result<Merged> {
    let first = &entries.first().ok_or_else(|| bad("empty build"))?.0;
    let shared = shared_length(first, &entries[entries.len() - 1].0);
    let prefix = first[..shared].to_vec();
    let key_bytes: usize = entries.iter().map(|(key, _)| key.len() - shared).sum();
    if entries.len() <= ROWS && key_bytes <= KEY_BYTES {
        let rows = entries
            .into_iter()
            .map(|(key, value)| (key[shared..].to_vec(), value))
            .collect();
        return Node::Bucket { prefix, rows }
            .write(store)
            .map(Merged::Written);
    }
    let mut terminal = None;
    let mut todo = BTreeMap::new();
    for (key, value) in entries {
        match key.get(shared) {
            None => terminal = Some(value),
            Some(label) => todo
                .entry(*label)
                .or_insert_with(|| (Place::Empty { counted: true }, Edits::new()))
                .1
                .push((key[shared + 1..].to_vec(), value)),
        }
    }
    Ok(Merged::Below(Unfinished {
        prefix,
        terminal,
        edges: Vec::with_capacity(todo.len()),
        todo: todo.into_iter(),
        label: 0,
    }))
}
/// Merge edits below one place. Each touched node is written once, after its
/// children. Keys can nest thousands of levels, so this does not recurse.
fn merge<S: ObjectStore + ?Sized>(
    store: &mut S,
    place: Place,
    edits: Edits,
) -> Result<(ObjectRef, u64)> {
    let mut inserted = 0;
    let mut stack: Vec<Unfinished> = Vec::new();
    let mut merged = merge_node(store, place, edits, &mut inserted)?;
    loop {
        merged = match merged {
            Merged::Below(mut node) => match node.todo.next() {
                Some((label, (place, edits))) => {
                    node.label = label;
                    stack.push(node);
                    merge_node(store, place, edits, &mut inserted)?
                }
                None => Merged::Written(
                    Node::Branch {
                        prefix: node.prefix,
                        terminal: node.terminal,
                        edges: node.edges,
                    }
                    .write(store)?,
                ),
            },
            Merged::Written(reference) => match stack.pop() {
                Some(mut node) => {
                    node.edges.push((node.label, reference));
                    Merged::Below(node)
                }
                None => return Ok((reference, inserted)),
            },
        };
    }
}
#[derive(Clone, Default)]
pub struct BucketTrie {
    root: Option<ObjectRef>,
    len: u64,
}
impl BucketTrie {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn set<S: ObjectStore + ?Sized>(
        &mut self,
        store: &mut S,
        key: &[u8],
        bytes: &[u8],
    ) -> Result<()> {
        if key.len() > MAX_KEY {
            return Err(Error::Limit("bucket key/value"));
        }
        let value = store_value(store, bytes)?;
        self.apply(store, vec![(key.to_vec(), value)])
    }
    /// Merge sorted, unique changes. The root changes only if all of it succeeds.
    pub(super) fn apply<S: ObjectStore + ?Sized>(
        &mut self,
        store: &mut S,
        edits: Edits,
    ) -> Result<()> {
        if edits.is_empty() {
            return Ok(());
        }
        let place = match self.root {
            Some(root) => Place::Stored(root),
            None => Place::Empty { counted: false },
        };
        let (root, inserted) = merge(store, place, edits)?;
        let len = self.len + inserted;
        if len > VISITS as u64 {
            return Err(Error::Limit("bucket entries"));
        }
        *self = Self {
            root: Some(root),
            len,
        };
        Ok(())
    }
    /// Look up one key in the delta trie. Returns `None` if absent from the
    /// delta, `Some(None)` if shadowed by a tombstone, or `Some(Some(bytes))`
    /// if present with a live value.
    pub(super) fn get_entry<S: ObjectStore + ?Sized>(
        &self,
        store: &S,
        key: &[u8],
    ) -> Result<Option<Option<Vec<u8>>>> {
        self.find(store, key, |value| value.read_optional(store))
    }
    /// The length of the value of a key, zero for a tombstone, and whether it is
    /// one. The value itself is not read.
    pub(super) fn entry_length<S: ObjectStore + ?Sized>(
        &self,
        store: &S,
        key: &[u8],
    ) -> Result<Option<(usize, bool)>> {
        self.find(store, key, |value| {
            Ok((value.len(), matches!(value, ValueView::Tombstone)))
        })
    }
    fn find<S: ObjectStore + ?Sized, T>(
        &self,
        store: &S,
        key: &[u8],
        read: impl FnOnce(ValueView<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        if key.len() > MAX_KEY {
            return Err(Error::Limit("bucket key"));
        }
        let mut remaining = key;
        let mut next = self.root;
        for _ in 0..=MAX_KEY + 1 {
            let Some(reference) = next else {
                return Ok(None);
            };
            let object = store.get_verified_shared(reference)?;
            match View::parse(&object)? {
                View::Bucket { prefix, rows } => {
                    let Some(suffix) = remaining.strip_prefix(prefix) else {
                        return Ok(None);
                    };
                    return rows
                        .binary_search_by_key(&suffix, |(k, _)| *k)
                        .ok()
                        .map(|i| read(rows[i].1))
                        .transpose();
                }
                View::Branch {
                    prefix,
                    terminal,
                    edges,
                } => {
                    let Some(rest) = remaining.strip_prefix(prefix) else {
                        return Ok(None);
                    };
                    let Some((label, rest)) = rest.split_first() else {
                        return terminal.map(read).transpose();
                    };
                    remaining = rest;
                    next = edges
                        .binary_search_by_key(label, |(b, _)| *b)
                        .ok()
                        .map(|i| edges[i].1);
                }
            }
        }
        Err(Error::Limit("bucket depth"))
    }
    /// Route misses are authoritative only after full owning verification.
    pub fn get<S: ObjectStore + ?Sized>(&self, store: &S, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.get_entry(store, key)?.flatten())
    }
    /// Create a streaming ascending-order cursor over all entries (including
    /// tombstones) in this trie without materializing the full map in memory.
    pub(super) fn cursor<'a, S: ObjectStore + ?Sized>(&self, store: &'a S) -> DeltaCursor<'a, S> {
        let mut stack = Vec::new();
        if let Some(root) = self.root {
            stack.push(CursorFrame::Node {
                reference: root,
                prefix: Vec::new(),
            });
        }
        DeltaCursor {
            store,
            stack,
            visits: 0,
            queued: 0,
        }
    }
    pub fn profile_root<S: ObjectStore + ?Sized>(&self, store: &mut S) -> Result<ObjectRef> {
        record(
            store,
            "root",
            V::Array(vec![
                V::Uint(self.len),
                if self.root.is_some() {
                    V::Uint(0)
                } else {
                    V::Null
                },
            ]),
            &self.root.into_iter().collect::<Vec<_>>(),
        )
    }
    pub fn from_profile_root<S: ObjectStore + ?Sized>(store: &S, root: ObjectRef) -> Result<Self> {
        let object = store.get_verified_shared(root)?;
        let [len, index] = body(&object, "root")?.fields()?;
        let len = len.uint()?;
        if len > VISITS as u64 {
            return Err(Error::Limit("bucket entries"));
        }
        let root = match (len, index.is_null(), object.children.as_slice()) {
            (0, true, []) => None,
            (1.., false, [r]) if index.uint()? == 0 => Some(*r),
            _ => return Err(bad("root count/children")),
        };
        Ok(Self { root, len })
    }
    pub fn snapshot<S: ObjectStore + ?Sized>(&self, store: &mut S) -> Result<ObjectRef> {
        let root = self.profile_root(store)?;
        let directory = resources::ArchiveBuilder::new(store).finish_directory()?;
        resources::snapshot(
            store,
            directory,
            vec![resources::Profile {
                id: PROFILE.into(),
                version: 1,
                root,
            }],
            vec![],
        )
    }
    pub fn open<S: ObjectStore + ?Sized>(store: &S, snapshot: ObjectRef) -> Result<Self> {
        Self::from_profile_root(store, admit_bucket_snapshot(store, snapshot, PROFILE)?)
    }
    #[doc(hidden)]
    pub fn verified_entries<S: ObjectStore + ?Sized>(
        &self,
        store: &S,
    ) -> Result<BTreeMap<Vec<u8>, Value>> {
        let mut output = BTreeMap::new();
        let mut stack: Vec<_> = self.root.map(|r| (r, Vec::new())).into_iter().collect();
        let mut visits = 0;
        let mut bytes = 0usize;
        let mut queued = 0;
        let mut emit = |key: Vec<u8>, value: Value| -> Result<()> {
            if key.len() > MAX_KEY {
                return Err(Error::Limit("bucket key"));
            }
            let value = resolve(store, value)?;
            value.validate(store)?;
            bytes = bytes
                .checked_add(key.len() + value.len())
                .ok_or(Error::Limit("bucket bytes"))?;
            if bytes > 512 * 1024 * 1024 || output.len() >= VISITS {
                return Err(Error::Limit("bucket bytes/entries"));
            }
            if output.insert(key, value).is_some() {
                return Err(bad("duplicate key"));
            }
            Ok(())
        };
        while let Some((reference, mut key)) = stack.pop() {
            queued -= key.len();
            visits += 1;
            if visits > VISITS {
                return Err(Error::Limit("bucket visits"));
            }
            match Node::read(store, reference)? {
                Node::Bucket { prefix, rows } => {
                    key.extend(prefix);
                    for (suffix, value) in rows {
                        let mut k = key.clone();
                        k.extend(suffix);
                        emit(k, value)?;
                    }
                }
                Node::Branch {
                    prefix,
                    terminal,
                    edges,
                } => {
                    key.extend(prefix);
                    if key.len() > MAX_KEY {
                        return Err(Error::Limit("bucket key"));
                    }
                    if let Some(value) = terminal {
                        emit(key.clone(), value)?;
                    }
                    for (label, r) in edges.into_iter().rev() {
                        let mut k = key.clone();
                        k.push(label);
                        if k.len() > MAX_KEY {
                            return Err(Error::Limit("bucket key"));
                        }
                        queued += k.len();
                        stack.push((r, k));
                    }
                    if queued > 32 * 1024 * 1024 {
                        return Err(Error::Limit("bucket queued keys"));
                    }
                }
            }
        }
        if output.len() as u64 != self.len {
            return Err(bad("entry count"));
        }
        Ok(output)
    }

    /// Validate the entire delta trie and its value descriptors under a caller
    /// [`resources::Budget`], returning `(entry_count, total_key_and_value_bytes)`
    /// without materializing all entries in memory.
    pub(super) fn validate_with_budget<S: ObjectStore + ?Sized>(
        &self,
        store: &S,
        budget: &mut resources::Budget,
    ) -> Result<(u64, u64)> {
        let Some(root) = self.root else {
            if self.len != 0 {
                return Err(bad("entry count"));
            }
            return Ok((0, 0));
        };
        let mut stack = vec![(root, Vec::new())];
        let mut count = 0u64;
        let mut total_bytes = 0u64;
        let mut visits = 0usize;
        let mut queued = 0usize;
        let mut prev_key: Option<Vec<u8>> = None;
        let mut check_entry =
            |key: Vec<u8>, value: Value, budget: &mut resources::Budget| -> Result<()> {
                if !super::key_valid(&key) {
                    return Err(bad("delta key"));
                }
                if prev_key.as_ref().is_some_and(|prev| *prev >= key) {
                    return Err(bad("unordered or duplicate delta key"));
                }
                let resolved = match value {
                    Value::Inline(_) | Value::Tombstone => value,
                    Value::Blob { length, reference } => {
                        budget.edge()?;
                        let object = budget.get(store, reference)?;
                        resolve_view(&object, length)?.owned()
                    }
                };
                let entry_bytes = (key.len() + resolved.len()) as u64;
                budget.entry(resolved.len() as u64)?;
                count = count
                    .checked_add(1)
                    .ok_or(Error::Limit("bucket entry count"))?;
                total_bytes = total_bytes
                    .checked_add(entry_bytes)
                    .ok_or(Error::Limit("live map bytes"))?;
                prev_key = Some(key);
                Ok(())
            };
        while let Some((reference, mut key)) = stack.pop() {
            queued = queued.saturating_sub(key.len());
            visits += 1;
            if visits > VISITS {
                return Err(Error::Limit("bucket visits"));
            }
            budget.edge()?;
            let object = budget.get(store, reference)?;
            let node = View::parse(&object)?.owned();
            match node {
                Node::Bucket { prefix, rows } => {
                    key.extend(prefix);
                    for (suffix, value) in rows {
                        let mut k = key.clone();
                        k.extend(suffix);
                        check_entry(k, value, budget)?;
                    }
                }
                Node::Branch {
                    prefix,
                    terminal,
                    edges,
                } => {
                    key.extend(prefix);
                    if key.len() > MAX_KEY {
                        return Err(Error::Limit("bucket key"));
                    }
                    if let Some(value) = terminal {
                        check_entry(key.clone(), value, budget)?;
                    }
                    for (label, r) in edges.into_iter().rev() {
                        let mut k = key.clone();
                        k.push(label);
                        if k.len() > MAX_KEY {
                            return Err(Error::Limit("bucket key"));
                        }
                        queued += k.len();
                        stack.push((r, k));
                    }
                    if queued > 32 * 1024 * 1024 || queued > budget.limits.max_memory_bytes {
                        return Err(Error::Limit("bucket queued keys"));
                    }
                }
            }
            budget.time()?;
        }
        if count != self.len {
            return Err(bad("entry count"));
        }
        Ok((count, total_bytes))
    }
    pub fn verify<S: ObjectStore + ?Sized>(&self, store: &S) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut out = BTreeMap::new();
        for (k, v) in self.verified_entries(store)? {
            if !v.is_tombstone() {
                out.insert(k, v.read(store)?);
            }
        }
        Ok(out)
    }
}

enum CursorFrame {
    Node {
        reference: ObjectRef,
        prefix: Vec<u8>,
    },
    Entry {
        key: Vec<u8>,
        value: Value,
    },
}

pub(super) struct DeltaCursor<'a, S: ObjectStore + ?Sized> {
    store: &'a S,
    stack: Vec<CursorFrame>,
    visits: usize,
    queued: usize,
}

impl<S: ObjectStore + ?Sized> DeltaCursor<'_, S> {
    /// Yield the next `(key, resolved_value)` in strict ascending key order.
    pub(super) fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Value)>> {
        while let Some(frame) = self.stack.pop() {
            match frame {
                CursorFrame::Entry { key, value } => {
                    self.queued = self.queued.saturating_sub(key.len());
                    if key.len() > MAX_KEY {
                        return Err(Error::Limit("bucket key"));
                    }
                    let resolved = resolve(self.store, value)?;
                    return Ok(Some((key, resolved)));
                }
                CursorFrame::Node {
                    reference,
                    mut prefix,
                } => {
                    self.queued = self.queued.saturating_sub(prefix.len());
                    self.visits += 1;
                    if self.visits > VISITS {
                        return Err(Error::Limit("bucket visits"));
                    }
                    match Node::read(self.store, reference)? {
                        Node::Bucket {
                            prefix: node_prefix,
                            rows,
                        } => {
                            prefix.extend(node_prefix);
                            for (suffix, value) in rows.into_iter().rev() {
                                let mut key = prefix.clone();
                                key.extend(suffix);
                                if key.len() > MAX_KEY {
                                    return Err(Error::Limit("bucket key"));
                                }
                                self.queued += key.len();
                                self.stack.push(CursorFrame::Entry { key, value });
                            }
                        }
                        Node::Branch {
                            prefix: node_prefix,
                            terminal,
                            edges,
                        } => {
                            prefix.extend(node_prefix);
                            if prefix.len() > MAX_KEY {
                                return Err(Error::Limit("bucket key"));
                            }
                            for (label, child) in edges.into_iter().rev() {
                                let mut next_prefix = prefix.clone();
                                next_prefix.push(label);
                                if next_prefix.len() > MAX_KEY {
                                    return Err(Error::Limit("bucket key"));
                                }
                                self.queued += next_prefix.len();
                                self.stack.push(CursorFrame::Node {
                                    reference: child,
                                    prefix: next_prefix,
                                });
                            }
                            if let Some(value) = terminal {
                                self.queued += prefix.len();
                                self.stack.push(CursorFrame::Entry { key: prefix, value });
                            }
                        }
                    }
                    if self.queued > 32 * 1024 * 1024 {
                        return Err(Error::Limit("bucket queued keys"));
                    }
                }
            }
        }
        Ok(None)
    }
}
