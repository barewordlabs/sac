//! Portable byte-name resources over the SAC1 canonical object store.
//!
//! Builders update persistent directory paths. Readers distinguish authenticated
//! routes from validated indexes and never turn an unchecked miss into absence.

use super::cbor::{self, Value};
use super::{CanonicalObject, Error, ObjectHash, ObjectRef, ObjectStore, ObjectView, Result};
use std::time::{Duration, Instant};

#[cfg(all(feature = "native", any(unix, windows)))]
mod damage;
#[cfg(all(feature = "native", any(unix, windows)))]
pub use damage::{DamageScope, DamageSurvey, DamagedEntry};
mod extract;
mod graph;
pub mod live_map;
pub use live_map::{LiveMap, LiveMapOptions, LiveMapReader};
#[cfg(all(feature = "native", any(unix, windows)))]
mod host;
pub(crate) mod pages;
mod read;
#[cfg(feature = "native")]
mod salvage;
mod tree;
pub use extract::{ExtractionEntry, ExtractionReport};
pub use read::{
    ArchiveReader, DirectoryValidated, Lookup, NoSuchResource, OpenedFile, ResourceView,
    VerificationReport, VisitedFile,
};
#[cfg(feature = "native")]
pub use salvage::{SalvageReport, salvage};
pub use tree::{ArchiveBuilder, ExtentAccumulator, FileContents, PackingStatistics, SparseSegment};

/// A path as separate names. A name has 1 to 4,096 bytes of any value except
/// NUL and slash, and is not `.` or `..`.
pub type ResourcePath = Vec<Vec<u8>>;
/// Files up to this size are stored in their directory page.
pub const INLINE_LIMIT: usize = 48 * 1024;
/// Target size of a directory page with inline files.
pub const DIRECTORY_LEAF_LIMIT: usize = 128 * 1024;
/// Largest size of other index pages.
pub const PAGE_LIMIT: usize = 64 * 1024;
/// Bytes of a file in one object, unless the writer chooses otherwise.
pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;
/// Larger parts for writers that prefer throughput over small reads.
pub const BULK_CHUNK_SIZE: usize = 1024 * 1024;

/// Bounds on one operation. Every limit ends the operation with
/// [`Error::Limit`].
#[derive(Clone, Debug)]
pub struct Limits {
    /// Files, directories and links.
    pub max_entries: u64,
    /// Sum of all file lengths.
    pub max_logical_bytes: u64,
    /// Length of one file.
    pub max_file_bytes: u64,
    /// Canonical bytes that are decoded, including repeated reads.
    pub max_decoded_bytes: u64,
    /// Stored bytes that are read.
    pub max_source_bytes: u64,
    /// Stored objects.
    pub max_frames: u64,
    /// Links between objects.
    pub max_edges: u64,
    /// Resource path depth; arbitrary profile dependency chains use bounded iterative traversal.
    pub max_depth: usize,
    /// Memory for indexes and buffers.
    pub max_memory_bytes: usize,
    /// Bytes in temporary files.
    pub max_temp_bytes: u64,
    /// Time from the start of the operation.
    pub max_elapsed: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_logical_bytes: 64 << 30,
            max_file_bytes: 64 << 30,
            max_decoded_bytes: 256 << 30,
            max_source_bytes: 256 << 30,
            max_frames: 10_000_000,
            max_edges: 10_000_000,
            max_depth: 256,
            max_memory_bytes: 64 << 20,
            max_temp_bytes: 128 << 30,
            max_elapsed: Duration::from_secs(3600),
        }
    }
}

/// What an entry of a directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
}

/// One entry of an archive's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEntry {
    /// Names from the root to the entry.
    pub path: ResourcePath,
    /// What the entry is.
    pub kind: EntryKind,
    /// Length of a file, or of a link's target. Zero for a directory.
    pub length: u64,
    /// Recorded attributes, such as `mode` and `mtime`. Usually an empty map.
    pub metadata: Value,
    /// The target of a symbolic link.
    pub link_target: Option<Vec<u8>>,
}

/// Declares that a snapshot follows a contract of an application.
#[derive(Clone, Debug)]
pub struct Profile {
    /// Identifier, such as `org.example.dataset`.
    pub id: String,
    /// Version of the contract.
    pub version: u32,
    /// The object where the profile's own data begins.
    pub root: ObjectRef,
}
/// Declares that data uses a feature.
#[derive(Clone, Debug)]
pub struct Feature {
    /// The profile that the feature belongs to, or `None` for the core.
    pub scope: Option<String>,
    /// Identifier of the feature.
    pub id: String,
    /// Version of the feature.
    pub version: u32,
    /// Whether a reader that does not know the feature must refuse the data.
    pub required: bool,
}

/// Split a path at its slashes and check each name.
pub fn path_from_str(path: &str) -> Result<ResourcePath> {
    let components: ResourcePath = path.split('/').map(|s| s.as_bytes().to_vec()).collect();
    validate_path(&components, &Limits::default())?;
    Ok(components)
}

/// Store a snapshot: a resource directory with its profiles and features.
/// Publish it with the store's `publish` method.
pub fn snapshot<S: ObjectStore + ?Sized>(
    store: &mut S,
    directory: ObjectRef,
    mut profiles: Vec<Profile>,
    mut features: Vec<Feature>,
) -> Result<ObjectRef> {
    profiles.sort_by(|a, b| a.id.cmp(&b.id));
    let mut children = vec![directory];
    let mut profile_values = Vec::new();
    for profile in profiles {
        let i = child_index(&mut children, profile.root);
        profile_values.push(array(vec![
            Value::Text(profile.id),
            uint(u64::from(profile.version)),
            uint(i),
        ]));
    }
    features.sort_by_key(feature_key);
    let feature_values = features
        .into_iter()
        .map(|f| {
            array(vec![
                f.scope.map(Value::Text).unwrap_or(Value::Null),
                Value::Text(f.id),
                uint(u64::from(f.version)),
                Value::Bool(f.required),
            ])
        })
        .collect();
    put_value(
        store,
        2,
        array(vec![uint(0), array(profile_values), array(feature_values)]),
        &children,
    )
}

fn feature_key(feature: &Feature) -> Vec<u8> {
    cbor::encode(&array(vec![
        feature
            .scope
            .clone()
            .map(Value::Text)
            .unwrap_or(Value::Null),
        Value::Text(feature.id.clone()),
    ]))
}

/// Store a commit for a snapshot, with optional attestations and data that
/// belongs to one live file.
pub fn commit<S: ObjectStore + ?Sized>(
    store: &mut S,
    root: ObjectRef,
    attestations: Option<ObjectRef>,
    local: Option<ObjectRef>,
) -> Result<ObjectRef> {
    let mut children = vec![root];
    let a = attestations
        .map(|r| uint(child_index(&mut children, r)))
        .unwrap_or(Value::Null);
    let l = local
        .map(|r| uint(child_index(&mut children, r)))
        .unwrap_or(Value::Null);
    put_value(store, 1, array(vec![uint(0), a, l]), &children)
}

/// Copy exactly a snapshot's strong closure, retaining canonical object IDs.
/// Native builds spill exact occurrence state and content remapping under one
/// temporary quota. Minimal builds retain a bounded resident index.
pub fn copy_snapshot<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
    source: &S,
    destination: &mut D,
    root: ObjectRef,
    limits: Limits,
) -> Result<ObjectRef> {
    copy_snapshot_with_verification(source, destination, root, limits, None)
}

pub(super) fn copy_snapshot_with_verification<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
    source: &S,
    destination: &mut D,
    root: ObjectRef,
    limits: Limits,
    mut verification: Option<Budget>,
) -> Result<ObjectRef> {
    let mut budget = Budget::new(limits);
    let mut graph = graph::Workspace::new(&mut budget)?;
    #[cfg(feature = "native")]
    if let Some(verification) = &mut verification {
        verification.reserve_memory(budget.resident_overhead)?;
    }
    // Charge the shared verification reads and edges to both workloads.
    // Reloads and elapsed work in this walk belong to the copy budget.
    // Retain references and traversal state, never ancestor payloads. Reload a
    // parent after its children; immutable stores can serve that from cache.
    graph.push(root, false, &budget)?;
    let mut children = Vec::new();
    let mut byte_lengths = [0u32; super::MAX_CHILDREN];
    let preserve_encoding = destination.preserves_source_encoding();
    while let Some((r, expanded, byte_length)) = graph.pop_for_copy()? {
        budget.time()?;
        if expanded {
            if graph.mapped(r.hash)?.is_some() {
                graph.complete(r, &budget)?;
                continue;
            }
        } else {
            if graph.completed_for_copy(r, byte_length)? {
                continue;
            }
            graph.enter(r, &budget)?;
        }
        budget.visit_for_copy_encoded(
            source,
            r,
            preserve_encoding,
            if expanded {
                None
            } else {
                verification.as_mut()
            },
            &mut |verified, budget, verification| {
                let object = verified.object();
                if byte_length != 0 {
                    super::schema::CoreRole::Bytes(u64::from(byte_length)).check::<false>(
                        super::schema::CoreShape {
                            kind: object.kind,
                            version: object.version,
                            bytes: object.bytes,
                            child_count: object.children.len(),
                        },
                    )?;
                }
                if !expanded {
                    budget.check_graph_children(
                        source,
                        r,
                        object,
                        &mut byte_lengths,
                        verification,
                    )?;
                    // Retain only references across descendants, never payloads.
                    if !object.children.is_empty() {
                        graph.push(r, true, budget)?;
                        for (index, child) in object.children.iter().enumerate().rev() {
                            graph.push_for_copy(*child, byte_lengths[index], budget)?;
                        }
                        return Ok(());
                    }
                }
                // Deduplicate only completed identical physical occurrences.
                // Another offset/span with the same ID can carry other locators.
                graph.complete_for_copy(r, object, budget)?;
                if !expanded && graph.mapped(r.hash)?.is_some() {
                    return Ok(());
                }
                children.clear();
                for child in object.children {
                    children.push(graph.mapped(child.hash)?.ok_or(Error::Missing)?);
                }
                let result = destination.put_verified_view(&verified, &children)?;
                if result.hash != r.hash {
                    return Err(corrupt("copy changed canonical identity"));
                }
                graph.map(result, budget)
            },
        )?;
    }
    graph.mapped(root.hash)?.ok_or(Error::Missing)
}

pub(crate) fn corrupt(message: impl Into<String>) -> Error {
    Error::Corrupt(message.into())
}
pub(crate) fn array(values: Vec<Value>) -> Value {
    Value::Array(values)
}
pub(crate) fn uint(value: u64) -> Value {
    Value::Uint(value)
}
pub(crate) fn empty_metadata() -> Value {
    Value::Map(Vec::new())
}
pub(crate) fn values(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Array(a) => Ok(a),
        _ => Err(corrupt("expected CBOR array")),
    }
}
pub(crate) fn number(value: &Value) -> Result<u64> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => Err(corrupt("expected unsigned integer")),
    }
}
pub(crate) fn bytes(value: &Value) -> Result<&[u8]> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(corrupt("expected byte string")),
    }
}
pub(crate) fn child(object: &CanonicalObject, value: &Value) -> Result<ObjectRef> {
    let i = usize::try_from(number(value)?).map_err(|_| corrupt("child index overflow"))?;
    object
        .children
        .get(i)
        .copied()
        .ok_or_else(|| corrupt("child index out of bounds"))
}
pub(crate) fn child_index(children: &mut Vec<ObjectRef>, reference: ObjectRef) -> u64 {
    if let Some(i) = children.iter().position(|r| r.hash == reference.hash) {
        return i as u64;
    }
    children.push(reference);
    (children.len() - 1) as u64
}
pub(crate) fn put_value<S: ObjectStore + ?Sized>(
    store: &mut S,
    kind: u16,
    value: Value,
    children: &[ObjectRef],
) -> Result<ObjectRef> {
    store.put(kind, 1, &cbor::encode(&value), children)
}
pub(crate) fn canonical_size(value: &Value, children: &[ObjectRef]) -> usize {
    8 + children.len() * 32 + cbor::encoded_len(value)
}
pub(crate) fn check_key(key: &[u8]) -> Result<()> {
    if key.is_empty()
        || key.len() > 4096
        || key == b"."
        || key == b".."
        || key.contains(&0)
        || key.contains(&b'/')
    {
        return Err(corrupt("invalid resource path component"));
    }
    Ok(())
}
pub(crate) fn validate_path(path: &[Vec<u8>], limits: &Limits) -> Result<()> {
    if path.is_empty() {
        return Err(corrupt("empty resource path"));
    }
    if path.len() > limits.max_depth {
        return Err(Error::Limit("path depth"));
    }
    let mut length = 0usize;
    for key in path {
        check_key(key)?;
        length = length
            .checked_add(key.len() + 1)
            .ok_or(Error::Limit("path length"))?;
    }
    if length > limits.max_memory_bytes {
        return Err(Error::Limit("path length"));
    }
    Ok(())
}

pub(crate) struct Budget {
    pub limits: Limits,
    pub directory_write_limit: usize,
    start: Instant,
    frames: u64,
    source: u64,
    decoded: u64,
    edges: u64,
    entries: u64,
    logical: u64,
    resident_overhead: usize,
}
type CopyVisitor<'a> =
    dyn FnMut(ObjectView<'_>, &mut Budget, Option<&mut Budget>) -> Result<()> + 'a;
type EncodedCopyVisitor<'a> =
    dyn FnMut(super::VerifiedObjectView<'_>, &mut Budget, Option<&mut Budget>) -> Result<()> + 'a;
impl Budget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            directory_write_limit: DIRECTORY_LEAF_LIMIT,
            start: Instant::now(),
            frames: 0,
            source: 0,
            decoded: 0,
            edges: 0,
            entries: 0,
            logical: 0,
            resident_overhead: 0,
        }
    }
    pub fn time(&self) -> Result<()> {
        if self.start.elapsed() > self.limits.max_elapsed {
            Err(Error::Limit("elapsed work"))
        } else {
            Ok(())
        }
    }
    pub fn depth(&self, depth: usize) -> Result<()> {
        self.time()?;
        if depth > self.limits.max_depth {
            Err(Error::Limit("path depth"))
        } else {
            Ok(())
        }
    }
    pub fn memory(&self, bytes: usize) -> Result<()> {
        if bytes
            .checked_add(self.resident_overhead)
            .is_none_or(|bytes| bytes > self.limits.max_memory_bytes)
        {
            Err(Error::Limit("resident memory"))
        } else {
            Ok(())
        }
    }
    #[cfg(feature = "native")]
    pub fn reserve_memory(&mut self, bytes: usize) -> Result<()> {
        self.memory(bytes)?;
        self.resident_overhead += bytes;
        Ok(())
    }
    pub fn edge(&mut self) -> Result<()> {
        self.charge_edge()?;
        self.time()
    }
    pub(super) fn charge_edge(&mut self) -> Result<()> {
        charge(&mut self.edges, 1, self.limits.max_edges, "logical edges")
    }
    pub fn entry(&mut self, length: u64) -> Result<()> {
        charge(
            &mut self.entries,
            1,
            self.limits.max_entries,
            "output entries",
        )?;
        if length > self.limits.max_file_bytes {
            return Err(Error::Limit("file logical length"));
        }
        charge(
            &mut self.logical,
            length,
            self.limits.max_logical_bytes,
            "logical output bytes",
        )?;
        self.time()
    }
    pub fn get<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        r: ObjectRef,
    ) -> Result<std::sync::Arc<CanonicalObject>> {
        self.get_for_copy(store, r, None)
    }
    pub fn visit<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(ObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        self.charge_reference(reference)?;
        self.time()?;
        store.visit_verified(reference, &mut |object| {
            self.charge_decoded(object.canonical_len())?;
            visitor(object)
        })
    }
    fn get_for_copy<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        r: ObjectRef,
        verification: Option<&mut Self>,
    ) -> Result<std::sync::Arc<CanonicalObject>> {
        self.charge_reference(r)?;
        self.time()?;
        let object = if let Some(verification) = verification {
            verification.charge_reference(r)?;
            let object = store.get_verified_shared(r)?;
            verification.charge_object(&object)?;
            object
        } else {
            store.get_verified_shared(r)?
        };
        self.charge_object(&object)?;
        Ok(object)
    }
    fn visit_for_copy<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        r: ObjectRef,
        mut verification: Option<&mut Self>,
        visitor: &mut CopyVisitor<'_>,
    ) -> Result<()> {
        self.charge_reference(r)?;
        self.time()?;
        if let Some(verification) = &mut verification {
            verification.charge_reference(r)?;
        }
        store.visit_verified(r, &mut |object| {
            if let Some(verification) = &mut verification {
                verification.charge_decoded(object.canonical_len())?;
            }
            self.charge_decoded(object.canonical_len())?;
            visitor(object, self, verification.as_deref_mut())
        })
    }
    /// Authenticate direct core roles and bounds while scheduling byte-leaf
    /// checks on their ordinary traversal. Both walks charge repeated edges.
    fn check_graph_children<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        parent: ObjectRef,
        object: ObjectView<'_>,
        byte_lengths: &mut [u32; super::MAX_CHILDREN],
        mut verification: Option<&mut Self>,
    ) -> Result<()> {
        byte_lengths[..object.children.len()].fill(0);
        super::schema::visit_core_roles(object, |index, role| {
            let child = object.children[index];
            if let super::schema::CoreRole::Bytes(length) = role {
                // A valid byte leaf has no children and exactly
                // eight canonical header bytes. Charge every role
                // edge now, but authenticate its actual kind/length
                // when the graph walk authenticates that occurrence.
                if length == 0 || length > (super::MAX_CHUNK_SIZE - 8) as u64 {
                    return Err(corrupt("extent byte length"));
                }
                let length = length as u32;
                let expected = &mut byte_lengths[index];
                if *expected != 0 && *expected != length {
                    return Err(corrupt("extent byte length"));
                }
                *expected = length;
                self.charge_byte_role(child, length, verification.as_deref_mut())?;
                return Ok(());
            }
            self.visit_for_copy(
                store,
                child,
                verification.as_deref_mut(),
                &mut |child, _, _| {
                    role.check::<false>(super::schema::CoreShape {
                        kind: child.kind,
                        version: child.version,
                        bytes: child.bytes,
                        child_count: child.children.len(),
                    })
                },
            )
        })?;
        for child in object.children {
            self.edge()?;
            if let Some(verification) = &mut verification {
                verification.charge_edge()?;
            }
            self.check_reference(parent, *child)?;
        }
        Ok(())
    }
    fn charge_byte_role(
        &mut self,
        reference: ObjectRef,
        length: u32,
        verification: Option<&mut Self>,
    ) -> Result<()> {
        self.charge_reference(reference)?;
        self.time()?;
        if let Some(verification) = verification {
            verification.charge_reference(reference)?;
            verification.charge_decoded(8 + length as usize)?;
        }
        self.charge_decoded(8 + length as usize)
    }
    fn visit_for_copy_encoded<S: ObjectStore + ?Sized>(
        &mut self,
        store: &S,
        r: ObjectRef,
        preserve_encoding: bool,
        mut verification: Option<&mut Self>,
        visitor: &mut EncodedCopyVisitor<'_>,
    ) -> Result<()> {
        if !preserve_encoding {
            return self.visit_for_copy(
                store,
                r,
                verification,
                &mut |object, budget, verification| {
                    visitor(
                        super::VerifiedObjectView {
                            hash: r.hash,
                            object,
                            encoded: None,
                        },
                        budget,
                        verification,
                    )
                },
            );
        }
        self.charge_reference(r)?;
        self.time()?;
        if let Some(verification) = &mut verification {
            verification.charge_reference(r)?;
        }
        store.visit_verified_encoded(r, &mut |verified| {
            let length = verified.object().canonical_len();
            if let Some(verification) = &mut verification {
                verification.charge_decoded(length)?;
            }
            self.charge_decoded(length)?;
            visitor(verified, self, verification.as_deref_mut())
        })
    }
    pub(super) fn charge_reference(&mut self, r: ObjectRef) -> Result<()> {
        charge(&mut self.frames, 1, self.limits.max_frames, "frame visits")?;
        charge(
            &mut self.source,
            u64::from(r.address.length),
            self.limits.max_source_bytes,
            "source bytes",
        )
    }
    fn charge_object(&mut self, object: &CanonicalObject) -> Result<()> {
        let len = 8usize
            .checked_add(object.children.len() * 32)
            .and_then(|n| n.checked_add(object.bytes.len()))
            .ok_or(Error::Limit("decoded bytes"))?;
        self.charge_decoded(len)
    }
    pub(super) fn charge_decoded(&mut self, len: usize) -> Result<()> {
        self.memory(len.saturating_mul(3))?;
        charge(
            &mut self.decoded,
            len as u64,
            self.limits.max_decoded_bytes,
            "decoded bytes",
        )
    }
    pub fn check_reference(&self, parent: ObjectRef, child: ObjectRef) -> Result<()> {
        let end = child
            .address
            .offset
            .checked_add(u64::from(child.address.length))
            .ok_or_else(|| corrupt("child extent overflow"))?;
        if end > parent.address.offset {
            return Err(corrupt("child locator is not backward"));
        }
        Ok(())
    }
}
pub(crate) fn charge(
    counter: &mut u64,
    amount: u64,
    limit: u64,
    label: &'static str,
) -> Result<()> {
    let next = counter.checked_add(amount).ok_or(Error::Limit(label))?;
    if next > limit {
        return Err(Error::Limit(label));
    }
    *counter = next;
    Ok(())
}
