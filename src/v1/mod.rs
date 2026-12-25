//! SAC1 immutable objects, bounded positional admission and forward production.
pub mod attestation;
pub mod cbor;
pub mod cbor_view;
#[cfg(feature = "http")]
pub mod http;
pub mod indexed_table;
pub mod metadata;
#[cfg(feature = "native")]
pub mod native;
#[cfg(feature = "privacy-age")]
pub mod privacy;
pub mod profiles;
pub mod recovery;
pub mod resources;
mod schema;
mod validation;
pub mod wire;
#[cfg(feature = "native")]
pub use native::*;
pub use schema::{validate_core_edges, validate_core_object};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;
pub use wire::{
    LocatorPolicy, Preamble, Slot, Trailer, decode_frame, encode_frame, validate_address,
};

/// Size of a publication slot in a live file.
pub const PAGE_SIZE: usize = 4096;
/// Bytes before the first object of a live file: a preamble page and two slots.
pub const BOOTSTRAP_SIZE: usize = PAGE_SIZE * 3;
/// Largest stored or decoded object: 8 MiB.
pub const MAX_CHUNK_SIZE: usize = 8 * 1024 * 1024;
/// Largest number of children of one object.
pub const MAX_CHILDREN: usize = 1024;
/// Compression level for archives that are written once and read often.
pub const BULK_COMPRESSION_LEVEL: i32 = 16;

/// Why an operation on SAC data failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The operating system reported an error. A resource that does not exist
    /// is a [`NoSuchResource`](resources::NoSuchResource) with
    /// `ErrorKind::NotFound`.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The data is damaged or violates the format, or the caller's input does.
    #[error("corrupt SAC1: {0}")]
    Corrupt(String),
    /// The data is valid, but this version or build cannot handle it.
    #[error("unsupported SAC1: {0}")]
    Unsupported(String),
    /// The named limit was reached. The caller chooses most limits.
    #[error("SAC1 limit exceeded: {0}")]
    Limit(&'static str),
    /// A referenced object or publication does not exist.
    #[error("object not found")]
    Missing,
    /// An earlier write failed in a way that leaves this handle unusable. Open
    /// the store again.
    #[error("writer requires recovery")]
    Poisoned,
    /// A publication is damaged, or a change in place was interrupted. The next
    /// writer completes an interrupted change.
    #[error("a damaged publication or an interrupted change requires recovery")]
    RecoveryRequired,
    /// Another writer or maintenance holds the store.
    #[error("publication admission is busy")]
    Busy,
}
/// The result of an operation on SAC data.
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn corrupt(message: &str) -> Error {
    Error::Corrupt(message.into())
}
/// BLAKE3 hash of `bytes`, separated from other uses by `domain`.
pub fn domain_hash(domain: &[u8], bytes: &[u8]) -> ObjectHash {
    if domain.len() < OBJECT_HASH_BATCH_BYTES {
        return hash_domain_parts(domain, bytes);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    ObjectHash(*hasher.finalize().as_bytes())
}

#[inline(never)]
fn hash_domain_parts(domain: &[u8], bytes: &[u8]) -> ObjectHash {
    let mut prefix = [0u8; OBJECT_HASH_BATCH_BYTES];
    prefix[..domain.len()].copy_from_slice(domain);
    let copied = bytes.len().min(prefix.len() - domain.len());
    prefix[domain.len()..domain.len() + copied].copy_from_slice(&bytes[..copied]);
    let prefix = &prefix[..domain.len() + copied];
    if copied == bytes.len() {
        return ObjectHash::digest(prefix);
    }
    let mut hash = blake3::Hasher::new();
    hash.update(prefix);
    hash.update(&bytes[copied..]);
    ObjectHash(*hash.finalize().as_bytes())
}
/// Identity of an object: a BLAKE3 hash of its canonical form.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectHash(pub [u8; 32]);
impl ObjectHash {
    /// BLAKE3 hash of bytes that are in canonical form already.
    pub fn digest(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
}
impl std::fmt::Display for ObjectHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
/// Where the frame of an object is in a file.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkAddress {
    /// Offset of the frame.
    pub offset: u64,
    /// Length of the frame, without padding.
    pub length: u32,
}
/// A link to an object: what it is, and where one copy of it is stored.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectRef {
    /// Identity of the object.
    pub hash: ObjectHash,
    /// Place of the copy.
    pub address: ChunkAddress,
}
/// An object with its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalObject {
    /// What the object is. Kinds 1 to 9 belong to the core.
    pub kind: u16,
    /// Version of the kind's schema.
    pub version: u16,
    /// The body.
    pub bytes: Vec<u8>,
    /// Links to other objects, in the order that the body refers to.
    pub children: Vec<ObjectRef>,
}
/// Borrowed canonical parts. A staging store can expose immutable arena storage
/// for the duration of a visit without constructing an owned object.
#[derive(Clone, Copy)]
pub struct ObjectView<'a> {
    /// What the object is.
    pub kind: u16,
    /// Version of the kind's schema.
    pub version: u16,
    /// The body.
    pub bytes: &'a [u8],
    /// Links to other objects.
    pub children: &'a [ObjectRef],
}
impl<'a> From<&'a CanonicalObject> for ObjectView<'a> {
    fn from(object: &'a CanonicalObject) -> Self {
        Self {
            kind: object.kind,
            version: object.version,
            bytes: &object.bytes,
            children: &object.children,
        }
    }
}
impl ObjectView<'_> {
    /// Length of the canonical form.
    pub fn canonical_len(&self) -> usize {
        8 + 32 * self.children.len() + self.bytes.len()
    }
    /// Compute the object's identity.
    pub fn hash(&self) -> ObjectHash {
        hash_object_parts(self.kind, self.version, self.bytes, self.children)
    }
    /// Validate intrinsic size and schema. This does not authenticate an
    /// expected identity, child occurrences or the reachable closure.
    pub fn validate(&self) -> Result<()> {
        schema::validate_core_shape(self.kind, self.version, self.bytes, self.children.len())
    }
    /// Copy the object.
    pub fn to_owned(&self) -> CanonicalObject {
        CanonicalObject {
            kind: self.kind,
            version: self.version,
            bytes: self.bytes.to_vec(),
            children: self.children.to_vec(),
        }
    }
}
impl CanonicalObject {
    /// Check the canonical byte and child-count limits without encoding or
    /// hashing. Custom staging stores must enforce the same limits as writers.
    pub fn validate_size(&self) -> Result<()> {
        check_input(&self.bytes, &self.children)
    }
    /// Length of the canonical form.
    pub fn canonical_len(&self) -> usize {
        8 + 32 * self.children.len() + self.bytes.len()
    }
    /// The canonical form: the bytes that the identity covers. It holds the
    /// identities of the children, but not where they are stored.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.canonical_len());
        self.write_canonical(&mut out);
        out
    }
    pub(crate) fn write_canonical(&self, out: &mut Vec<u8>) {
        Self::write_parts(self.kind, self.version, &self.bytes, &self.children, out);
    }
    pub(crate) fn write_parts(
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
        out: &mut Vec<u8>,
    ) {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        for child in children {
            out.extend_from_slice(&child.hash.0);
        }
        out.extend_from_slice(bytes);
    }

    /// Compute the object's identity.
    pub fn hash(&self) -> ObjectHash {
        Self::hash_parts(self.kind, self.version, &self.bytes, &self.children)
    }

    pub(crate) fn hash_parts(
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> ObjectHash {
        hash_object_parts(kind, version, bytes, children)
    }
}

const OBJECT_HASH_DOMAIN: &[u8] = b"SAC1/object\0";
const OBJECT_HASH_HEADER: usize = OBJECT_HASH_DOMAIN.len() + 8;
const OBJECT_HASH_BATCH_BYTES: usize = 8192;

// Batch short child IDs into full BLAKE3 chunks without retaining heap scratch.
// Large bodies stream directly after filling the last partially occupied batch.
#[inline(never)]
fn hash_object_parts(kind: u16, version: u16, bytes: &[u8], children: &[ObjectRef]) -> ObjectHash {
    let mut canonical = [0u8; OBJECT_HASH_BATCH_BYTES];
    canonical[..OBJECT_HASH_DOMAIN.len()].copy_from_slice(OBJECT_HASH_DOMAIN);
    let header = &mut canonical[OBJECT_HASH_DOMAIN.len()..OBJECT_HASH_HEADER];
    header[..2].copy_from_slice(&kind.to_le_bytes());
    header[2..4].copy_from_slice(&version.to_le_bytes());
    header[4..8].copy_from_slice(&(children.len() as u32).to_le_bytes());
    let mut end = OBJECT_HASH_HEADER;
    let mut hash = None;
    for child in children {
        let available = canonical.len() - end;
        if available < 32 {
            canonical[end..].copy_from_slice(&child.hash.0[..available]);
            hash.get_or_insert_with(blake3::Hasher::new)
                .update(&canonical);
            end = 32 - available;
            canonical[..end].copy_from_slice(&child.hash.0[available..]);
        } else {
            canonical[end..end + 32].copy_from_slice(&child.hash.0);
            end += 32;
        }
    }
    let copied = bytes.len().min(canonical.len() - end);
    canonical[end..end + copied].copy_from_slice(&bytes[..copied]);
    let prefix = &canonical[..end + copied];
    if hash.is_none() && copied == bytes.len() {
        return ObjectHash::digest(prefix);
    }
    let mut hash = hash.unwrap_or_else(blake3::Hasher::new);
    hash.update(prefix);
    hash.update(&bytes[copied..]);
    ObjectHash(*hash.finalize().as_bytes())
}

pub(crate) fn check_input(bytes: &[u8], children: &[ObjectRef]) -> Result<()> {
    if children.len() > MAX_CHILDREN
        || children
            .len()
            .checked_mul(32)
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(bytes.len()))
            .is_none_or(|n| n > MAX_CHUNK_SIZE)
    {
        return Err(Error::Limit("canonical object"));
    }
    Ok(())
}
/// One authenticated immutable parent occurrence for a checked persistent-tree
/// rewrite. This carries the prior parent's deferred subtree/layout status; it
/// does not certify its child payloads or confer full-closure validation. Native
/// bindings are issued only by the owning store, never from caller-supplied IDs.
/// Staged directory sources additionally retain writer-recorded full-edge layout
/// provenance and a captured append pin; neither grants shared layout authority.
#[derive(Clone)]
#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub struct RewriteSource {
    parent: ObjectRef,
    object: Arc<CanonicalObject>,
    identity: u64,
    committed_end: u64,
    readable_end: u64,
    staged_layout: Option<[u8; 32]>,
}

/// One physical cache capability captured from a reader or writer.
/// Bounds match that source's readable top-level frame extent, excluding the
/// selected trailer. Different pins may share identity but have smaller ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalReadScope {
    /// Distinguishes this store from every other one in the process.
    pub identity: u64,
    /// Offset of the first readable frame.
    pub first: u64,
    /// Offset after the last readable frame.
    pub end: u64,
}

#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) enum PreparedVerified {
    Compressed { level: i32, bytes: Vec<u8> },
    Raw { level: i32 },
}

/// Immutable canonical bytes whose identity was authenticated by a store read.
/// Physical locators remain source-specific: a copy may change them only while
/// preserving the complete ordered child identity sequence. This capability
/// confers no authority over those destination occurrences or their closure.
pub struct VerifiedObject {
    hash: ObjectHash,
    object: Arc<CanonicalObject>,
    // The Zstandard bytes of the frame that the source read and
    // authenticated as this object. A native destination stores them again
    // instead of compressing the same canonical bytes.
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    compressed: Option<Arc<Vec<u8>>>,
    // Pre-encoded payload produced by `ObjectStore::prepare_verified` at one
    // compression level. Used by `put_verified` only when the destination's
    // compression level still matches.
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    prepared: Option<PreparedVerified>,
}
/// Borrowed canonical bytes authenticated by a source visit. Only their ordered
/// child identities may be retained when a destination relocates the object.
pub struct VerifiedObjectView<'a> {
    hash: ObjectHash,
    object: ObjectView<'a>,
    encoded: Option<EncodedPayload<'a>>,
}
// Only a wire-authenticating source supplies this capability. It borrows the
// exact payload authenticated by decoding or by a retained full-frame digest,
// not a caller's codec or identity hint.
#[derive(Clone, Copy)]
pub(crate) struct EncodedPayload<'a> {
    codec: u8,
    bytes: &'a [u8],
}
impl VerifiedObjectView<'_> {
    /// The identity, which was checked.
    pub fn hash(&self) -> ObjectHash {
        self.hash
    }
    /// The object.
    pub fn object(&self) -> ObjectView<'_> {
        self.object
    }
    fn validate_children(&self, children: &[ObjectRef]) -> Result<()> {
        if children.len() != self.object.children.len()
            || children
                .iter()
                .zip(self.object.children)
                .any(|(a, b)| a.hash != b.hash)
        {
            return Err(corrupt("verified copy changed child identities"));
        }
        Ok(())
    }
}
/// One object without children that a store encoded before its put. Only a
/// store makes this value, so its identity is the hash of its own bytes.
pub struct PreparedObject {
    object: CanonicalObject,
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    hash: ObjectHash,
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    frame: Option<Vec<u8>>,
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    level: i32,
}
impl PreparedObject {
    /// The body bytes that the caller gave to [`ObjectStore::prepare`].
    pub fn body(&self) -> &[u8] {
        &self.object.bytes
    }
}
impl VerifiedObject {
    /// The identity, which was checked.
    pub fn hash(&self) -> ObjectHash {
        self.hash
    }
    /// The object.
    pub fn object(&self) -> &CanonicalObject {
        &self.object
    }
    /// Borrow the object together with its checked identity.
    pub fn view(&self) -> VerifiedObjectView<'_> {
        VerifiedObjectView {
            hash: self.hash,
            object: self.object.as_ref().into(),
            encoded: self
                .compressed
                .as_ref()
                .map(|bytes| EncodedPayload { codec: 1, bytes }),
        }
    }
    fn validate_children(&self, children: &[ObjectRef]) -> Result<()> {
        self.view().validate_children(children)
    }
    /// The same object with its children at other places. Their identities must
    /// be equal.
    pub fn relocated(&self, children: &[ObjectRef]) -> Result<CanonicalObject> {
        self.validate_children(children)?;
        Ok(CanonicalObject {
            kind: self.object.kind,
            version: self.object.version,
            bytes: self.object.bytes.clone(),
            children: children.to_vec(),
        })
    }
}

/// A place that holds objects by identity.
pub trait ObjectStore {
    /// Read an object and check that it is the one that the reference names.
    fn get(&self, reference: ObjectRef) -> Result<CanonicalObject>;
    /// Like [`Self::get`], for stores that share decoded objects.
    fn get_shared(&self, reference: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.get(reference).map(Arc::new)
    }
    /// An authenticated immutable object. Untrusted adapters retain the default
    /// identity/schema check; wire-authenticating stores may reuse their result.
    fn get_verified_shared(&self, reference: ObjectRef) -> Result<Arc<CanonicalObject>> {
        let object = self.get_shared(reference)?;
        check_input(&object.bytes, &object.children)?;
        if object.hash() != reference.hash {
            return Err(corrupt("object expected identity"));
        }
        validate_core_object(&object)?;
        Ok(object)
    }
    /// Visit one authenticated object without requiring owned payload storage.
    /// Overrides uphold the same identity and intrinsic-schema checks as
    /// `get_verified_shared`. Borrowed parts cannot outlive the callback.
    fn visit_verified(
        &self,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(ObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        let object = self.get_verified_shared(reference)?;
        visitor(ObjectView::from(object.as_ref()))
    }
    /// Visit an authenticated object and, when available, its exact stored
    /// encoding. The capability and its backing expire when the callback
    /// returns. Generic stores supply canonical parts without an encoding.
    fn visit_verified_encoded(
        &self,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(VerifiedObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        self.visit_verified(reference, &mut |object| {
            visitor(VerifiedObjectView {
                hash: reference.hash,
                object,
                encoded: None,
            })
        })
    }
    /// Whether a copy should request authenticated source encodings. This
    /// preference never weakens source authentication or destination edges.
    fn preserves_source_encoding(&self) -> bool {
        false
    }
    /// Capture the result of this source's authenticated read without exposing
    /// a caller-supplied known-hash write API.
    fn verified_object(&self, reference: ObjectRef) -> Result<VerifiedObject> {
        Ok(VerifiedObject {
            hash: reference.hash,
            object: self.get_verified_shared(reference)?,
            compressed: None,
            prepared: None,
        })
    }
    /// Authenticated kind and version of one exact physical occurrence. Native
    /// stores may retain this small result after evicting the decoded payload;
    /// it grants no authority over outgoing edges or other physical locators.
    fn object_type(&self, reference: ObjectRef) -> Result<(u16, u16)> {
        let object = self.get_verified_shared(reference)?;
        Ok((object.kind, object.version))
    }
    /// Previously authenticated type, without reading the payload on a miss.
    /// A hit has the same exact-reference and current-bound requirements as
    /// `object_type`. Generic stores return None so callers can fetch once and
    /// use both the type and body from that single authenticated read.
    fn cached_object_type(&self, _reference: ObjectRef) -> Result<Option<(u16, u16)>> {
        Ok(None)
    }
    /// Authenticate one exact reference without retaining its payload. This
    /// does not attest outgoing edges or a whole closure. Immutable stores may
    /// reuse prior authentication only within the same physical capability and
    /// its current readable bounds; other stores perform an ordinary read.
    fn validate_reference(&self, reference: ObjectRef) -> Result<()> {
        self.get_verified_shared(reference).map(|_| ())
    }
    /// Where this store holds an object of another native store, if it knows
    /// without reading.
    #[cfg(feature = "native")]
    fn rehint_native(
        &self,
        _source: &native::NativeReader,
        _reference: ObjectRef,
    ) -> Result<Option<ObjectRef>> {
        Ok(None)
    }
    /// A number that distinguishes this store in the process, if it has a
    /// stable one.
    fn physical_identity(&self) -> Option<u64> {
        None
    }
    /// Capture identity and readable frame bounds together. A caller retaining
    /// authenticated bytes must key them by this identity and the full ObjectRef,
    /// then validate the address against current [first, end) bounds BEFORE any
    /// cache hit. None retains the ordinary uncached/conservative path.
    fn physical_read_scope(&self) -> Option<PhysicalReadScope> {
        None
    }
    /// Objects that a stored object needs for decoding, apart from its
    /// children.
    fn physical_dependencies(&self, _reference: ObjectRef) -> Result<Vec<ObjectRef>> {
        Ok(Vec::new())
    }
    /// Store an object after its children, and return its reference. An object
    /// that is present already can be reused.
    fn put(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef>;
    /// Strict put for a final staged object whose payload need not be retained
    /// eagerly in the destination's decoded cache. This changes only admission;
    /// identity, schema, physical child authentication and deduplication remain
    /// those of `put`. Stores without an admission policy use ordinary put.
    fn put_unretained(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.put(kind, version, bytes, children)
    }
    /// The number of objects that [`ObjectStore::prepare`] encodes at the same
    /// time. One means that this store encodes each object in its put.
    fn prepare_width(&self) -> usize {
        1
    }
    /// Encode objects that have no children before their puts. A store with
    /// several encoder threads hashes and compresses the bodies together; the
    /// caller then gives each result to [`ObjectStore::put_prepared`] in the
    /// order in which it would have put the body, so the stored bytes do not
    /// change. `None` means that this store does not encode ahead: use `put`.
    fn prepare(
        &self,
        _kind: u16,
        _version: u16,
        _bodies: &[&[u8]],
    ) -> Result<Option<Vec<PreparedObject>>> {
        Ok(None)
    }
    /// Put one result of [`ObjectStore::prepare`]. The result is the same
    /// reference that `put` returns for the same kind, version and body.
    fn put_prepared(&mut self, prepared: PreparedObject) -> Result<ObjectRef> {
        let object = prepared.object;
        self.put(object.kind, object.version, &object.bytes, &[])
    }
    /// Pre-encode a batch of authenticated objects before their `put_verified`
    /// calls. A store with multiple encoder threads compresses canonical bytes
    /// in parallel while `put_verified` still appends frames sequentially in
    /// exact caller order, preserving byte-for-byte wire identity.
    fn prepare_verified(&self, _objects: &mut [VerifiedObject]) -> Result<()> {
        Ok(())
    }
    /// Copy authenticated canonical bytes, relocating only child occurrences.
    /// The destination still admits every physical child normally. Adapters
    /// retain strict put unless they explicitly support this capability.
    fn put_verified(
        &mut self,
        source: &VerifiedObject,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        source.validate_children(children)?;
        let object = source.object();
        self.put(object.kind, object.version, &object.bytes, children)
    }
    /// Copy authenticated borrowed parts without allocating an owned object.
    /// The default retains strict put; overrides must preserve child identities
    /// and admit destination occurrences just as `put_verified` does.
    fn put_verified_view(
        &mut self,
        source: &VerifiedObjectView<'_>,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        source.validate_children(children)?;
        let object = source.object();
        self.put(object.kind, object.version, object.bytes, children)
    }
    /// Replace a persistent page using its actual previous occurrence. A
    /// buffering store may defer this operation until its final page is
    /// emitted. The destination still authenticates the prior and new edges.
    fn rewrite_at(
        &mut self,
        parent: ObjectRef,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        match self.rewrite_source(parent)? {
            Some(source) => self.rewrite(&source, kind, version, bytes, children),
            None => self.put(kind, version, bytes, children),
        }
    }
    /// Obtain a bounded, source-bound prior parent for a checked tree update.
    /// None means use ordinary put. Native stores may also bind pages appended
    /// by this writer when their original full physical-edge layout is retained.
    /// Callers preserve their existing tree validation scope and validate changed
    /// roles, shape and boundaries; this never upgrades deferred child integrity.
    fn rewrite_source(&self, _parent: ObjectRef) -> Result<Option<RewriteSource>> {
        Ok(None)
    }
    /// Rewrite a checked persistent page, preserving exact unchanged edges.
    /// Generic stores retain strict put. Native stores may carry an identical
    /// (expected ID, offset, span) edge from the authenticated prior occurrence
    /// without rereading that child. Every new or relocated edge is authenticated
    /// normally. Skipped edges do not become verified-child cache entries.
    fn rewrite(
        &mut self,
        _source: &RewriteSource,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.put(kind, version, bytes, children)
    }
    /// Store several objects without children. The result has their order.
    fn put_bulk(
        &mut self,
        kind: u16,
        version: u16,
        payloads: Vec<Vec<u8>>,
    ) -> Result<Vec<ObjectRef>> {
        payloads
            .iter()
            .map(|bytes| self.put(kind, version, bytes, &[]))
            .collect()
    }
}

/// Transitional source-level constructor. SAC1 persists only the incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Ignored.
    pub lineage: [u8; 16],
    /// The incarnation of a live file: random bytes that distinguish it from
    /// others.
    pub instance: [u8; 16],
    /// Must be zero.
    pub optional_features: u64,
}
impl Header {
    /// A header without optional features.
    pub fn new(lineage: [u8; 16], instance: [u8; 16]) -> Self {
        Self {
            lineage,
            instance,
            optional_features: 0,
        }
    }
    /// The preamble that a live file with this header has.
    pub fn preamble(self) -> Result<Preamble> {
        if self.optional_features != 0 {
            return Err(Error::Unsupported("legacy header feature bits".into()));
        }
        Preamble::live(self.instance)
    }
}
/// The commit that a file currently selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Publication {
    /// Counts the publications of a live file. A sealed archive has 1.
    pub generation: u64,
    /// The commit object.
    pub root: ObjectRef,
    /// Offset after the last byte that belongs to this publication.
    pub committed_end: u64,
}
/// A byte range that holds an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadRequest {
    /// Offset in the file.
    pub offset: u64,
    /// Length in bytes.
    pub length: u32,
}
/// What a [`Reader`] has read so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadStatistics {
    /// Objects that were requested.
    pub requests: u64,
    /// Stored bytes of these objects.
    pub requested_bytes: u64,
    /// Canonical bytes after decoding.
    pub decoded_bytes: u64,
}
#[derive(Default, Debug)]
struct Counters {
    requests: std::sync::atomic::AtomicU64,
    requested_bytes: std::sync::atomic::AtomicU64,
    decoded_bytes: std::sync::atomic::AtomicU64,
}

/// A source of bytes with random access, such as a file, memory or a server.
pub trait ReadAt {
    /// Total number of bytes.
    fn len(&self) -> Result<u64>;
    /// Fill `bytes` from `offset`. A range that the source does not have is an
    /// error.
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()>;
    /// Optionally borrow the exact bytes that a positional read would return.
    /// Returning `None` falls back to `read_exact_at`.
    fn slice_at(&self, _offset: u64, _length: usize) -> Option<&[u8]> {
        None
    }
    /// Whether the source has no bytes.
    fn is_empty(&self) -> Result<bool> {
        self.len().map(|n| n == 0)
    }
}
impl ReadAt for [u8] {
    fn len(&self) -> Result<u64> {
        Ok(self.len() as u64)
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::Limit("host offset"))?;
        let end = start
            .checked_add(bytes.len())
            .ok_or(Error::Limit("host offset"))?;
        bytes.copy_from_slice(
            self.get(start..end)
                .ok_or_else(|| corrupt("short positional read"))?,
        );
        Ok(())
    }
    fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        self.get(start..start.checked_add(length)?)
    }
}
impl ReadAt for Vec<u8> {
    fn len(&self) -> Result<u64> {
        Ok(self.len() as u64)
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        self.as_slice().read_exact_at(offset, bytes)
    }
    fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
        self.as_slice().slice_at(offset, length)
    }
}
impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn len(&self) -> Result<u64> {
        (**self).len()
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        (**self).read_exact_at(offset, bytes)
    }
    fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
        (**self).slice_at(offset, length)
    }
}
impl ReadAt for std::fs::File {
    fn len(&self) -> Result<u64> {
        Ok(self.metadata()?.len())
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_exact_at(self, bytes, offset)?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut read = 0;
            while read < bytes.len() {
                let n = self.seek_read(&mut bytes[read..], offset + read as u64)?;
                if n == 0 {
                    return Err(corrupt("short positional read"));
                }
                read += n;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (offset, bytes);
            return Err(Error::Unsupported("native positional reads".into()));
        }
        Ok(())
    }
}

/// The structure of a file: its policy and the publication that it selects. It
/// holds no data, and works with every [`ReadAt`].
#[derive(Clone, Debug)]
pub struct Reader {
    /// The preamble.
    pub header: Preamble,
    /// The selected publication, or `None` for a live file without any.
    pub publication: Option<Publication>,
    /// Problems that opening worked around, such as a damaged slot.
    pub recovery_diagnostics: Vec<String>,
    pub(super) end: u64,
    trailer_offset: u64,
    snapshot: Option<ObjectRef>,
    counters: Arc<Counters>,
}
impl Reader {
    /// Assemble a reader from parts that the caller has validated.
    pub fn from_parts(
        header: Preamble,
        publication: Option<Publication>,
        trailer_offset: u64,
        recovery_diagnostics: Vec<String>,
    ) -> Self {
        Self {
            header,
            publication,
            recovery_diagnostics,
            end: publication.map_or(header.first_record_offset(), |p| p.committed_end),
            trailer_offset,
            snapshot: None,
            counters: Arc::default(),
        }
    }
    #[cfg(feature = "native")]
    pub(super) fn live_slot_unchanged<S: ReadAt + ?Sized>(&self, source: &S) -> Result<bool> {
        if self.header.policy != LocatorPolicy::Live {
            return Ok(false);
        }
        let Some(current) = self.publication else {
            return Ok(false);
        };
        if source.len()? < BOOTSTRAP_SIZE as u64 {
            return Ok(false);
        }
        let mut slot_bytes = [0u8; 2 * PAGE_SIZE];
        source.read_exact_at(PAGE_SIZE as u64, &mut slot_bytes)?;
        let mut selected: Option<Slot> = None;
        for index in 0..2 {
            match Slot::decode(
                &slot_bytes[index * PAGE_SIZE..(index + 1) * PAGE_SIZE],
                &self.header,
                index,
            ) {
                Ok(Some(slot)) => {
                    if selected.is_none_or(|prev| slot.generation > prev.generation) {
                        selected = Some(slot);
                    }
                }
                Ok(None) => {}
                Err(Error::Corrupt(message)) if message == "slot checksum" => {}
                Err(error) => return Err(error),
            }
        }
        Ok(selected.is_some_and(|slot| {
            slot.generation == current.generation && slot.trailer_offset == self.trailer_offset
        }))
    }
    /// Find and check the publication of a sealed or live file.
    pub fn open_at<S: ReadAt + ?Sized>(source: &S) -> Result<Self> {
        let len = source.len()?;
        if len < 128 {
            return Err(corrupt("short preamble"));
        }
        let mut bootstrap = Vec::new();
        let decode_preamble = |raw: &[u8]| -> Result<Preamble> {
            match Preamble::decode(raw) {
                Ok(header) => Ok(header),
                Err(error) => {
                    if len >= BOOTSTRAP_SIZE as u64 {
                        let mut magic = [0u8; 8];
                        if source
                            .read_exact_at(wire::PREAMBLE_SIZE as u64, &mut magic)
                            .is_ok()
                            && magic == wire::MAINTENANCE_MAGIC
                        {
                            return Err(Error::RecoveryRequired);
                        }
                    }
                    Err(error)
                }
            }
        };
        let header = if let Some(bytes) = source.slice_at(0, wire::PREAMBLE_SIZE) {
            decode_preamble(bytes)?
        } else {
            bootstrap.resize(len.min(BOOTSTRAP_SIZE as u64) as usize, 0);
            source.read_exact_at(0, &mut bootstrap)?;
            decode_preamble(&bootstrap[..wire::PREAMBLE_SIZE])?
        };
        let mut diagnostics = Vec::new();
        let (offset, slot) = if header.policy == LocatorPolicy::Sealed {
            (
                len.checked_sub(160)
                    .ok_or_else(|| corrupt("short sealed file"))?,
                None,
            )
        } else {
            if len < BOOTSTRAP_SIZE as u64 {
                return Err(corrupt("short live bootstrap"));
            }
            if bootstrap.is_empty() {
                // Slots belong to a live file and must be sampled together.
                bootstrap.resize(BOOTSTRAP_SIZE, 0);
                source.read_exact_at(0, &mut bootstrap)?;
            }
            let mut selected = None;
            let mut any_damaged = false;
            for attempt in 0..3 {
                if attempt > 0 {
                    source.read_exact_at(0, &mut bootstrap)?;
                }
                diagnostics.clear();
                let mut slots = Vec::new();
                let fill = &bootstrap[wire::PREAMBLE_SIZE..PAGE_SIZE];
                if fill.starts_with(&wire::MAINTENANCE_MAGIC) {
                    return Err(Error::RecoveryRequired);
                }
                if Preamble::decode(&bootstrap[..wire::PREAMBLE_SIZE])? != header
                    || fill.iter().any(|b| *b != 0)
                {
                    return Err(corrupt("live bootstrap changed or padding"));
                }
                for index in 0..2 {
                    match Slot::decode(
                        &bootstrap[(index + 1) * PAGE_SIZE..(index + 2) * PAGE_SIZE],
                        &header,
                        index,
                    ) {
                        Ok(Some(slot)) => slots.push(slot),
                        Ok(None) => {}
                        Err(Error::Corrupt(message)) if message == "slot checksum" => {
                            diagnostics.push(format!("damaged slot {index}"))
                        }
                        Err(error) => return Err(error),
                    }
                }
                slots.sort_by_key(|slot| slot.generation);
                if let Some(slot) = slots.last() {
                    selected = Some(*slot);
                    break;
                }
                any_damaged = !diagnostics.is_empty();
            }
            let slot = match selected {
                Some(slot) => slot,
                None if any_damaged => return Err(Error::RecoveryRequired),
                None => return Err(Error::Missing),
            };
            (slot.trailer_offset, Some(slot))
        };
        let end = offset
            .checked_add(160)
            .ok_or(Error::Limit("committed extent"))?;
        let start = wire::control_start(header.first_record_offset(), end)?;
        // The immutable publication is admitted from one bounded positional read.
        // Sampling length again admits a publication completed after the bootstrap read.
        let current_len = source.len()?;
        if end > current_len {
            return Err(corrupt("publication beyond file"));
        }
        let length = (end - start) as usize;
        let owned;
        let control = if let Some(bytes) = source.slice_at(start, length) {
            bytes
        } else {
            let mut bytes = vec![0; length];
            source.read_exact_at(start, &mut bytes)?;
            owned = bytes;
            &owned
        };
        let trailer = Trailer::decode(
            &control[(offset - start) as usize..],
            &header,
            offset,
            current_len,
        )?;
        if slot.is_some_and(|slot| {
            slot.generation != trailer.generation || slot.trailer_digest != trailer.digest()
        }) {
            return Err(corrupt("slot trailer mismatch"));
        }
        let publication = Publication {
            generation: trailer.generation,
            root: trailer.commit,
            committed_end: trailer.committed_end,
        };
        let mut reader = Self::from_parts(header, Some(publication), offset, diagnostics);
        struct Control<'a> {
            start: u64,
            bytes: &'a [u8],
        }
        impl ReadAt for Control<'_> {
            fn len(&self) -> Result<u64> {
                Ok(self.start + self.bytes.len() as u64)
            }
            fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
                let relative = offset
                    .checked_sub(self.start)
                    .ok_or_else(|| corrupt("control read outside bound"))?;
                self.bytes.read_exact_at(relative, bytes)
            }
            fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
                self.bytes.slice_at(offset.checked_sub(self.start)?, length)
            }
        }
        reader.admit_control(&Control {
            start,
            bytes: control,
        })?;
        Ok(reader)
    }
    /// Read and check the commit and snapshot that the publication selects.
    pub fn admit_control<S: ReadAt + ?Sized>(&mut self, source: &S) -> Result<()> {
        let root = self.publication.ok_or(Error::Missing)?.root;
        let start = wire::control_start(self.first_record_offset(), self.end)?;
        validate_address(root.address, start, self.trailer_offset)?;
        let commit = self.get_at(source, root)?;
        if commit.kind != 1 || commit.version != 1 || commit.canonical_len() > 16384 {
            return Err(corrupt("commit kind or bound"));
        }
        let body = cbor::decode(&commit.bytes)?;
        let fields = schema::array(&body, 3)?;
        if self.header.policy == LocatorPolicy::Sealed && fields[2] != cbor::Value::Null {
            return Err(corrupt("sealed commit local data"));
        }
        let snapshot = commit.children[schema::uint(&fields[0])? as usize];
        validate_address(snapshot.address, start, root.address.offset)?;
        let object = self.get_at(source, snapshot)?;
        if object.kind != 2 || object.version != 1 || object.canonical_len() > 16384 {
            return Err(corrupt("snapshot kind or bound"));
        }
        self.snapshot = Some(snapshot);
        Ok(())
    }
    /// Offset of the first object.
    pub fn first_record_offset(&self) -> u64 {
        self.header.first_record_offset()
    }
    /// Offset of the trailer that the publication ends with.
    pub fn trailer_offset(&self) -> u64 {
        self.trailer_offset
    }
    /// Offset after the publication. Later bytes are not part of it.
    pub fn committed_end(&self) -> u64 {
        self.end
    }
    /// The snapshot that the commit selects.
    pub fn snapshot(&self) -> Option<ObjectRef> {
        self.snapshot
    }
    /// The range to read for an object, after a check of its address.
    pub fn request(&self, reference: ObjectRef) -> Result<ReadRequest> {
        validate_address(
            reference.address,
            self.first_record_offset(),
            self.trailer_offset,
        )?;
        use std::sync::atomic::Ordering::Relaxed;
        self.counters.requests.fetch_add(1, Relaxed);
        self.counters
            .requested_bytes
            .fetch_add(u64::from(reference.address.length), Relaxed);
        Ok(ReadRequest {
            offset: reference.address.offset,
            length: reference.address.length,
        })
    }
    /// Check and decode the stored bytes of an object.
    pub fn decode(&self, reference: ObjectRef, bytes: &[u8]) -> Result<CanonicalObject> {
        let object = decode_frame(
            reference,
            bytes,
            self.first_record_offset(),
            self.trailer_offset,
        )?;
        self.counters.decoded_bytes.fetch_add(
            object.canonical_len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(object)
    }
    /// Read an object from `source`.
    pub fn get_at<S: ReadAt + ?Sized>(
        &self,
        source: &S,
        reference: ObjectRef,
    ) -> Result<CanonicalObject> {
        let request = self.request(reference)?;
        let length = request.length as usize;
        if let Some(bytes) = source.slice_at(request.offset, length) {
            return self.decode(reference, bytes);
        }
        let mut bytes = vec![0; length];
        source.read_exact_at(request.offset, &mut bytes)?;
        let object = wire::decode_frame_owned(
            reference,
            bytes,
            self.first_record_offset(),
            self.trailer_offset,
        )?;
        self.counters.decoded_bytes.fetch_add(
            object.canonical_len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(object)
    }
    /// Read an authenticated frame into reusable scratch, or borrow it directly
    /// from a source that implements `slice_at`. The decoded-size limit is
    /// checked before decompression. No owned object or child table is created.
    pub(crate) fn frame_at<'a, S: ReadAt + ?Sized>(
        &self,
        source: &'a S,
        reference: ObjectRef,
        encoded: &'a mut Vec<u8>,
        decoder: &'a mut wire::FrameDecoder,
        max_decoded: usize,
    ) -> Result<wire::FrameView<'a>> {
        let request = self.request(reference)?;
        let length = request.length as usize;
        let frame = if let Some(bytes) = source.slice_at(request.offset, length) {
            bytes
        } else {
            encoded.resize(length, 0);
            source.read_exact_at(request.offset, encoded)?;
            encoded
        };
        self.decode_frame_view(reference, frame, decoder, max_decoded)
    }
    pub(super) fn decode_frame_view<'a>(
        &self,
        reference: ObjectRef,
        frame: &'a [u8],
        decoder: &'a mut wire::FrameDecoder,
        max_decoded: usize,
    ) -> Result<wire::FrameView<'a>> {
        let view = decoder.decode_bounded(
            reference,
            frame,
            self.first_record_offset(),
            self.trailer_offset,
            max_decoded,
        )?;
        self.counters.decoded_bytes.fetch_add(
            view.canonical_len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(view)
    }
    /// Requests and bytes so far.
    pub fn statistics(&self) -> ReadStatistics {
        use std::sync::atomic::Ordering::Relaxed;
        ReadStatistics {
            requests: self.counters.requests.load(Relaxed),
            requested_bytes: self.counters.requested_bytes.load(Relaxed),
            decoded_bytes: self.counters.decoded_bytes.load(Relaxed),
        }
    }
}
/// Reads objects from any [`ReadAt`]. It cannot write.
pub struct PositionalStore<S: ReadAt> {
    /// The bytes of the file.
    pub source: S,
    reader: Reader,
}
impl<S: ReadAt> PositionalStore<S> {
    /// Find the publication of the file in `source`.
    pub fn open(source: S) -> Result<Self> {
        let reader = Reader::open_at(&source)?;
        Ok(Self { source, reader })
    }
    /// The structure of the file.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }
    /// Validate the full physical record stream (`first_record_offset..committed_end`)
    /// and every object reachable from the selected commit, matching
    /// `NativeReader::validate_with_limits` for any [`ReadAt`] source (including HTTP).
    ///
    /// Performs a single linear sequential sweep over the source when possible
    /// (decoding each frame at most once with compact `validation::Fact` and
    /// `profile_root_digest` role checks), eliminating repeated HTTP range
    /// fetches and duplicate frame decodes.
    pub fn validate_physical_with_limits(
        &self,
        limits: &resources::Limits,
    ) -> Result<ValidationReport> {
        let first = self.reader.first_record_offset();
        let end = self.reader.committed_end();
        if self.reader.header.policy == LocatorPolicy::Sealed
            || end.saturating_sub(first) <= limits.max_source_bytes
        {
            self.validate_physical_single_pass(limits)
        } else {
            self.validate_physical_live_sparse(limits)
        }
    }

    /// Single sequential pass across `first_record_offset..committed_end`:
    /// reads every byte at most once (coalesced sequentially for HTTP
    /// `ReadAhead`), verifies framing, padding, trailers, and decodes each
    /// frame once while recording compact facts and profile-root digests.
    fn validate_physical_single_pass(
        &self,
        limits: &resources::Limits,
    ) -> Result<ValidationReport> {
        const STREAM_WINDOW: usize = 256 * 1024;
        struct SequentialReader<'a, S: ReadAt> {
            source: &'a S,
            end: u64,
            buf: Vec<u8>,
            pos: usize,
            filled: usize,
            cursor: u64,
            read_bytes: u64,
            max_source_bytes: u64,
        }
        impl<'a, S: ReadAt> SequentialReader<'a, S> {
            fn new(source: &'a S, start: u64, end: u64, max_source_bytes: u64) -> Self {
                Self {
                    source,
                    end,
                    buf: Vec::new(),
                    pos: 0,
                    filled: 0,
                    cursor: start,
                    read_bytes: 0,
                    max_source_bytes,
                }
            }
            fn charge(&mut self, n: u64) -> Result<()> {
                self.read_bytes = self
                    .read_bytes
                    .checked_add(n)
                    .ok_or(Error::Limit("validation source bytes"))?;
                if self.read_bytes > self.max_source_bytes {
                    return Err(Error::Limit("validation source bytes"));
                }
                Ok(())
            }
            fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<()> {
                while !dst.is_empty() {
                    let avail = self.filled - self.pos;
                    if avail > 0 {
                        let take = avail.min(dst.len());
                        dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                        self.pos += take;
                        dst = &mut dst[take..];
                        continue;
                    }
                    let remaining = self.end.saturating_sub(self.cursor);
                    if (dst.len() as u64) > remaining {
                        return Err(corrupt("truncated physical record"));
                    }
                    if dst.len() >= STREAM_WINDOW {
                        self.charge(dst.len() as u64)?;
                        self.source.read_exact_at(self.cursor, dst)?;
                        self.cursor += dst.len() as u64;
                        return Ok(());
                    }
                    let want = (remaining as usize).min(STREAM_WINDOW);
                    self.buf.resize(want, 0);
                    self.charge(want as u64)?;
                    self.source
                        .read_exact_at(self.cursor, &mut self.buf[..want])?;
                    self.cursor += want as u64;
                    self.pos = 0;
                    self.filled = want;
                }
                Ok(())
            }
        }

        enum FrameStatus {
            Decoded {
                fact: validation::Fact,
                canonical_len: u32,
                edge_start: usize,
                edge_len: u16,
            },
            Deferred,
            Failed,
        }

        let started = std::time::Instant::now();
        let first = self.reader.first_record_offset();
        let end = self.reader.committed_end();
        let mut stream = SequentialReader::new(&self.source, first, end, limits.max_source_bytes);
        let mut offset = first;
        let mut records = 0u64;
        let mut offsets: Vec<u64> = Vec::new();
        let mut spans: Vec<u32> = Vec::new();
        let mut ids: Vec<[u8; 32]> = Vec::new();
        let mut states: Vec<FrameStatus> = Vec::new();
        let mut edges: Vec<u32> = Vec::new();
        let mut profile_roots = std::collections::HashMap::<usize, [u8; 32]>::new();
        let mut frame_errors = std::collections::HashMap::<usize, Error>::new();
        let mut frame_buf = Vec::<u8>::new();
        let mut decoder = wire::FrameDecoder::default();
        let mut children_scratch = Vec::<ObjectRef>::new();
        let mut roles_scratch = Vec::<validation::Role>::new();
        let mut pass_decoded = 0u64;

        let check_memory =
            |frames_len: usize, edges_len: usize, profiles_len: usize| -> Result<()> {
                let mem = frames_len
                    .saturating_mul(56)
                    .saturating_add(edges_len.saturating_mul(4))
                    .saturating_add(profiles_len.saturating_mul(48));
                if mem > limits.max_memory_bytes {
                    return Err(Error::Limit("validation inventory memory"));
                }
                Ok(())
            };

        while offset < end {
            records = records
                .checked_add(1)
                .ok_or(Error::Limit("physical records"))?;
            if records > limits.max_frames {
                return Err(Error::Limit("physical records"));
            }
            if started.elapsed() > limits.max_elapsed {
                return Err(Error::Limit("validation elapsed work"));
            }
            if end - offset < 56 {
                return Err(corrupt("truncated physical record"));
            }
            let mut header = [0u8; 56];
            stream.read_exact(&mut header)?;
            let span = if &header[..8] == b"SAC1END\0" {
                if self.reader.header.policy == LocatorPolicy::Sealed
                    && offset != self.reader.trailer_offset()
                {
                    return Err(corrupt("sealed stream has an extra trailer"));
                }
                if offset.checked_add(160).is_none_or(|n| n > end) {
                    return Err(corrupt("physical trailer crosses selected extent"));
                }
                let mut raw = [0u8; 160];
                raw[..56].copy_from_slice(&header);
                stream.read_exact(&mut raw[56..])?;
                let trailer = Trailer::decode(&raw, &self.reader.header, offset, end)?;
                if trailer.committed_end != offset + 160 {
                    return Err(corrupt("physical trailer extent"));
                }
                160u64
            } else {
                let span = wire::frame_span(&header)? as u64;
                if offset.checked_add(span).is_none_or(|n| n > end) {
                    return Err(corrupt("frame crosses selected extent"));
                }
                let frame_index = offsets.len();
                check_memory(frame_index + 1, edges.len(), profile_roots.len())?;
                frame_buf.resize(span as usize, 0);
                frame_buf[..56].copy_from_slice(&header);
                stream.read_exact(&mut frame_buf[56..])?;
                let children_count = u16::from_le_bytes(header[6..8].try_into().unwrap()) as usize;
                let stored = wire::le32(&header, 8) as usize;
                let used = 56 + stored + 12 * children_count;
                if frame_buf[used..].iter().any(|b| *b != 0) {
                    return Err(corrupt("physical frame padding"));
                }
                let id: [u8; 32] = header[16..48].try_into().unwrap();
                offsets.push(offset);
                spans.push(span as u32);
                ids.push(id);

                let decoded_len = u64::from(wire::le32(&header, 12));
                let reference = ObjectRef {
                    hash: ObjectHash(id),
                    address: ChunkAddress {
                        offset,
                        length: span as u32,
                    },
                };
                if pass_decoded.saturating_add(decoded_len) > limits.max_decoded_bytes {
                    states.push(FrameStatus::Deferred);
                } else {
                    match decoder.decode(reference, &frame_buf[..span as usize], first, end) {
                        Ok(view) => {
                            pass_decoded = pass_decoded.saturating_add(view.canonical_len() as u64);
                            let status = (|| -> Result<FrameStatus> {
                                let fact = validation::Fact::from_frame(&view)?;
                                if let Some(digest) =
                                    schema::profile_root_digest(view.kind, view.version, view.body)
                                {
                                    profile_roots.insert(frame_index, digest);
                                }
                                let count = view.child_count();
                                children_scratch.clear();
                                children_scratch.extend((0..count).map(|i| view.child(i).unwrap()));
                                roles_scratch.clear();
                                roles_scratch.resize(count, validation::Role::ANY);
                                let edge_start = edges.len();
                                let mut deferred_child = false;
                                for &child in &children_scratch {
                                    let child_idx = offsets
                                        .binary_search(&child.address.offset)
                                        .map_err(|_| {
                                            corrupt("reachable locator is not a top-level frame")
                                        })?;
                                    if spans[child_idx] != child.address.length {
                                        return Err(corrupt("reachable locator span"));
                                    }
                                    if ids[child_idx] != child.hash.0 {
                                        return Err(corrupt("frame expected ID"));
                                    }
                                    if matches!(states[child_idx], FrameStatus::Deferred) {
                                        deferred_child = true;
                                    }
                                    edges.push(child_idx as u32);
                                }
                                check_memory(offsets.len(), edges.len(), profile_roots.len())?;
                                if deferred_child {
                                    edges.truncate(edge_start);
                                    return Ok(FrameStatus::Deferred);
                                }
                                let parent = ObjectView {
                                    kind: view.kind,
                                    version: view.version,
                                    bytes: view.body,
                                    children: &children_scratch,
                                };
                                let mut profile_checks: Vec<(usize, [u8; 32])> = Vec::new();
                                schema::visit_core_roles(parent, |child_slot, role| {
                                    if let Some(required) = validation::Role::from_core(role) {
                                        return roles_scratch[child_slot].merge(required);
                                    }
                                    if let schema::CoreRole::Profile { namespace, version } = role {
                                        let child_idx = edges[edge_start + child_slot] as usize;
                                        profile_checks.push((
                                            child_idx,
                                            schema::profile_binding_digest(namespace, version),
                                        ));
                                        return roles_scratch[child_slot].merge(
                                            validation::Role::from_core(schema::CoreRole::Kinds(
                                                8, 8,
                                            ))
                                            .unwrap(),
                                        );
                                    }
                                    Ok(())
                                })?;
                                for (slot, &role) in roles_scratch.iter().enumerate() {
                                    let child_idx = edges[edge_start + slot] as usize;
                                    match states[child_idx] {
                                        FrameStatus::Decoded { fact, .. } => role.check(fact)?,
                                        // Let the reachability walk descend to `child_idx` so it
                                        // surfaces the exact original child error (Limit/Unsupported/Corrupt).
                                        FrameStatus::Failed => {}
                                        FrameStatus::Deferred => unreachable!(),
                                    }
                                }
                                for (child_idx, expected) in profile_checks {
                                    if matches!(states[child_idx], FrameStatus::Decoded { .. })
                                        && profile_roots.get(&child_idx) != Some(&expected)
                                    {
                                        return Err(corrupt(
                                            "profile declaration root binding mismatch",
                                        ));
                                    }
                                }
                                Ok(FrameStatus::Decoded {
                                    fact,
                                    canonical_len: view.canonical_len() as u32,
                                    edge_start,
                                    edge_len: count as u16,
                                })
                            })();
                            match status {
                                Ok(decoded) => states.push(decoded),
                                Err(error) => {
                                    frame_errors.insert(frame_index, error);
                                    states.push(FrameStatus::Failed);
                                }
                            }
                        }
                        Err(error) => {
                            frame_errors.insert(frame_index, error);
                            states.push(FrameStatus::Failed);
                        }
                    }
                }
                span
            };
            offset = offset
                .checked_add(span)
                .ok_or(Error::Limit("physical extent"))?;
        }
        if offset != end {
            return Err(corrupt("physical selected end"));
        }

        // Release sequential stream buffer before the tiny reachability walk.
        drop(stream);
        let Some(root) = self.reader.publication.map(|p| p.root) else {
            return Ok(ValidationReport::default());
        };
        let root_idx = offsets
            .binary_search(&root.address.offset)
            .map_err(|_| corrupt("reachable locator is not a top-level frame"))?;
        if spans[root_idx] != root.address.length {
            return Err(corrupt("reachable locator span"));
        }
        if ids[root_idx] != root.hash.0 {
            return Err(corrupt("frame expected ID"));
        }

        // Fast reachability DFS over the already-authenticated frame graph.
        // Only deferred frames (when unreachable frames exceeded max_decoded_bytes)
        // require fallback reads, and each such frame is still decoded at most once.
        let mut seen = vec![false; offsets.len()];
        let mut stack: Vec<(usize, usize)> = vec![(root_idx, 0)];
        let mut report = ValidationReport::default();
        let mut visited_edges = 0u64;
        while let Some((idx, depth)) = stack.pop() {
            if started.elapsed() > limits.max_elapsed {
                return Err(Error::Limit("validation elapsed work"));
            }
            if depth > limits.max_frames as usize || visited_edges >= limits.max_edges {
                return Err(Error::Limit("closure traversal"));
            }
            visited_edges += 1;
            if seen[idx] {
                continue;
            }
            seen[idx] = true;
            match states[idx] {
                FrameStatus::Decoded {
                    canonical_len,
                    edge_start,
                    edge_len,
                    ..
                } => {
                    report.objects += 1;
                    report.decoded_bytes = report
                        .decoded_bytes
                        .checked_add(u64::from(canonical_len))
                        .ok_or(Error::Limit("decoded bytes"))?;
                    if report.objects > limits.max_frames
                        || report.decoded_bytes > limits.max_decoded_bytes
                    {
                        return Err(Error::Limit("closure objects or bytes"));
                    }
                    let children = &edges[edge_start..edge_start + usize::from(edge_len)];
                    for &child_idx in children {
                        stack.push((child_idx as usize, depth + 1));
                    }
                }
                FrameStatus::Failed => {
                    return Err(frame_errors
                        .remove(&idx)
                        .unwrap_or_else(|| corrupt("reachable frame failed authentication")));
                }
                FrameStatus::Deferred => {
                    return self.validate_physical_live_sparse(limits);
                }
            }
        }
        Ok(report)
    }

    /// Fallback for live archives whose total length exceeds `max_source_bytes`
    /// (many unreachable generations) or whose unreachable frames tripped the
    /// sequential decoded-bytes cap. Scans headers/padding first, then verifies
    /// the reachable closure while caching compact `Fact` and `profile_root_digest`
    /// per authenticated frame so every reachable object is fetched and decoded
    /// at most once.
    fn validate_physical_live_sparse(
        &self,
        limits: &resources::Limits,
    ) -> Result<ValidationReport> {
        let started = std::time::Instant::now();
        let first = self.reader.first_record_offset();
        let end = self.reader.committed_end();
        let mut offset = first;
        let mut records = 0u64;
        let mut source_bytes = 0u64;
        let mut inventory = BTreeMap::<u64, (u32, [u8; 32])>::new();
        let charge_source = |used: &mut u64, amount: u64| -> Result<()> {
            *used = used
                .checked_add(amount)
                .ok_or(Error::Limit("validation source bytes"))?;
            if *used > limits.max_source_bytes {
                return Err(Error::Limit("validation source bytes"));
            }
            Ok(())
        };
        while offset < end {
            records = records
                .checked_add(1)
                .ok_or(Error::Limit("physical records"))?;
            if records > limits.max_frames {
                return Err(Error::Limit("physical records"));
            }
            if started.elapsed() > limits.max_elapsed {
                return Err(Error::Limit("validation elapsed work"));
            }
            if end - offset < 56 {
                return Err(corrupt("truncated physical record"));
            }
            let mut header = [0u8; 56];
            charge_source(&mut source_bytes, 56)?;
            self.source.read_exact_at(offset, &mut header)?;
            let span = if &header[..8] == b"SAC1END\0" {
                if self.reader.header.policy == LocatorPolicy::Sealed
                    && offset != self.reader.trailer_offset()
                {
                    return Err(corrupt("sealed stream has an extra trailer"));
                }
                if offset.checked_add(160).is_none_or(|n| n > end) {
                    return Err(corrupt("physical trailer crosses selected extent"));
                }
                let mut raw = [0u8; 160];
                raw[..56].copy_from_slice(&header);
                charge_source(&mut source_bytes, 160 - 56)?;
                self.source.read_exact_at(offset + 56, &mut raw[56..])?;
                let trailer = Trailer::decode(&raw, &self.reader.header, offset, end)?;
                if trailer.committed_end != offset + 160 {
                    return Err(corrupt("physical trailer extent"));
                }
                160u64
            } else {
                let span = wire::frame_span(&header)? as u64;
                if offset.checked_add(span).is_none_or(|n| n > end) {
                    return Err(corrupt("frame crosses selected extent"));
                }
                if inventory.len().saturating_add(1).saturating_mul(56) > limits.max_memory_bytes {
                    return Err(Error::Limit("validation inventory memory"));
                }
                inventory.insert(offset, (span as u32, header[16..48].try_into().unwrap()));
                let children = u16::from_le_bytes(header[6..8].try_into().unwrap()) as u64;
                let stored = wire::le32(&header, 8) as u64;
                let used = 56 + stored + 12 * children;
                let pad = span - used;
                if pad > 0 {
                    let mut bytes = [0u8; 7];
                    charge_source(&mut source_bytes, pad)?;
                    self.source
                        .read_exact_at(offset + used, &mut bytes[..pad as usize])?;
                    if bytes[..pad as usize].iter().any(|b| *b != 0) {
                        return Err(corrupt("physical frame padding"));
                    }
                }
                span
            };
            offset = offset
                .checked_add(span)
                .ok_or(Error::Limit("physical extent"))?;
        }
        if offset != end {
            return Err(corrupt("physical selected end"));
        }

        let mut stack: Vec<(ObjectRef, validation::Role, Option<[u8; 32]>, usize)> = self
            .reader
            .publication
            .map(|p| p.root)
            .into_iter()
            .map(|r| (r, validation::Role::ANY, None, 0usize))
            .collect();
        let mut facts =
            std::collections::HashMap::<ObjectRef, (validation::Fact, Option<[u8; 32]>)>::new();
        let mut frame_buf = Vec::<u8>::new();
        let mut decoder = wire::FrameDecoder::default();
        let mut children_scratch = Vec::<ObjectRef>::new();
        let mut roles_scratch = Vec::<validation::Role>::new();
        let mut profiles_scratch = Vec::<Option<[u8; 32]>>::new();
        let mut report = ValidationReport::default();
        let mut edges = 0u64;

        while let Some((r, required_role, required_profile, depth)) = stack.pop() {
            if started.elapsed() > limits.max_elapsed {
                return Err(Error::Limit("validation elapsed work"));
            }
            if depth > limits.max_frames as usize || edges >= limits.max_edges {
                return Err(Error::Limit("closure traversal"));
            }
            edges += 1;
            let (expected_span, expected_id) = inventory
                .get(&r.address.offset)
                .copied()
                .ok_or_else(|| corrupt("reachable locator is not a top-level frame"))?;
            if expected_span != r.address.length {
                return Err(corrupt("reachable locator span"));
            }
            if expected_id != r.hash.0 {
                return Err(corrupt("frame expected ID"));
            }
            if let Some(&(fact, profile_digest)) = facts.get(&r) {
                required_role.check(fact)?;
                if let Some(expected) = required_profile
                    && profile_digest != Some(expected)
                {
                    return Err(corrupt("profile declaration root binding mismatch"));
                }
                continue;
            }
            charge_source(&mut source_bytes, u64::from(r.address.length))?;
            frame_buf.resize(r.address.length as usize, 0);
            self.source
                .read_exact_at(r.address.offset, &mut frame_buf)?;
            let view = decoder.decode(r, &frame_buf, first, end)?;
            let fact = validation::Fact::from_frame(&view)?;
            let profile_digest = schema::profile_root_digest(view.kind, view.version, view.body);
            required_role.check(fact)?;
            if let Some(expected) = required_profile
                && profile_digest != Some(expected)
            {
                return Err(corrupt("profile declaration root binding mismatch"));
            }
            facts.insert(r, (fact, profile_digest));
            report.objects += 1;
            report.decoded_bytes = report
                .decoded_bytes
                .checked_add(view.canonical_len() as u64)
                .ok_or(Error::Limit("decoded bytes"))?;
            if report.objects > limits.max_frames || report.decoded_bytes > limits.max_decoded_bytes
            {
                return Err(Error::Limit("closure objects or bytes"));
            }
            let count = view.child_count();
            let resident = inventory
                .len()
                .saturating_mul(56)
                .saturating_add(facts.len().saturating_mul(96))
                .saturating_add(stack.len().saturating_add(count).saturating_mul(112));
            if resident > limits.max_memory_bytes {
                return Err(Error::Limit("closure index memory"));
            }
            if count == 0 {
                continue;
            }
            children_scratch.clear();
            children_scratch.extend((0..count).map(|i| view.child(i).unwrap()));
            roles_scratch.clear();
            roles_scratch.resize(count, validation::Role::ANY);
            profiles_scratch.clear();
            profiles_scratch.resize(count, None);
            let parent = ObjectView {
                kind: view.kind,
                version: view.version,
                bytes: view.body,
                children: &children_scratch,
            };
            schema::visit_core_roles(parent, |slot, role| {
                if let Some(required) = validation::Role::from_core(role) {
                    return roles_scratch[slot].merge(required);
                }
                if let schema::CoreRole::Profile { namespace, version } = role {
                    let digest = schema::profile_binding_digest(namespace, version);
                    if let Some(prev) = profiles_scratch[slot]
                        && prev != digest
                    {
                        return Err(corrupt("profile declaration root binding mismatch"));
                    }
                    profiles_scratch[slot] = Some(digest);
                    return roles_scratch[slot].merge(
                        validation::Role::from_core(schema::CoreRole::Kinds(8, 8)).unwrap(),
                    );
                }
                Ok(())
            })?;
            for i in 0..count {
                let child = children_scratch[i];
                if child
                    .address
                    .offset
                    .checked_add(u64::from(child.address.length))
                    .is_none_or(|child_end| child_end > r.address.offset)
                {
                    return Err(corrupt("closure child locator is not backward"));
                }
                stack.push((child, roles_scratch[i], profiles_scratch[i], depth + 1));
            }
        }
        Ok(report)
    }
}
impl<S: ReadAt> ObjectStore for PositionalStore<S> {
    fn get_verified_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.get_shared(r)
    }
    fn get(&self, r: ObjectRef) -> Result<CanonicalObject> {
        self.reader.get_at(&self.source, r)
    }
    fn put(&mut self, _: u16, _: u16, _: &[u8], _: &[ObjectRef]) -> Result<ObjectRef> {
        Err(Error::Unsupported("read-only store".into()))
    }
}

/// A complete file in memory, for tests and small archives.
#[derive(Clone)]
pub struct MemoryStore {
    bytes: Vec<u8>,
    header: Preamble,
    publication: Option<Publication>,
    recent: BTreeMap<ObjectHash, ObjectRef>,
    compression_level: i32,
    encoder: wire::FrameEncoder,
}
impl MemoryStore {
    /// An empty live file.
    pub fn new(header: Header) -> Self {
        Self::with_preamble(header.preamble().expect("valid live Header"))
    }
    /// An empty sealed archive. It accepts objects until its one publication.
    pub fn sealed() -> Self {
        Self::with_preamble(Preamble::sealed())
    }
    /// An empty file with the given preamble.
    pub fn with_preamble(header: Preamble) -> Self {
        let mut bytes = vec![0; header.first_record_offset() as usize];
        bytes[..128].copy_from_slice(&header.encode());
        Self {
            bytes,
            header,
            publication: None,
            recent: BTreeMap::new(),
            compression_level: 1,
            encoder: wire::FrameEncoder::default(),
        }
    }
    /// Open the bytes of a file. Fails if its publication needs recovery.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let reader = Reader::open_at(&bytes)?;
        if !reader.recovery_diagnostics.is_empty() {
            return Err(Error::RecoveryRequired);
        }
        let mut bytes = bytes;
        bytes.truncate(
            usize::try_from(reader.committed_end()).map_err(|_| Error::Limit("host offset"))?,
        );
        Ok(Self {
            bytes,
            header: reader.header,
            publication: reader.publication,
            recent: BTreeMap::new(),
            compression_level: 1,
            encoder: wire::FrameEncoder::default(),
        })
    }
    /// Zstandard level for new objects. Zero stores them as they are.
    pub fn set_compression_level(&mut self, level: i32) {
        self.compression_level = level;
    }
    /// The bytes of the file.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The selected publication.
    pub fn root(&self) -> Option<Publication> {
        self.publication
    }
    /// The structure of the file.
    pub fn reader(&self) -> Result<Reader> {
        Reader::open_at(&self.bytes)
    }
    fn append(&mut self, object: &CanonicalObject) -> Result<ObjectRef> {
        self.append_hashed(object, object.hash())
    }
    fn append_hashed(&mut self, object: &CanonicalObject, hash: ObjectHash) -> Result<ObjectRef> {
        if self.header.policy == LocatorPolicy::Sealed && self.publication.is_some() {
            return Err(Error::Unsupported(
                "sealed publication already complete".into(),
            ));
        }
        for child in &object.children {
            validate_address(
                child.address,
                self.header.first_record_offset(),
                self.bytes.len() as u64,
            )?;
        }
        let frame = self
            .encoder
            .encode_hashed(object, self.compression_level, hash)?;
        let r = ObjectRef {
            hash,
            address: ChunkAddress {
                offset: self.bytes.len() as u64,
                length: frame.len() as u32,
            },
        };
        self.bytes.extend_from_slice(frame);
        Ok(r)
    }
    /// Publish a snapshot in a new commit.
    pub fn publish(&mut self, snapshot: ObjectRef) -> Result<Publication> {
        let selected = self.get_verified_shared(snapshot)?;
        if selected.kind != 2 {
            return Err(corrupt("publication needs snapshot"));
        }
        validate_core_edges(&selected, |child| self.get_verified_shared(child))?;
        let body = cbor::encode(&cbor::Value::Array(vec![
            cbor::Value::Uint(0),
            cbor::Value::Null,
            cbor::Value::Null,
        ]));
        let commit = self.put(1, 1, &body, &[snapshot])?;
        self.publish_commit(commit)
    }
    /// Publish a commit that is stored already.
    pub fn publish_commit(&mut self, reference: ObjectRef) -> Result<Publication> {
        let control = self.get_verified_shared(reference)?;
        validate_core_edges(&control, |child| self.get_verified_shared(child))?;
        if control.kind != 1 {
            return Err(corrupt("publication needs commit"));
        }
        let body = cbor::decode(&control.bytes)?;
        let fields = schema::array(&body, 3)?;
        let selected = control.children[schema::uint(&fields[0])? as usize];
        let snapshot = self.get_verified_shared(selected)?;
        validate_core_edges(&snapshot, |child| self.get_verified_shared(child))?;
        if self.header.policy == LocatorPolicy::Sealed {
            if fields[2] != cbor::Value::Null {
                return Err(corrupt("sealed commit local data"));
            }
            if self.publication.is_some() {
                return Err(Error::Unsupported(
                    "sealed publication already complete".into(),
                ));
            }
            let bytes = pack_commit_at_level(
                self,
                reference,
                Vec::new(),
                resources::Limits::default(),
                self.compression_level,
            )?;
            let admitted = Reader::open_at(&bytes)?;
            let publication = admitted.publication.ok_or(Error::Missing)?;
            self.bytes = bytes;
            self.publication = Some(publication);
            self.recent.clear();
            return Ok(publication);
        }
        let mut commit = self.get(reference)?;
        if commit.kind != 1 {
            return Err(corrupt("publication needs commit"));
        }
        let body = cbor::decode(&commit.bytes)?;
        let fields = schema::array(&body, 3)?;
        let index = schema::uint(&fields[0])? as usize;
        if self.header.policy == LocatorPolicy::Sealed && fields[2] != cbor::Value::Null {
            return Err(corrupt("sealed local data"));
        }
        let snapshot = self.get(commit.children[index])?;
        if snapshot.kind != 2 {
            return Err(corrupt("publication needs snapshot"));
        }
        if snapshot.canonical_len() > 16384 || commit.canonical_len() > 16384 {
            return Err(Error::Limit("control object"));
        }
        commit.children[index] = self.append(&snapshot)?;
        let root = self.append(&commit)?;
        let generation = self.publication.map_or(Ok(1), |p| {
            p.generation
                .checked_add(1)
                .ok_or(Error::Limit("generation"))
        })?;
        let trailer_offset = self.bytes.len() as u64;
        let trailer = Trailer {
            preamble_digest: self.header.digest(),
            generation,
            committed_end: trailer_offset + 160,
            commit: root,
        };
        self.bytes.extend(trailer.encode());
        if self.header.policy == LocatorPolicy::Live {
            let slot = Slot {
                preamble_digest: self.header.digest(),
                generation,
                trailer_offset,
                trailer_digest: trailer.digest(),
            };
            let at = (1 + generation as usize % 2) * PAGE_SIZE;
            self.bytes[at..at + PAGE_SIZE].copy_from_slice(&slot.encode());
        }
        let publication = Publication {
            generation,
            root,
            committed_end: trailer.committed_end,
        };
        self.publication = Some(publication);
        Ok(publication)
    }
    /// Read and check everything that the publication reaches.
    pub fn validate(&self) -> Result<ValidationReport> {
        validate_closure(self, self.publication.map(|p| p.root))
    }
}
impl ObjectStore for MemoryStore {
    fn get_verified_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.get_shared(r)
    }
    fn get(&self, r: ObjectRef) -> Result<CanonicalObject> {
        validate_address(
            r.address,
            self.header.first_record_offset(),
            self.bytes.len() as u64,
        )?;
        let at = usize::try_from(r.address.offset).map_err(|_| Error::Limit("host offset"))?;
        decode_frame(
            r,
            &self.bytes[at..at + r.address.length as usize],
            self.header.first_record_offset(),
            self.bytes.len() as u64,
        )
    }
    fn put(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        schema::validate_core_shape(kind, version, bytes, children.len())?;
        for child in children {
            self.get(*child)?;
        }
        let hash = CanonicalObject::hash_parts(kind, version, bytes, children);
        if let Some(r) = self.recent.get(&hash) {
            return Ok(*r);
        }
        let object = CanonicalObject {
            kind,
            version,
            bytes: bytes.to_vec(),
            children: children.to_vec(),
        };
        let r = self.append_hashed(&object, hash)?;
        if self.recent.len() >= 4096 {
            self.recent.clear();
        }
        self.recent.insert(hash, r);
        Ok(r)
    }
}

/// Bounds on a walk through an object graph.
#[derive(Clone, Debug)]
pub struct TraversalLimits {
    /// Distinct objects.
    pub max_objects: u64,
    /// Canonical bytes.
    pub max_decoded_bytes: u64,
    /// Links between objects.
    pub max_edges: u64,
    /// Graph depth, independent of resource path depth. The finite object and
    /// index budgets usually bind first; traversal uses no Rust recursion.
    pub max_depth: usize,
    /// Memory reserved for traversal indexes; decoded object buffers are separate.
    pub max_index_bytes: usize,
}
impl Default for TraversalLimits {
    fn default() -> Self {
        Self {
            max_objects: 1_000_000,
            max_decoded_bytes: 64 << 30,
            max_edges: 8_000_000,
            max_depth: 1_000_000,
            max_index_bytes: 16 * 1024 * 1024,
        }
    }
}
/// What a validation covered.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    /// Objects that were checked.
    pub objects: u64,
    /// Canonical bytes that were decoded and hashed.
    pub decoded_bytes: u64,
}
/// Check every object that `root` reaches, within the default limits.
pub fn validate_closure<S: ObjectStore + ?Sized>(
    store: &S,
    root: Option<ObjectRef>,
) -> Result<ValidationReport> {
    let mut stack: Vec<_> = root.into_iter().map(|r| (r, 0)).collect();
    let mut seen = BTreeSet::new();
    let mut report = ValidationReport::default();
    let limits = TraversalLimits::default();
    let mut edges = 0;
    while let Some((r, depth)) = stack.pop() {
        if depth > limits.max_depth || edges >= limits.max_edges {
            return Err(Error::Limit("closure traversal"));
        }
        edges += 1;
        let object = store.get_verified_shared(r)?;
        validate_core_edges(&object, |child| store.get_verified_shared(child))?;
        if !seen.insert(r) {
            continue;
        }
        report.objects += 1;
        report.decoded_bytes = report
            .decoded_bytes
            .checked_add(object.canonical_len() as u64)
            .ok_or(Error::Limit("decoded bytes"))?;
        if report.objects > limits.max_objects || report.decoded_bytes > limits.max_decoded_bytes {
            return Err(Error::Limit("closure objects or bytes"));
        }
        if seen
            .len()
            .saturating_add(stack.len())
            .saturating_add(object.children.len())
            .saturating_mul(128)
            > limits.max_index_bytes
        {
            return Err(Error::Limit("closure index memory"));
        }
        for child in &object.children {
            if child
                .address
                .offset
                .checked_add(u64::from(child.address.length))
                .is_none_or(|end| end > r.address.offset)
            {
                return Err(corrupt("closure child locator is not backward"));
            }
        }
        stack.extend(object.children.iter().copied().map(|r| (r, depth + 1)));
    }
    Ok(report)
}
/// Copy an object and everything that it reaches, and return its new reference.
pub fn copy_closure<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
    source: &S,
    destination: &mut D,
    root: ObjectRef,
) -> Result<ObjectRef> {
    copy_closure_with_cache(source, destination, root, &mut BTreeMap::new())
}
/// Like [`copy_closure`]. `copied` remembers objects between calls, so that
/// they are copied once.
pub fn copy_closure_with_cache<S: ObjectStore + ?Sized, D: ObjectStore + ?Sized>(
    source: &S,
    destination: &mut D,
    root: ObjectRef,
    copied: &mut BTreeMap<ObjectHash, ObjectRef>,
) -> Result<ObjectRef> {
    let mut pending = vec![(root, false, 0usize)];
    let mut active = BTreeSet::new();
    let mut completed = BTreeSet::new();
    let limits = TraversalLimits::default();
    let mut visits = 0u64;
    let mut decoded_bytes = 0u64;
    while let Some((reference, expanded, depth)) = pending.pop() {
        visits = visits.checked_add(1).ok_or(Error::Limit("copy visits"))?;
        if visits > limits.max_edges || depth > limits.max_depth {
            return Err(Error::Limit("copy traversal"));
        }
        if expanded {
            active.remove(&reference.hash);
            completed.insert(reference);
            if copied.contains_key(&reference.hash) {
                continue;
            }
        } else if completed.contains(&reference) {
            continue;
        } else if !active.insert(reference.hash) {
            return Err(corrupt("copy graph cycle"));
        }
        let object = source.get_verified_shared(reference)?;
        decoded_bytes = decoded_bytes
            .checked_add(object.canonical_len() as u64)
            .ok_or(Error::Limit("copy decoded bytes"))?;
        if decoded_bytes > limits.max_decoded_bytes || copied.len() as u64 >= limits.max_objects {
            return Err(Error::Limit("copy objects or bytes"));
        }
        if copied
            .len()
            .saturating_add(completed.len())
            .saturating_add(active.len())
            .saturating_add(pending.len())
            .saturating_add(object.children.len() + 1)
            .saturating_mul(128)
            > limits.max_index_bytes
        {
            return Err(Error::Limit("copy index memory"));
        }
        if expanded {
            let children = object
                .children
                .iter()
                .map(|r| copied.get(&r.hash).copied().ok_or(Error::Missing))
                .collect::<Result<Vec<_>>>()?;
            let result = destination.put(object.kind, object.version, &object.bytes, &children)?;
            if result.hash != reference.hash {
                return Err(corrupt("copy identity"));
            }
            copied.insert(reference.hash, result);
        } else {
            validate_core_edges(&object, |child| source.get_verified_shared(child))?;
            for child in &object.children {
                if child
                    .address
                    .offset
                    .checked_add(u64::from(child.address.length))
                    .is_none_or(|end| end > reference.address.offset)
                {
                    return Err(corrupt("copy child locator is not backward"));
                }
            }
            pending.push((reference, true, depth));
            pending.extend(object.children.iter().rev().map(|r| (*r, false, depth + 1)));
        }
    }
    copied.get(&root.hash).copied().ok_or(Error::Missing)
}
/// An order for the objects of a compacted file.
#[derive(Default, Clone, Debug)]
pub struct CompactionLayout {
    /// Objects to place together at the front, for a fast start.
    pub front: Vec<ObjectHash>,
    /// Groups of objects to place next to each other.
    pub bundles: Vec<Vec<ObjectHash>>,
}
/// Where the parts of a [`CompactionLayout`] ended up.
#[derive(Default, Clone, Debug)]
pub struct CompactionRanges {
    /// Ranges of the front.
    pub front: Vec<ReadRequest>,
    /// One range for each bundle.
    pub bundles: Vec<ReadRequest>,
}

/// Forward-only destination for an already traversed, children-first closure.
pub struct SealedWriter<W: Write> {
    output: W,
    end: u64,
    last: Option<(ObjectRef, u16, usize)>,
    compression_level: i32,
    encoder: wire::FrameEncoder,
}
/// Encoding policy for a sealed copy. Preserving source encoding is explicit:
/// canonical identity does not prescribe a compressor implementation or level.
#[derive(Clone, Copy, Debug)]
pub struct SealingOptions {
    /// Zstandard level for objects that are encoded again. Zero stores them
    /// raw.
    pub compression_level: i32,
    /// Reuse authenticated raw or compressed source payloads when available.
    /// The selected level applies to objects without an encoded capability.
    pub preserve_source_encoding: bool,
}
impl Default for SealingOptions {
    fn default() -> Self {
        Self {
            compression_level: 1,
            preserve_source_encoding: false,
        }
    }
}
impl<W: Write> SealedWriter<W> {
    /// Begin a sealed archive on `output`.
    pub fn new(mut output: W) -> Result<Self> {
        output.write_all(&Preamble::sealed().encode())?;
        Ok(Self::after_prefix(output, 128))
    }
    // Internal continuation after a caller has copied a validated sealed frame
    // prefix. Keep workspace initialization here rather than in sibling modules.
    pub(super) fn after_prefix(output: W, end: u64) -> Self {
        Self {
            output,
            end,
            last: None,
            compression_level: 1,
            encoder: wire::FrameEncoder::default(),
        }
    }
    /// Zstandard level for new objects. Zero stores them as they are.
    pub fn set_compression_level(&mut self, level: i32) {
        self.compression_level = level;
    }
    /// Opt into retaining exact authenticated source payload encodings.
    /// Unavailable encodings use this writer's configured compression level.
    pub fn set_preserve_source_encoding(&mut self, preserve: bool) {
        self.encoder.preserve_source_encoding = preserve;
    }
    /// Commit the snapshot and end the archive.
    pub fn finish(self, snapshot: ObjectRef) -> Result<W> {
        self.finish_attested(snapshot, None)
    }
    /// Like [`Self::finish`], with a stored catalogue of attestations.
    pub fn finish_attested(
        mut self,
        snapshot: ObjectRef,
        attestations: Option<ObjectRef>,
    ) -> Result<W> {
        match self.last {
            Some((reference, 2, length)) if reference == snapshot && length <= 16384 => {}
            _ => return Err(corrupt("sealed snapshot must be last control object")),
        }
        let mut children = vec![snapshot];
        let att = if let Some(reference) = attestations {
            children.push(reference);
            cbor::Value::Uint(1)
        } else {
            cbor::Value::Null
        };
        let body = cbor::encode(&cbor::Value::Array(vec![
            cbor::Value::Uint(0),
            att,
            cbor::Value::Null,
        ]));
        let commit = self.put(1, 1, &body, &children)?;
        let end = self.end.checked_add(160).ok_or(Error::Limit("file size"))?;
        self.output.write_all(
            &Trailer {
                preamble_digest: Preamble::sealed().digest(),
                generation: 1,
                committed_end: end,
                commit,
            }
            .encode(),
        )?;
        self.output.flush()?;
        Ok(self.output)
    }
    fn write_object(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
        hash: ObjectHash,
        encoded: Option<EncodedPayload<'_>>,
    ) -> Result<ObjectRef> {
        for child in children {
            validate_address(child.address, 128, self.end)?;
        }
        let frame = if let Some(encoded) = encoded.filter(|_| self.encoder.preserve_source_encoding)
        {
            self.encoder.encode_payload(
                kind,
                8 + children.len() * 32 + bytes.len(),
                children,
                hash,
                encoded,
            )?
        } else {
            self.encoder.encode_parts(
                kind,
                version,
                bytes,
                children,
                self.compression_level,
                hash,
            )?
        };
        let reference = ObjectRef {
            hash,
            address: ChunkAddress {
                offset: self.end,
                length: frame.len() as u32,
            },
        };
        self.end = self
            .end
            .checked_add(frame.len() as u64)
            .ok_or(Error::Limit("file size"))?;
        self.output.write_all(frame)?;
        self.last = Some((reference, kind, 8 + 32 * children.len() + bytes.len()));
        Ok(reference)
    }
}
impl<W: Write> ObjectStore for SealedWriter<W> {
    fn preserves_source_encoding(&self) -> bool {
        self.encoder.preserve_source_encoding
    }
    fn get(&self, _: ObjectRef) -> Result<CanonicalObject> {
        Err(Error::Unsupported("forward writer has no readback".into()))
    }
    fn put(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        check_input(bytes, children)?;
        let hash = CanonicalObject::hash_parts(kind, version, bytes, children);
        self.write_object(kind, version, bytes, children, hash, None)
    }
    fn put_verified(
        &mut self,
        source: &VerifiedObject,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.put_verified_view(&source.view(), children)
    }
    fn put_verified_view(
        &mut self,
        source: &VerifiedObjectView<'_>,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        source.validate_children(children)?;
        let object = source.object();
        // The ordinary policy retains the configured codec and level. Reuse
        // requires the explicit preserve-source policy and an authenticated
        // capability, never a claim that source bytes used the same encoder.
        self.write_object(
            object.kind,
            object.version,
            object.bytes,
            children,
            source.hash,
            source.encoded,
        )
    }
}
/// Copy the complete snapshot closure into a sealed forward-only representation.
pub fn pack_snapshot<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    snapshot: ObjectRef,
    output: W,
) -> Result<W> {
    pack_snapshot_with_limits(source, snapshot, output, resources::Limits::default())
}
/// Write a snapshot as a sealed archive, within the given limits.
pub fn pack_snapshot_with_limits<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    snapshot: ObjectRef,
    output: W,
    limits: resources::Limits,
) -> Result<W> {
    pack_snapshot_with_options(source, snapshot, output, limits, SealingOptions::default())
}
/// Write a snapshot as a sealed archive with an explicit encoding policy.
pub fn pack_snapshot_with_options<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    snapshot: ObjectRef,
    output: W,
    limits: resources::Limits,
    options: SealingOptions,
) -> Result<W> {
    let object = source.get(snapshot)?;
    if object.kind != 2 || object.version != 1 {
        return Err(corrupt("pack needs snapshot"));
    }
    let mut writer = SealedWriter::new(output)?;
    writer.set_compression_level(options.compression_level);
    writer.set_preserve_source_encoding(options.preserve_source_encoding);
    let copied = resources::copy_snapshot(source, &mut writer, snapshot, limits)?;
    writer.finish(copied)
}
/// Preserve portable attestations while removing the live-local commit attachment.
pub fn pack_commit<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    commit: ObjectRef,
    output: W,
) -> Result<W> {
    pack_commit_with_limits(source, commit, output, resources::Limits::default())
}
/// Write a commit, with its attestations, as a sealed archive.
pub fn pack_commit_with_limits<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    commit: ObjectRef,
    output: W,
    limits: resources::Limits,
) -> Result<W> {
    pack_commit_at_level(source, commit, output, limits, 1)
}
fn pack_commit_at_level<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    commit: ObjectRef,
    output: W,
    limits: resources::Limits,
    level: i32,
) -> Result<W> {
    pack_commit_with_options(
        source,
        commit,
        output,
        limits,
        SealingOptions {
            compression_level: level,
            ..SealingOptions::default()
        },
    )
}
/// Seal a commit with an explicit encoding policy. Resource and graph checks
/// are identical to `pack_commit_with_limits`.
pub fn pack_commit_with_options<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    commit: ObjectRef,
    output: W,
    limits: resources::Limits,
    options: SealingOptions,
) -> Result<W> {
    pack_commit_impl(source, commit, output, limits, options, None)
}
fn pack_commit_impl<S: ObjectStore + ?Sized, W: Write>(
    source: &S,
    commit: ObjectRef,
    output: W,
    limits: resources::Limits,
    options: SealingOptions,
    verification: Option<(ObjectRef, resources::Budget)>,
) -> Result<W> {
    let object = source.get(commit)?;
    validate_core_object(&object)?;
    if object.kind != 1 || object.version != 1 {
        return Err(corrupt("pack needs commit"));
    }
    let body = cbor::decode(&object.bytes)?;
    let fields = schema::array(&body, 3)?;
    let snapshot = object.children[schema::uint(&fields[0])? as usize];
    let verification = verification
        .map(|(expected, budget)| {
            if expected != snapshot {
                return Err(corrupt("Commit does not select this snapshot"));
            }
            Ok(budget)
        })
        .transpose()?;
    let mut writer = SealedWriter::new(output)?;
    writer.set_compression_level(options.compression_level);
    writer.set_preserve_source_encoding(options.preserve_source_encoding);
    let att = if fields[1] == cbor::Value::Null {
        None
    } else {
        let reference = object.children[schema::uint(&fields[1])? as usize];
        let att = source.get(reference)?;
        if att.kind != 9 || att.version != 1 {
            return Err(corrupt("attestation kind"));
        }
        Some(writer.put(att.kind, att.version, &att.bytes, &att.children)?)
    };
    let copied = resources::copy_snapshot_with_verification(
        source,
        &mut writer,
        snapshot,
        limits,
        verification,
    )?;
    writer.finish_attested(copied, att)
}

#[cfg(test)]
mod tests;
