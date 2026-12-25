//! Sealed Artifact Container (SAC): files that can prove every byte.
//!
//! An archive holds a tree of named files as objects that name each other by
//! BLAKE3 hash. A reader checks each object that it touches, so it can read a
//! part of a large archive, also from a server, and still know that the part is
//! right. The same format holds live files, which one process can change
//! durably while others read.
//!
//! ```
//! use sac::{
//!     MemoryStore,
//!     resources::{ArchiveBuilder, ArchiveReader, Limits, path_from_str},
//! };
//!
//! # fn main() -> sac::Result<()> {
//! let mut store = MemoryStore::sealed();
//! let mut builder = ArchiveBuilder::new(&mut store);
//! builder.add_file(&path_from_str("docs/hello.txt")?, b"Hello, SAC")?;
//! let snapshot = builder.finish()?;
//! store.publish(snapshot)?;
//!
//! // `store.as_bytes()` is a complete archive. Write it to a file or send it.
//! let store = MemoryStore::from_bytes(store.as_bytes().to_vec())?;
//! let snapshot = store.reader()?.snapshot().ok_or(sac::Error::Missing)?;
//! let archive = ArchiveReader::open(&store, snapshot, Limits::default())?;
//! let text = archive.read_range(&path_from_str("docs/hello.txt")?, 7, 3)?;
//! assert_eq!(text, b"SAC");
//! # Ok(())
//! # }
//! ```
//!
//! - [`resources`]: build and read trees of files
//! - [`NativeStore`] and [`NativeReader`]: files on disk
//! - [`v1::native::MemtableStore`]: a durable key-value store
//! - [`profiles`]: declare and check what the content means to an application
//! - [`v1::attestation`]: signed statements about a snapshot
//! - [`recovery`]: parity that repairs damaged files
//! - `v1::http`: read parts of an archive from a server
//!
//! Hashes show that data is unchanged, not who made it. `specs/01-sac-core-v1.md`
//! in the repository defines the format.
#![warn(missing_docs)]

#[cfg(feature = "native")]
pub mod cli;
/// Version 1 of the format, which is the current one.
pub mod v1;
#[cfg(feature = "native")]
pub use v1::native::*;
pub use v1::{
    BOOTSTRAP_SIZE, BULK_COMPRESSION_LEVEL, CanonicalObject, ChunkAddress, CompactionLayout,
    CompactionRanges, Error, Header, LocatorPolicy, MAX_CHUNK_SIZE, MemoryStore, ObjectHash,
    ObjectRef, ObjectStore, ObjectView, PAGE_SIZE, PhysicalReadScope, PositionalStore, Preamble,
    PreparedObject, Publication, ReadAt, ReadRequest, ReadStatistics, Reader, Result,
    RewriteSource, SealedWriter, SealingOptions, Slot, Trailer, TraversalLimits, ValidationReport,
    VerifiedObject, VerifiedObjectView, cbor, copy_closure, copy_closure_with_cache, indexed_table,
    pack_commit, pack_commit_with_limits, pack_commit_with_options, pack_snapshot,
    pack_snapshot_with_limits, pack_snapshot_with_options, profiles, recovery, resources,
    validate_closure, validate_core_edges, validate_core_object,
};

pub use v1::resources::{LiveMap, LiveMapOptions, LiveMapReader};
