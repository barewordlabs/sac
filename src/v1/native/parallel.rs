//! Whole-archive authentication of sealed files on several threads.
//!
//! Every frame is decoded once, in any order. A frame's children come earlier
//! in the file, so a role that depends on a child waits only for frames that
//! some thread has already taken.
//!
//! Success implies that `validate_with_limits` succeeds, and that the graph
//! walk of `ArchiveReader::verify_commit` does. The reverse does not hold,
//! because this pass also covers frames that the commit does not reach.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};

/// Bytes of whole frames that one thread takes at a time.
const BLOCK: u64 = 1 << 20;

/// The physical frames of a sealed file, in order.
struct Frames<'a> {
    file: &'a File,
    io: &'a PhysicalCounters,
    first: u64,
    end: u64,
    offsets: Vec<u64>,
    /// Object IDs from the frame headers, or none if they need too much memory.
    ids: Vec<[u8; 32]>,
    /// First frame of every block, followed by the frame count.
    blocks: Vec<usize>,
    /// A frame's encoded fact plus one, or zero before it is authenticated.
    facts: Vec<AtomicU32>,
}

impl Frames<'_> {
    fn span(&self, index: usize) -> u64 {
        self.offsets.get(index + 1).unwrap_or(&self.end) - self.offsets[index]
    }

    /// The frame that a locator names. Its header must hold the expected ID,
    /// which the thread that decodes the frame compares with its content.
    fn find(&self, reference: ObjectRef) -> Result<usize> {
        let index = self
            .offsets
            .binary_search(&reference.address.offset)
            .map_err(|_| corrupt("reachable locator is not a top-level frame"))?;
        if self.span(index) != u64::from(reference.address.length) {
            return Err(corrupt("reachable locator span"));
        }
        let id = match self.ids.get(index) {
            Some(id) => *id,
            None => {
                let mut id = [0; 32];
                let offset = reference.address.offset + 16;
                counted_read_at(self.file, &mut id, offset, self.io, ReadClass::Metadata)?;
                id
            }
        };
        if id != reference.hash.0 {
            return Err(corrupt("frame expected ID"));
        }
        Ok(index)
    }

    fn check(&self, index: usize, role: validation::Role) -> Result<bool> {
        match self.facts[index].load(Relaxed) {
            0 => Ok(false),
            fact => {
                role.check(validation::Fact::decode(&(fact - 1).to_le_bytes()))?;
                Ok(true)
            }
        }
    }
}

#[derive(Default)]
struct Totals {
    decoded: AtomicU64,
    edges: AtomicU64,
    auxiliary_memory: AtomicUsize,
    stop: AtomicBool,
}

fn add(total: &AtomicU64, amount: u64, limit: u64, label: &'static str) -> Result<()> {
    let before = total.fetch_add(amount, Relaxed);
    if before.saturating_add(amount) > limit {
        return Err(Error::Limit(label));
    }
    Ok(())
}

fn add_memory(total: &AtomicUsize, amount: usize, limit: usize) -> Result<()> {
    let before = total.fetch_add(amount, Relaxed);
    if before.saturating_add(amount) > limit {
        return Err(Error::Limit("validation auxiliary memory"));
    }
    Ok(())
}

/// Buffers that one thread reuses for every block.
#[derive(Default)]
struct Scratch {
    bytes: Vec<u8>,
    decoder: wire::FrameDecoder,
    children: Vec<ObjectRef>,
    roles: Vec<validation::Role>,
}

/// Per-worker deferred checks and authenticated profile root digests, returned
/// once per worker without shared-lock contention or duplicate frame reads.
#[derive(Default)]
struct WorkerOutput {
    deferred_roles: Vec<(usize, validation::Role)>,
    deferred_profiles: Vec<(usize, [u8; 32])>,
    found_profiles: Vec<(usize, [u8; 32])>,
}

fn authenticate_block(
    frames: &Frames<'_>,
    block: usize,
    scratch: &mut Scratch,
    limits: &resources::Limits,
    totals: &Totals,
    output: &mut WorkerOutput,
) -> Result<()> {
    let Scratch {
        bytes,
        decoder,
        children,
        roles,
    } = scratch;
    let aux_limit = limits.max_memory_bytes.max(64 * 1024);
    let range = frames.blocks[block]..frames.blocks[block + 1];
    let start = frames.offsets[range.start];
    let last = range.end - 1;
    let length = frames.offsets[last] + frames.span(last) - start;
    bytes.resize(length as usize, 0);
    counted_read_at(frames.file, bytes, start, frames.io, ReadClass::Object)?;
    for index in range {
        let offset = frames.offsets[index];
        let at = (offset - start) as usize;
        let frame = &bytes[at..at + frames.span(index) as usize];
        let reference = ObjectRef {
            hash: ObjectHash(frame[16..48].try_into().unwrap()),
            address: ChunkAddress {
                offset,
                length: frame.len() as u32,
            },
        };
        let view = decoder.decode(reference, frame, frames.first, frames.end)?;
        add(
            &totals.decoded,
            view.canonical_len() as u64,
            limits.max_decoded_bytes,
            "validation decoded bytes",
        )?;
        add(
            &totals.edges,
            view.child_count() as u64,
            limits.max_edges,
            "validation graph edges",
        )?;
        let fact = validation::Fact::from_frame(&view)?;
        frames.facts[index].store(u32::from_le_bytes(fact.encode()) + 1, Relaxed);
        if let Some(digest) = schema::profile_root_digest(view.kind, view.version, view.body) {
            add_memory(
                &totals.auxiliary_memory,
                size_of::<(usize, [u8; 32])>(),
                aux_limit,
            )?;
            output.found_profiles.push((index, digest));
        }
        if view.child_count() == 0 {
            continue;
        }
        children.clear();
        children.extend((0..view.child_count()).map(|child| view.child(child).unwrap()));
        roles.clear();
        roles.resize(children.len(), validation::Role::ANY);
        let parent = ObjectView {
            kind: view.kind,
            version: view.version,
            bytes: view.body,
            children,
        };
        schema::visit_core_roles(parent, |child, role| {
            // The resource graph walk has this bound, and closure validation
            // leaves it to that walk.
            if let schema::CoreRole::Bytes(length) = role
                && !(1..=(MAX_CHUNK_SIZE - 8) as u64).contains(&length)
            {
                return Err(corrupt("extent byte length"));
            }
            if let Some(required) = validation::Role::from_core(role) {
                return roles[child].merge(required);
            }
            // Profile bindings are verified against the compact digest recorded
            // when the kind-8 child frame itself is authenticated once, never by
            // re-reading or re-decompressing the child frame from disk.
            if let schema::CoreRole::Profile { namespace, version } = role {
                let child_index = frames.find(parent.children[child])?;
                add_memory(
                    &totals.auxiliary_memory,
                    size_of::<(usize, [u8; 32])>(),
                    aux_limit,
                )?;
                output.deferred_profiles.push((
                    child_index,
                    schema::profile_binding_digest(namespace, version),
                ));
                return roles[child]
                    .merge(validation::Role::from_core(schema::CoreRole::Kinds(8, 8)).unwrap());
            }
            Ok(())
        })?;
        for (child, role) in children.iter().zip(roles.iter()) {
            let child = frames.find(*child)?;
            if !frames.check(child, *role)? {
                add_memory(
                    &totals.auxiliary_memory,
                    size_of::<(usize, validation::Role)>(),
                    aux_limit,
                )?;
                output.deferred_roles.push((child, *role));
            }
        }
    }
    Ok(())
}

/// Authenticate every frame of a sealed file, and every edge between them.
fn authenticate(
    file: &File,
    reader: &Reader,
    io: &PhysicalCounters,
    limits: &resources::Limits,
    threads: usize,
    advance: &(dyn Fn(u64) + Sync),
) -> Result<ValidationReport> {
    let started = Instant::now();
    let (first, end) = (reader.first_record_offset(), reader.trailer_offset());
    if reader.header.policy != wire::LocatorPolicy::Sealed {
        return Err(Error::Unsupported(
            "parallel validation of a live file".into(),
        ));
    }
    if reader.committed_end() > limits.max_source_bytes {
        return Err(Error::Limit("validation source bytes"));
    }
    let mut frames = Frames {
        file,
        io,
        first,
        end,
        offsets: Vec::new(),
        ids: Vec::new(),
        blocks: Vec::new(),
        facts: Vec::new(),
    };
    // Find the frame boundaries. Their contents are checked in parallel.
    let mut window = ValidationWindow::default();
    let mut source = 0;
    let (mut offset, mut block_end) = (first, first);
    let mut keep_ids = true;
    while offset < end {
        let count = frames.offsets.len();
        if count as u64 >= limits.max_frames || count.saturating_mul(16) > limits.max_memory_bytes {
            return Err(Error::Limit("physical records"));
        }
        if keep_ids && count.saturating_mul(48) > limits.max_memory_bytes {
            keep_ids = false;
            frames.ids = Vec::new();
        }
        if offset >= block_end {
            if started.elapsed() > limits.max_elapsed {
                return Err(Error::Limit("validation elapsed work"));
            }
            frames.blocks.push(count);
            block_end = offset + BLOCK;
        }
        let mut header = [0; wire::FRAME];
        window.read(file, io, offset, end, &mut header, &mut source, u64::MAX)?;
        frames.offsets.push(offset);
        if keep_ids {
            frames.ids.push(header[16..48].try_into().unwrap());
        }
        offset = offset
            .checked_add(wire::frame_span(&header)? as u64)
            .filter(|next| *next <= end)
            .ok_or_else(|| corrupt("frame crosses selected extent"))?;
    }
    frames.blocks.push(frames.offsets.len());
    frames
        .facts
        .resize_with(frames.offsets.len(), AtomicU32::default);
    let frames = frames;
    let root = reader.publication.ok_or(Error::Missing)?.root;
    frames.find(root)?;

    let totals = Totals::default();
    let next = AtomicUsize::new(0);
    let work = || -> Result<WorkerOutput> {
        let (mut scratch, mut output) = (Scratch::default(), WorkerOutput::default());
        while !totals.stop.load(Relaxed) {
            let block = next.fetch_add(1, Relaxed);
            if block + 1 >= frames.blocks.len() {
                break;
            }
            let result = if started.elapsed() > limits.max_elapsed {
                Err(Error::Limit("validation elapsed work"))
            } else {
                authenticate_block(&frames, block, &mut scratch, limits, &totals, &mut output)
            };
            if result.is_err() {
                totals.stop.store(true, Relaxed);
                result?;
            }
            let bound = |row: usize| frames.offsets.get(row).copied().unwrap_or(end);
            advance(bound(frames.blocks[block + 1]) - bound(frames.blocks[block]));
        }
        Ok(output)
    };
    let threads = threads.clamp(1, frames.blocks.len().max(1));
    let outputs = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
        threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    // Every fact and profile root digest is present now, because every thread
    // finished. Verify kind/role constraints first so a non-kind-8 child
    // reports the kind error before profile-binding mismatch.
    let mut profile_roots = std::collections::HashMap::new();
    let mut deferred_profiles = Vec::new();
    for output in outputs {
        for (child, role) in output.deferred_roles {
            if !frames.check(child, role)? {
                return Err(corrupt("reachable frame was not authenticated"));
            }
        }
        for (index, digest) in output.found_profiles {
            profile_roots.insert(index, digest);
        }
        deferred_profiles.extend(output.deferred_profiles);
    }
    let kind8 = validation::Role::from_core(schema::CoreRole::Kinds(8, 8)).unwrap();
    for (child, expected) in deferred_profiles {
        if !frames.check(child, kind8)? {
            return Err(corrupt("reachable frame was not authenticated"));
        }
        if profile_roots.get(&child) != Some(&expected) {
            return Err(corrupt("profile declaration root binding mismatch"));
        }
    }
    Ok(ValidationReport {
        objects: frames.offsets.len() as u64,
        decoded_bytes: totals.decoded.into_inner(),
    })
}

impl NativeReader {
    /// Authenticate every physical frame of a sealed archive and every edge
    /// between frames, on up to `threads` threads. The report counts all
    /// frames.
    ///
    /// Success covers everything that `validate_with_limits` checks and the
    /// object graph that `ArchiveReader::verify_commit` walks. A caller still
    /// needs `ArchiveReader::verify_commit_namespace` for resource geometry.
    /// An error does not prove that the commit is invalid: the problem can be
    /// in a frame that the commit does not reach. Those methods decide then.
    ///
    /// `advance` receives the number of archive bytes that each finished step
    /// covered, from several threads.
    pub fn validate_sealed(
        &self,
        limits: &resources::Limits,
        threads: usize,
        advance: &(dyn Fn(u64) + Sync),
    ) -> Result<ValidationReport> {
        authenticate(&self.file, &self.reader, &self.io, limits, threads, advance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::cbor::{Value, encode};
    use crate::v1::resources::{ArchiveBuilder, ArchiveReader, Limits, Profile, path_from_str};

    struct Outcome {
        parallel: Result<ValidationReport>,
        serial: Result<()>,
    }

    /// Both validations of the same bytes, or `None` if they do not open.
    fn compare(path: &Path, bytes: &[u8]) -> Option<Outcome> {
        std::fs::write(path, bytes).unwrap();
        let reader = NativeReader::open(path).ok()?;
        let limits = Limits::default();
        let serial = || -> Result<()> {
            reader.validate_with_limits(&limits)?;
            let snapshot = reader.reader().snapshot().ok_or(Error::Missing)?;
            let commit = reader.root().ok_or(Error::Missing)?.root;
            ArchiveReader::open(&reader, snapshot, limits.clone())?.verify_commit(commit)?;
            Ok(())
        };
        Some(Outcome {
            parallel: reader.validate_sealed(&limits, 4, &|_| ()),
            serial: serial(),
        })
    }

    fn close(mut store: MemoryStore, commit: ObjectRef) -> Vec<u8> {
        // Publish without the checks of an ordinary writer.
        let offset = store.bytes.len() as u64;
        let trailer = wire::Trailer {
            preamble_digest: store.header.digest(),
            generation: 1,
            committed_end: offset + wire::TRAILER_SIZE as u64,
            commit,
        };
        store.bytes.extend(trailer.encode());
        store.bytes
    }

    fn sample(files: usize) -> Vec<u8> {
        let mut store = MemoryStore::sealed();
        let mut builder = ArchiveBuilder::new(&mut store);
        for index in 0..files {
            let name = path_from_str(&format!("directory-{}/file-{index}", index % 5)).unwrap();
            builder
                .add_file(&name, &vec![index as u8; 40 + 977 * (index % 90)])
                .unwrap();
        }
        let directory = builder.finish_directory().unwrap();
        let root = Value::Array(vec![
            Value::Text("org.test".into()),
            Value::Text("root".into()),
            Value::Uint(1),
            Value::Bytes(vec![7; 100]),
        ]);
        let root = store.put(8, 1, &encode(&root), &[directory]).unwrap();
        let profile = Profile {
            id: "org.test".into(),
            version: 1,
            root,
        };
        let snapshot = resources::snapshot(&mut store, directory, vec![profile], vec![]).unwrap();
        store.publish(snapshot).unwrap();
        store.as_bytes().to_vec()
    }

    #[test]
    fn valid_archives_pass_with_any_number_of_threads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("valid.sac");
        for files in [0, 1, 40, 600] {
            std::fs::write(&path, sample(files)).unwrap();
            let reader = NativeReader::open(&path).unwrap();
            let limits = Limits::default();
            let serial = reader.validate().unwrap();
            for threads in [0, 1, 2, 16] {
                let covered = AtomicU64::new(0);
                let advance = |bytes| {
                    covered.fetch_add(bytes, Relaxed);
                };
                let report = reader.validate_sealed(&limits, threads, &advance).unwrap();
                assert_eq!(report.objects, serial.objects, "{files} files");
                // The steps add up to all frames, once each.
                let trailer = reader.reader().trailer_offset();
                let first = reader.reader().first_record_offset();
                assert_eq!(covered.into_inner(), trailer - first);
            }
            for limits in [
                Limits {
                    max_frames: serial.objects - 1,
                    ..Limits::default()
                },
                Limits {
                    max_decoded_bytes: 10,
                    ..Limits::default()
                },
                Limits {
                    max_edges: 1,
                    ..Limits::default()
                },
                Limits {
                    max_source_bytes: 100,
                    ..Limits::default()
                },
                Limits {
                    max_memory_bytes: 0,
                    ..Limits::default()
                },
            ] {
                assert!(matches!(
                    reader.validate_sealed(&limits, 4, &|_| ()),
                    Err(Error::Limit(_))
                ));
            }
            // Object IDs come from the file when they need too much memory.
            let tight = Limits {
                max_memory_bytes: 16 * serial.objects as usize,
                ..Limits::default()
            };
            reader.validate_sealed(&tight, 4, &|_| ()).unwrap();
        }
    }

    /// Changing any one bit of an archive must never be accepted here and
    /// refused by the ordinary validation.
    #[test]
    fn no_corruption_passes_that_ordinary_validation_refuses() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("damaged.sac");
        let original = sample(3);
        assert!(compare(&path, &original).unwrap().parallel.is_ok());
        let mut opened = 0;
        for at in 0..original.len() {
            let mut bytes = original.clone();
            bytes[at] ^= 1 << (at % 8);
            let Some(outcome) = compare(&path, &bytes) else {
                continue;
            };
            opened += 1;
            assert!(outcome.serial.is_err(), "byte {at} is not covered");
            assert!(outcome.parallel.is_err(), "byte {at} passed");
        }
        assert!(opened * 2 > original.len(), "{opened} damaged archives");
    }

    /// Archives with correct digests whose objects do not fit together.
    #[test]
    fn invalid_graphs_are_refused_for_their_own_reason() {
        type Build = fn(&mut MemoryStore) -> ObjectRef;
        fn commit(store: &mut MemoryStore, directory: ObjectRef) -> ObjectRef {
            let snapshot = resources::snapshot(store, directory, vec![], vec![]).unwrap();
            resources::commit(store, snapshot, None, None).unwrap()
        }
        /// A directory with one file of `length` bytes in one extent row.
        fn file(store: &mut MemoryStore, length: u64, extent: ObjectRef) -> ObjectRef {
            let row = Value::Array(vec![
                Value::Bytes(b"file".to_vec()),
                Value::Uint(0),
                Value::Map(vec![]),
                Value::Array(vec![Value::Uint(length), Value::Uint(1), Value::Uint(0)]),
            ]);
            let bytes = encode(&Value::Array(vec![row]));
            store.put(3, 1, &bytes, &[extent]).unwrap()
        }
        fn extent(store: &mut MemoryStore, length: u64, child: ObjectRef) -> ObjectRef {
            let row = Value::Array(vec![Value::Uint(length), Value::Uint(0)]);
            store
                .put(5, 1, &encode(&Value::Array(vec![row])), &[child])
                .unwrap()
        }
        /// An extent whose locator the ordinary writer would refuse.
        fn unchecked_extent(store: &mut MemoryStore, length: u64, child: ObjectRef) -> ObjectRef {
            let row = Value::Array(vec![Value::Uint(length), Value::Uint(0)]);
            let object = CanonicalObject {
                kind: 5,
                version: 1,
                bytes: encode(&Value::Array(vec![row])),
                children: vec![child],
            };
            let frame = wire::encode_frame(&object, 0).unwrap();
            let address = ChunkAddress {
                offset: store.bytes.len() as u64,
                length: frame.len() as u32,
            };
            store.bytes.extend(frame);
            ObjectRef {
                hash: object.hash(),
                address,
            }
        }
        let cases: [(&str, Build); 9] = [
            ("extent byte length", |store| {
                let bytes = store.put(7, 1, b"abc", &[]).unwrap();
                let extent = extent(store, 4, bytes);
                let directory = file(store, 4, extent);
                commit(store, directory)
            }),
            ("core child role kind or schema", |store| {
                let empty = store.put(3, 1, &encode(&Value::Array(vec![])), &[]);
                let extent = extent(store, 4, empty.unwrap());
                let directory = file(store, 4, extent);
                commit(store, directory)
            }),
            ("core child role kind or schema", |store| {
                let bytes = store.put(7, 1, b"abc", &[]).unwrap();
                commit(store, bytes)
            }),
            ("core branch child height", |store| {
                let leaf = store.put(3, 1, &encode(&Value::Array(vec![])), &[]);
                let branch = |store: &mut MemoryStore, height, child| {
                    let row =
                        |key: &[u8]| Value::Array(vec![Value::Bytes(key.into()), Value::Uint(0)]);
                    let rows = Value::Array(vec![row(b"a"), row(b"b")]);
                    let bytes = encode(&Value::Array(vec![Value::Uint(height), rows]));
                    store.put(4, 1, &bytes, &[child]).unwrap()
                };
                let child = branch(store, 1, leaf.unwrap());
                let root = branch(store, 3, child);
                commit(store, root)
            }),
            ("profile declaration root binding mismatch", |store| {
                let directory = store.put(3, 1, &encode(&Value::Array(vec![])), &[]);
                let root = Value::Array(vec![
                    Value::Text("org.other".into()),
                    Value::Text("root".into()),
                    Value::Uint(1),
                    Value::Bytes(vec![]),
                ]);
                let root = store.put(8, 1, &encode(&root), &[]).unwrap();
                let profile = Profile {
                    id: "org.test".into(),
                    version: 1,
                    root,
                };
                let directory = directory.unwrap();
                let snapshot =
                    resources::snapshot(store, directory, vec![profile], vec![]).unwrap();
                resources::commit(store, snapshot, None, None).unwrap()
            }),
            ("core child role kind or schema", |store| {
                let directory = store.put(3, 1, &encode(&Value::Array(vec![])), &[]);
                let snapshot =
                    resources::snapshot(store, directory.unwrap(), vec![], vec![]).unwrap();
                let bad = store.put(7, 1, b"no attestation catalogue", &[]).unwrap();
                resources::commit(store, snapshot, Some(bad), None).unwrap()
            }),
            ("reachable locator is not a top-level frame", |store| {
                // The child exists, but only inside another object's bytes.
                let inner = CanonicalObject {
                    kind: 7,
                    version: 1,
                    bytes: vec![42; 4096],
                    children: vec![],
                };
                let frame = wire::encode_frame(&inner, 0).unwrap();
                let outer = store.put(7, 1, &frame, &[]).unwrap();
                let hidden = ObjectRef {
                    hash: inner.hash(),
                    address: ChunkAddress {
                        offset: outer.address.offset + wire::FRAME as u64 + 8,
                        length: frame.len() as u32,
                    },
                };
                let extent = extent(store, 4096, hidden);
                let directory = file(store, 4096, extent);
                commit(store, directory)
            }),
            ("frame expected ID", |store| {
                // The locator names a real frame that holds another object.
                let real = store.put(7, 1, b"abc", &[]).unwrap();
                let claimed = ObjectRef {
                    hash: ObjectHash([9; 32]),
                    address: real.address,
                };
                let extent = unchecked_extent(store, 3, claimed);
                let directory = file(store, 3, extent);
                commit(store, directory)
            }),
            ("reachable locator span", |store| {
                let real = store.put(7, 1, &[1; 64], &[]).unwrap();
                let shorter = ObjectRef {
                    hash: real.hash,
                    address: ChunkAddress {
                        offset: real.address.offset,
                        length: real.address.length - 8,
                    },
                };
                let extent = unchecked_extent(store, 64, shorter);
                let directory = file(store, 64, extent);
                commit(store, directory)
            }),
        ];
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("graph.sac");
        for (index, (reason, build)) in cases.into_iter().enumerate() {
            let mut store = MemoryStore::sealed();
            store.set_compression_level(0);
            let commit = build(&mut store);
            let outcome = compare(&path, &close(store, commit)).expect("an archive that opens");
            assert!(outcome.serial.is_err(), "case {index}: {reason}");
            match outcome.parallel {
                Err(Error::Corrupt(message)) => assert_eq!(message, reason, "case {index}"),
                other => panic!("case {index}: {reason}: {other:?}"),
            }
        }
    }

    /// Many unreachable snapshots referencing one large compressed kind-8
    /// profile root must decode that kind-8 frame only once, never bypassing
    /// `max_decoded_bytes` or re-reading from disk.
    #[test]
    fn repeated_profile_references_do_not_amplify_decompression_or_reads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile-amp.sac");
        let mut store = MemoryStore::sealed();
        store.set_compression_level(1);
        let dir_ref = ArchiveBuilder::new(&mut store).finish_directory().unwrap();
        // One 512 KiB compressible kind-8 profile root.
        let root_val = Value::Array(vec![
            Value::Text("org.test".into()),
            Value::Text("root".into()),
            Value::Uint(1),
            Value::Bytes(vec![0x55; 512 * 1024]),
        ]);
        let profile_root = store.put(8, 1, &encode(&root_val), &[]).unwrap();
        let profile = Profile {
            id: "org.test".into(),
            version: 1,
            root: profile_root,
        };
        // 64 snapshots referencing the same 512 KiB profile root (32 MiB if re-decoded).
        let mut last_snapshot = None;
        for i in 0..64u64 {
            let unique_dir = {
                let mut b = ArchiveBuilder::new(&mut store);
                b.add_file(&path_from_str(&format!("f{i}")).unwrap(), b"x")
                    .unwrap();
                b.finish_directory().unwrap()
            };
            last_snapshot = Some(
                resources::snapshot(&mut store, unique_dir, vec![profile.clone()], vec![]).unwrap(),
            );
        }
        let _ = dir_ref;
        store.publish(last_snapshot.unwrap()).unwrap();
        let archive_bytes = store.as_bytes().to_vec();
        std::fs::write(&path, &archive_bytes).unwrap();

        let reader = NativeReader::open(&path).unwrap();
        // 2 MiB decoded budget easily covers decoding every frame ONCE (~550 KiB),
        // but would fail immediately if the 512 KiB profile root were re-decoded 64x.
        let limits = Limits {
            max_decoded_bytes: 2 * 1024 * 1024,
            ..Limits::default()
        };
        let report = reader.validate_sealed(&limits, 4, &|_| ()).unwrap();
        assert!(report.decoded_bytes < 1024 * 1024);
        assert!(
            reader.io.snapshot().object_bytes <= archive_bytes.len() as u64,
            "kind-8 profile root must not be re-read from disk: read {} vs file {}",
            reader.io.snapshot().object_bytes,
            archive_bytes.len()
        );
    }
}
