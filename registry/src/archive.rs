//! Admission of sealed archives and random access to stored ones.
use crate::{
    Annotation, Artifact, Error, MAX_FRAMES, Profile, Registry, Result,
    layout::{Blob, Kind, Layout, Plan, Section, split},
};
use sac::{
    NativeReader, ObjectRef,
    v1::{metadata::MetadataReader, profiles::SnapshotProfiles, resources::Limits, wire},
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    sync::{Arc, Mutex},
};

fn limits() -> Limits {
    Limits {
        // Validation counts each frame once physically and once when reached.
        max_frames: 2 * MAX_FRAMES + 2,
        max_edges: 8 * MAX_FRAMES,
        // Parallel validation keeps 16 bytes for each frame.
        max_memory_bytes: 16 * MAX_FRAMES as usize,
        ..Limits::default()
    }
}

/// What the catalog records about an archive, apart from its exact bytes.
struct Description {
    snapshot: ObjectRef,
    commit: ObjectRef,
    profiles: Vec<Profile>,
    annotations: BTreeMap<String, Annotation>,
}

fn describe(source: &NativeReader, limits: &Limits) -> Result<Description> {
    let snapshot = source
        .reader()
        .snapshot()
        .ok_or(Error::Integrity("missing SAC snapshot"))?;
    let commit = source
        .root()
        .ok_or(Error::Integrity("missing SAC commit"))?
        .root;
    let profiles = SnapshotProfiles::discover(source, snapshot, limits)?
        .profiles()
        .iter()
        .map(|profile| Profile {
            id: profile.id.clone(),
            version: profile.version,
            root_id: hex::encode(profile.root.hash.0),
        })
        .collect();
    Ok(Description {
        snapshot,
        commit,
        profiles,
        annotations: annotations(source, snapshot, limits)?,
    })
}

fn annotations(
    source: &NativeReader,
    snapshot: ObjectRef,
    limits: &Limits,
) -> Result<BTreeMap<String, Annotation>> {
    let mut values = BTreeMap::new();
    let reader = match MetadataReader::open(source, snapshot, limits.clone()) {
        Ok(Some(reader)) => reader,
        Ok(None) | Err(sac::Error::Unsupported(_)) => return Ok(values),
        Err(error) => return Err(error.into()),
    };
    for key in [
        "sac.registry.title",
        "sac.registry.description",
        "sac.registry.tags",
    ] {
        use sac::cbor::Value;
        // Oversized values stay in the archive and out of the catalog.
        let Some(encoded) = reader
            .get_encoded(key)?
            .filter(|encoded| encoded.len() <= 4096)
        else {
            continue;
        };
        let value = match sac::cbor::decode(&encoded)? {
            Value::Text(text) if key != "sac.registry.tags" => Some(Annotation::Text(text)),
            Value::Array(items) if key == "sac.registry.tags" => items
                .into_iter()
                .map(|item| match item {
                    Value::Text(text) => Some(text),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .map(Annotation::List),
            _ => None,
        };
        if let Some(value) = value {
            values.insert(key.into(), value);
        }
    }
    Ok(values)
}

/// Decode every physical frame. Closure validation already covers this when
/// the archive holds no frame outside the selected snapshot.
fn verify_all_frames(file: &File, length: u64) -> Result<()> {
    let mut input = BufReader::with_capacity(1 << 20, file);
    input.seek(SeekFrom::Start(wire::PREAMBLE_SIZE as u64))?;
    let first = wire::PREAMBLE_SIZE as u64;
    let end = length - wire::TRAILER_SIZE as u64;
    let mut offset = first;
    let mut frame = Vec::new();
    while offset < end {
        frame.resize(wire::FRAME, 0);
        input.read_exact(&mut frame)?;
        let span = wire::frame_span(&frame)?;
        frame.resize(span, 0);
        input.read_exact(&mut frame[wire::FRAME..])?;
        let reference = ObjectRef {
            hash: sac::ObjectHash(frame[16..48].try_into().expect("object hash length")),
            address: sac::ChunkAddress {
                offset,
                length: span as u32,
            },
        };
        wire::decode_frame(reference, &frame, first, end)?;
        offset += span as u64;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    /// Verify every frame, object ID, reference, core role and resource.
    Full,
    /// Verify the root, profiles and frame boundaries. The receiving registry
    /// performs the full check.
    Outline,
}

fn finish<T>(thread: std::thread::ScopedJoinHandle<'_, T>) -> T {
    thread
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Describe and split a sealed archive. `open` returns independent handles.
pub(crate) fn admit(
    open: impl Fn() -> Result<File>,
    maximum: u64,
    check: Check,
    emit: impl Fn(Kind, &Blob, &[u8]) -> Result<()> + Sync,
) -> Result<Layout> {
    let file = open()?;
    let length = file.metadata()?.len();
    if length > maximum {
        return Err(Error::Limit("artifact length"));
    }
    if length < (wire::PREAMBLE_SIZE + wire::TRAILER_SIZE) as u64 {
        return Err(Error::Invalid("truncated sealed SAC1 archive".into()));
    }
    // Reject live files before opening a reader, which would register a lease.
    let mut preamble = [0; wire::PREAMBLE_SIZE];
    (&file).read_exact(&mut preamble)?;
    if wire::Preamble::decode(&preamble)?.policy != wire::LocatorPolicy::Sealed {
        return Err(Error::Invalid("publish a sealed SAC1 archive".into()));
    }
    let limits = &limits();
    let source = &NativeReader::open_file(file)?;
    let description = describe(source, limits)?;
    let input = open()?;
    let content = open()?;
    let (split, objects) = std::thread::scope(|scope| {
        let checks = (check == Check::Full).then(|| {
            let threads = std::thread::available_parallelism().map_or(1, |count| count.get());
            let objects = scope.spawn(move || source.validate_sealed(limits, threads.min(12)));
            let namespace = scope.spawn(|| -> Result<()> {
                let source = NativeReader::open_file(content)?;
                sac::resources::ArchiveReader::open(&source, description.snapshot, limits.clone())?
                    .verify_commit_namespace(description.commit)?;
                Ok(())
            });
            (objects, namespace)
        });
        let split = split(&input, length, emit);
        let objects = checks.map(|(objects, namespace)| {
            let (objects, namespace) = (finish(objects), finish(namespace));
            namespace.ok().and(objects.ok()).map(|row| row.objects)
        });
        (split, objects)
    });
    let frames = split.as_ref().ok().map(|split| split.frames);
    if objects.is_some_and(|objects| objects.is_none() || objects != frames) {
        // The fast checks say only that something is unusual. These decide,
        // and their errors name the problem.
        source.validate_with_limits(limits)?;
        sac::resources::ArchiveReader::open(source, description.snapshot, limits.clone())?
            .verify_commit(description.commit)?;
        verify_all_frames(&input, length)?;
    }
    let split = split?;
    let artifact = Artifact {
        sha256: split.sha256.clone(),
        bytes: split.bytes,
        snapshot_id: hex::encode(description.snapshot.hash.0),
        commit_id: hex::encode(description.commit.hash.0),
        profiles: description.profiles,
        annotations: description.annotations,
    };
    let layout = split.into_layout(artifact);
    layout.validate(maximum)?;
    Ok(layout)
}

/// Random access to one stored archive. Every stored blob is checked against
/// its SHA-256 digest before any of its bytes are returned.
pub struct ArchiveReader {
    registry: Registry,
    plan: Arc<Plan>,
    position: u64,
    current: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
}

impl ArchiveReader {
    pub(crate) fn new(registry: Registry, plan: Arc<Plan>) -> Self {
        Self {
            registry,
            plan,
            position: 0,
            current: Mutex::new(None),
        }
    }

    pub fn artifact(&self) -> &Artifact {
        &self.plan.layout.artifact
    }

    /// Bytes from `offset` to the end of the stored section that holds it.
    fn read_section<T>(&self, offset: u64, read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>> {
        let Some((section, start)) = self.plan.locate(offset) else {
            return Ok(None);
        };
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current.as_ref().is_none_or(|(held, _)| *held != start) {
            *current = Some((start, self.registry.section(&self.plan, section, start)?));
        }
        let (_, bytes) = current.as_ref().expect("section was just loaded");
        Ok(Some(read(&bytes[(offset - start) as usize..])))
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        let copied = self.read_section(offset, |bytes| {
            let count = bytes.len().min(output.len());
            output[..count].copy_from_slice(&bytes[..count]);
            count
        })?;
        Ok(copied.unwrap_or(0))
    }
}

impl Read for ArchiveReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self
            .read_at(self.position, output)
            .map_err(io::Error::other)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for ArchiveReader {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let position = match target {
            SeekFrom::Start(value) => Some(value),
            SeekFrom::End(value) => self.plan.len().checked_add_signed(value),
            SeekFrom::Current(value) => self.position.checked_add_signed(value),
        };
        self.position = position.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid archive position")
        })?;
        Ok(self.position)
    }
}

impl sac::v1::ReadAt for ArchiveReader {
    fn len(&self) -> sac::Result<u64> {
        Ok(self.plan.len())
    }

    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> sac::Result<()> {
        let mut done = 0;
        while done < bytes.len() {
            let count = self
                .read_at(offset + done as u64, &mut bytes[done..])
                .map_err(|error| sac::Error::Io(io::Error::other(error)))?;
            if count == 0 {
                return Err(sac::Error::Corrupt("short positional read".into()));
            }
            done += count;
        }
        Ok(())
    }
}

/// Admit an archive from any source as the content of one release. Every later
/// read is authenticated from the snapshot that this checks.
pub fn open_release<S: sac::v1::ReadAt>(
    source: S,
    release: &crate::Release,
) -> Result<sac::v1::PositionalStore<S>> {
    let store = sac::v1::PositionalStore::open(source)?;
    let id = |object: Option<ObjectRef>| object.map(|object| hex::encode(object.hash.0));
    let artifact = &release.artifact;
    let commit = store.reader().publication.map(|row| row.root);
    if id(store.reader().snapshot()).as_ref() != Some(&artifact.snapshot_id)
        || id(commit).as_ref() != Some(&artifact.commit_id)
    {
        return Err(Error::Integrity("the archive is not the released one"));
    }
    Ok(store)
}

/// Sections of an archive in order, for writing it out in full.
pub(crate) fn sections(plan: &Plan) -> impl Iterator<Item = (Section, u64)> {
    std::iter::once((Section::Preamble, 0))
        .chain(
            (0..plan.layout.chunks.len()).map(|index| (Section::Chunk(index), plan.starts[index])),
        )
        .chain(std::iter::once((
            Section::Trailer,
            plan.starts[plan.layout.chunks.len()],
        )))
}
