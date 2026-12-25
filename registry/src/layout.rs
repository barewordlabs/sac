//! Splits a sealed archive into position-independent chunks and restores it.
//!
//! A chunk is a run of whole frames. Boundaries come from the frames' object
//! IDs, so an edit changes the chunks around it and leaves the others alone.
//! Frames hold absolute child locators, which would change with every shift.
//! A chunk therefore stores each locator relative to its own start, or zeros
//! when the child is in an earlier chunk. The zeroed locators are kept, in
//! order, in a separate link stream. See `registry/FORMAT.md`.
use crate::{
    Artifact, Error, MAX_BLOB_BYTES, MAX_CHUNKS, MAX_FRAMES, Result, check_digest, sha256,
    transfer::{WORKERS, parallel},
};
use sac::v1::{ReadAt, wire};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::sync::{Arc, OnceLock};

pub(crate) const FORMAT: &str = "sac.registry.layout/v2";
/// Bytes in one child locator: a 64-bit offset and a 32-bit length.
const LOCATOR: usize = 12;
const LINK_SEGMENT: usize = 1 << 20;
const MIN_LINK_SEGMENT: usize = 16 << 10;

/// Average chunk size. It doubles with the archive size above 512 MiB so that
/// the number of chunks, and an OCI manifest that lists them, stays bounded.
fn target(length: u64) -> usize {
    let mut target = 128 << 10;
    let mut limit = 512u64 << 20;
    while length > limit && target < 2 << 20 {
        target *= 2;
        limit *= 2;
    }
    target
}

/// Names stored bytes by their SHA-256 digest and length.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    /// SHA-256 digest in lowercase hexadecimal.
    pub sha256: String,
    /// Length of the stored bytes.
    pub bytes: u64,
}

impl Blob {
    fn of(data: &[u8]) -> Self {
        Self {
            sha256: sha256(data),
            bytes: data.len() as u64,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        check_digest(&self.sha256)?;
        if !(1..=MAX_BLOB_BYTES).contains(&self.bytes) {
            return Err(Error::Limit("stored blob size"));
        }
        Ok(())
    }

    /// Whether `data` is what this names.
    pub fn check(&self, data: &[u8]) -> Result<()> {
        if data.len() as u64 != self.bytes || sha256(data) != self.sha256 {
            return Err(Error::Integrity("stored blob digest or length"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Chunk {
    pub sha256: String,
    pub bytes: u64,
    /// Number of entries that this chunk takes from the link stream.
    pub links: u64,
}

/// Which blobs an archive consists of, and how to restore its exact bytes from
/// them. It serializes to the JSON that `registry/FORMAT.md` defines. A backend
/// stores a layout as it is and needs to know only its [`blobs`](Self::blobs).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub(crate) format: String,
    pub(crate) artifact: Artifact,
    pub(crate) chunks: Vec<Chunk>,
    pub(crate) links: Vec<Blob>,
    /// The archive's 160-byte trailer in hexadecimal.
    pub(crate) trailer: String,
}

impl Layout {
    /// The archive that this restores.
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }

    /// Check that all parts fit together. `maximum` bounds the archive.
    pub fn validate(&self, maximum: u64) -> Result<()> {
        self.artifact.validate()?;
        if self.format != FORMAT {
            return Err(Error::Invalid("unsupported archive layout".into()));
        }
        if self.artifact.bytes > maximum {
            return Err(Error::Limit("archive size (see --max-bytes)"));
        }
        if self.chunks.len() > MAX_CHUNKS || self.links.len() > self.chunks.len() {
            return Err(Error::Limit("archive chunk count"));
        }
        let mut length = (wire::PREAMBLE_SIZE + wire::TRAILER_SIZE) as u64;
        let mut entries = 0u64;
        for blob in self.sequence() {
            blob.validate()?;
        }
        for chunk in &self.chunks {
            if chunk.bytes % 8 != 0 || chunk.links > chunk.bytes / LOCATOR as u64 {
                return Err(Error::Integrity("archive chunk extent"));
            }
            // Both sums are bounded by MAX_CHUNKS * MAX_BLOB_BYTES.
            length += chunk.bytes;
            entries += chunk.links;
        }
        let links: u64 = self.links.iter().map(|blob| blob.bytes).sum();
        if length != self.artifact.bytes
            || links != entries * LOCATOR as u64
            || self
                .links
                .iter()
                .any(|blob| blob.bytes % LOCATOR as u64 != 0)
        {
            return Err(Error::Integrity("archive layout length"));
        }
        self.trailer().map(|_| ())
    }

    fn trailer(&self) -> Result<[u8; wire::TRAILER_SIZE]> {
        let mut trailer = [0; wire::TRAILER_SIZE];
        hex::decode_to_slice(&self.trailer, &mut trailer)
            .map_err(|_| Error::Integrity("archive layout trailer"))?;
        Ok(trailer)
    }

    /// Every blob that the archive needs, in archive order, with repeats.
    pub(crate) fn sequence(&self) -> impl Iterator<Item = Blob> {
        let chunks = self.chunks.iter().map(|chunk| Blob {
            sha256: chunk.sha256.clone(),
            bytes: chunk.bytes,
        });
        self.links.iter().cloned().chain(chunks)
    }

    /// Every blob that the archive needs, once.
    pub fn blobs(&self) -> Vec<Blob> {
        let mut blobs: Vec<_> = self.sequence().collect();
        blobs.sort();
        blobs.dedup();
        blobs
    }
}

/// Visit every child locator of the whole frames in `chunk`.
fn visit_locators(
    chunk: &mut [u8],
    mut visit: impl FnMut(&mut [u8; LOCATOR]) -> Result<()>,
) -> Result<()> {
    let mut at = 0;
    while at < chunk.len() {
        let header = chunk
            .get(at..at + wire::FRAME)
            .ok_or(Error::Integrity("chunk ends inside a frame"))?;
        let span = wire::frame_span(header)?;
        let children = usize::from(u16::from_le_bytes([header[6], header[7]]));
        let locators = at + wire::FRAME + wire::le32(header, 8) as usize;
        let frame_end = at + span;
        if frame_end > chunk.len() {
            return Err(Error::Integrity("chunk ends inside a frame"));
        }
        for locator in chunk[locators..locators + children * LOCATOR]
            .as_chunks_mut::<LOCATOR>()
            .0
        {
            visit(locator)?;
        }
        at = frame_end;
    }
    Ok(())
}

fn locator(offset: u64, length: u32) -> [u8; LOCATOR] {
    let mut bytes = [0; LOCATOR];
    bytes[..8].copy_from_slice(&offset.to_le_bytes());
    bytes[8..].copy_from_slice(&length.to_le_bytes());
    bytes
}

/// A link names a child in an earlier chunk by chunk distance and position in
/// that chunk, so it survives shifts elsewhere in the archive.
fn link(distance: u32, inner: u32, length: u32) -> [u8; LOCATOR] {
    let mut bytes = [0; LOCATOR];
    bytes[..4].copy_from_slice(&distance.to_le_bytes());
    bytes[4..8].copy_from_slice(&inner.to_le_bytes());
    bytes[8..].copy_from_slice(&length.to_le_bytes());
    bytes
}

/// Rewrite the absolute locators of the chunk `starts[index]..` in place.
fn detach(chunk: &mut [u8], starts: &[u64], links: &mut Vec<u8>) -> Result<u64> {
    let (&start, earlier) = starts.split_last().expect("a chunk has a start");
    let end = start + chunk.len() as u64;
    let mut count = 0;
    visit_locators(chunk, |bytes| {
        let offset = wire::le64(bytes, 0);
        let length = wire::le32(bytes, 8);
        if length == 0 || offset < wire::PREAMBLE_SIZE as u64 || offset >= end {
            return Err(Error::Invalid(
                "a child frame must precede its parent in the archive".into(),
            ));
        }
        if offset >= start {
            *bytes = locator(offset - start, length);
            return Ok(());
        }
        let target = earlier.partition_point(|start| *start <= offset) - 1;
        let distance = (earlier.len() - target) as u32;
        // Chunks are at most MAX_BLOB_BYTES long.
        links.extend_from_slice(&link(distance, (offset - earlier[target]) as u32, length));
        *bytes = [0; LOCATOR];
        count += 1;
        Ok(())
    })?;
    Ok(count)
}

/// The kinds of blob that make up an archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    Chunk,
    Links,
}

/// The physical part of a layout, before its artifact record is known.
pub(crate) struct Split {
    pub sha256: String,
    pub bytes: u64,
    pub frames: u64,
    pub chunks: Vec<Chunk>,
    pub links: Vec<Blob>,
    pub trailer: String,
}

impl Split {
    pub fn into_layout(self, artifact: Artifact) -> Layout {
        Layout {
            format: FORMAT.into(),
            artifact,
            chunks: self.chunks,
            links: self.links,
            trailer: self.trailer,
        }
    }
}

/// Reads frame headers in order through a buffer.
struct Headers<'a, S: ?Sized> {
    source: &'a S,
    end: u64,
    start: u64,
    buffer: Vec<u8>,
}

impl<S: ReadAt + ?Sized> Headers<'_, S> {
    fn read(&mut self, offset: u64) -> Result<&[u8]> {
        let held = |start: u64, length: usize| {
            offset >= start && offset + wire::FRAME as u64 <= start + length as u64
        };
        if !held(self.start, self.buffer.len()) {
            let length = (self.end - offset).min(1 << 20) as usize;
            if length < wire::FRAME {
                return Err(Error::Integrity("frame overlaps SAC trailer"));
            }
            self.buffer.resize(length, 0);
            self.source.read_exact_at(offset, &mut self.buffer)?;
            self.start = offset;
        }
        let at = (offset - self.start) as usize;
        Ok(&self.buffer[at..at + wire::FRAME])
    }
}

/// Find the chunk boundaries. Returns every chunk's start, then the trailer's
/// offset, and the number of frames.
fn boundaries(
    source: &(impl ReadAt + ?Sized),
    length: u64,
    target: usize,
) -> Result<(Vec<u64>, u64)> {
    let end = length - wire::TRAILER_SIZE as u64;
    let mut headers = Headers {
        source,
        end,
        start: 0,
        buffer: Vec::new(),
    };
    let mut offset = wire::PREAMBLE_SIZE as u64;
    let mut starts = vec![offset];
    let mut frames = 0;
    while offset < end {
        frames += 1;
        if frames > MAX_FRAMES {
            return Err(Error::Limit("archive frame count"));
        }
        let header = headers.read(offset)?;
        let span = wire::frame_span(header)?;
        // The object ID is a BLAKE3 hash, so its first word is uniform.
        let word = u64::from(wire::le32(header, 16));
        let mut start = *starts.last().expect("the first chunk has a start");
        // A large frame stands alone, so its reuse never depends on neighbors.
        let alone = span >= target / 2;
        if offset > start && (alone || (offset - start) as usize + span > 2 * target) {
            starts.push(offset);
            start = offset;
        }
        offset = offset
            .checked_add(span as u64)
            .filter(|next| *next <= end)
            .ok_or(Error::Integrity("frame overlaps SAC trailer"))?;
        // Cut with a chance proportional to the frame's length. The chance is
        // small before the target and large after it, which keeps chunks close
        // to the target. An edit lands in a large chunk more often than in a
        // small one, so equal sizes make edits cheaper.
        let size = (offset - start) as usize;
        let (against, favor) = if size < target { (8, 1) } else { (1, 8) };
        if alone
            || size >= target / 2 && word * target as u64 * against < (span as u64 * favor) << 32
        {
            starts.push(offset);
        }
    }
    if starts.last() != Some(&end) {
        starts.push(end);
    }
    if starts.len() - 1 > MAX_CHUNKS {
        return Err(Error::Limit("archive chunk count"));
    }
    Ok((starts, frames))
}

/// Collects links into segments whose boundaries depend on the chunks alone.
fn segments(
    chunks: &[(Chunk, Vec<u8>)],
    mut finish: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut segment = Vec::new();
    for (chunk, links) in chunks {
        if !segment.is_empty() && segment.len() + links.len() > LINK_SEGMENT {
            finish(&segment)?;
            segment.clear();
        }
        segment.extend_from_slice(links);
        // The chunk's own digest picks segment boundaries, one in eight.
        let picked = matches!(chunk.sha256.as_bytes()[0], b'0' | b'1');
        if picked && segment.len() >= MIN_LINK_SEGMENT {
            finish(&segment)?;
            segment.clear();
        }
    }
    if !segment.is_empty() {
        finish(&segment)?;
    }
    Ok(())
}

fn digest(source: &(impl ReadAt + ?Sized), length: u64) -> Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(offset, &mut buffer[..count])?;
        digest.update(&buffer[..count]);
        offset += count as u64;
    }
    Ok(hex::encode(digest.finalize()))
}

/// Split a sealed archive of `length` bytes and emit its blobs, in any order
/// and from several threads.
pub(crate) fn split<S: ReadAt + Sync + ?Sized>(
    source: &S,
    length: u64,
    emit: impl Fn(Kind, &Blob, &[u8]) -> Result<()> + Sync,
) -> Result<Split> {
    split_to(source, length, target(length), emit)
}

/// Like `split`, with another average chunk size.
pub(crate) fn split_to<S: ReadAt + Sync + ?Sized>(
    source: &S,
    length: u64,
    target: usize,
    emit: impl Fn(Kind, &Blob, &[u8]) -> Result<()> + Sync,
) -> Result<Split> {
    if length < (wire::PREAMBLE_SIZE + wire::TRAILER_SIZE) as u64 {
        return Err(Error::Invalid("truncated sealed SAC1 archive".into()));
    }
    if source.len()? != length {
        return Err(Error::Integrity("archive length changed while reading"));
    }
    let mut preamble = [0; wire::PREAMBLE_SIZE];
    source.read_exact_at(0, &mut preamble)?;
    if wire::Preamble::decode(&preamble)?.policy != wire::LocatorPolicy::Sealed {
        return Err(Error::Invalid("publish a sealed SAC1 archive".into()));
    }
    let mut trailer = [0; wire::TRAILER_SIZE];
    source.read_exact_at(length - wire::TRAILER_SIZE as u64, &mut trailer)?;
    let (starts, frames) = boundaries(source, length, target)?;
    let indexes: Vec<_> = (0..starts.len() - 1).collect();
    let finished: Vec<OnceLock<(Chunk, Vec<u8>)>> =
        indexes.iter().map(|_| OnceLock::new()).collect();
    let (sha256, split) = std::thread::scope(|scope| {
        let sha256 = scope.spawn(|| digest(source, length));
        let split = parallel(&indexes, WORKERS, |&index| {
            let mut data = vec![0; (starts[index + 1] - starts[index]) as usize];
            source.read_exact_at(starts[index], &mut data)?;
            let mut links = Vec::new();
            let count = detach(&mut data, &starts[..=index], &mut links)?;
            let blob = Blob::of(&data);
            emit(Kind::Chunk, &blob, &data)?;
            let chunk = Chunk {
                sha256: blob.sha256,
                bytes: blob.bytes,
                links: count,
            };
            let first = finished[index].set((chunk, links));
            debug_assert!(first.is_ok(), "one thread takes each chunk");
            Ok(())
        });
        let sha256 = sha256
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (sha256, split)
    });
    split?;
    let chunks: Vec<_> = finished
        .into_iter()
        .map(|chunk| chunk.into_inner().expect("every chunk was split"))
        .collect();
    let mut links = Vec::new();
    segments(&chunks, |segment| {
        let blob = Blob::of(segment);
        emit(Kind::Links, &blob, segment)?;
        links.push(blob);
        Ok(())
    })?;
    Ok(Split {
        sha256: sha256?,
        bytes: length,
        frames,
        chunks: chunks.into_iter().map(|(chunk, _)| chunk).collect(),
        links,
        trailer: hex::encode(trailer),
    })
}

/// Supplies blobs whose digests have been verified.
pub(crate) trait BlobSource {
    fn chunk(&self, blob: &Blob) -> Result<Vec<u8>>;
    fn links(&self, blob: &Blob) -> Result<Arc<Vec<u8>>>;
}

/// A validated layout with the positions needed for random access.
#[derive(Debug)]
pub(crate) struct Plan {
    pub layout: Layout,
    /// Archive offset of every chunk, followed by the trailer's offset.
    pub starts: Vec<u64>,
    /// First link-stream entry of every chunk.
    entries: Vec<u64>,
    preamble: [u8; wire::PREAMBLE_SIZE],
    trailer: [u8; wire::TRAILER_SIZE],
}

/// One contiguous part of the restored archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Section {
    Preamble,
    Chunk(usize),
    Trailer,
}

impl Plan {
    pub fn new(layout: Layout, maximum: u64) -> Result<Self> {
        layout.validate(maximum)?;
        let mut starts = Vec::with_capacity(layout.chunks.len() + 1);
        let mut entries = Vec::with_capacity(layout.chunks.len());
        let (mut start, mut entry) = (wire::PREAMBLE_SIZE as u64, 0);
        for chunk in &layout.chunks {
            starts.push(start);
            entries.push(entry);
            start += chunk.bytes;
            entry += chunk.links;
        }
        starts.push(start);
        Ok(Self {
            preamble: wire::Preamble::sealed().encode(),
            trailer: layout.trailer()?,
            layout,
            starts,
            entries,
        })
    }

    pub fn len(&self) -> u64 {
        self.layout.artifact.bytes
    }

    /// Approximate resident size, for cache accounting.
    pub fn weight(&self) -> usize {
        192 * (self.layout.chunks.len() + self.layout.links.len()) + 1024
    }

    /// Where the section that starts at `start` ends.
    pub fn end(&self, section: Section, start: u64) -> u64 {
        match section {
            Section::Preamble => self.starts[0],
            Section::Chunk(index) => self.starts[index + 1],
            Section::Trailer => start + wire::TRAILER_SIZE as u64,
        }
    }

    /// The section at an archive offset, and that section's own offset.
    pub fn locate(&self, offset: u64) -> Option<(Section, u64)> {
        if offset >= self.len() {
            return None;
        }
        Some(
            match self.starts.partition_point(|start| *start <= offset) {
                0 => (Section::Preamble, 0),
                n if n == self.starts.len() => (Section::Trailer, self.starts[n - 1]),
                n => (Section::Chunk(n - 1), self.starts[n - 1]),
            },
        )
    }

    /// Restore the original bytes of one section.
    pub fn restore(&self, section: Section, source: &impl BlobSource) -> Result<Vec<u8>> {
        let index = match section {
            Section::Preamble => return Ok(self.preamble.to_vec()),
            Section::Trailer => return Ok(self.trailer.to_vec()),
            Section::Chunk(index) => index,
        };
        let row = &self.layout.chunks[index];
        let mut chunk = source.chunk(&Blob {
            sha256: row.sha256.clone(),
            bytes: row.bytes,
        })?;
        let links = self.links(self.entries[index], row.links, source)?;
        let mut links = links.as_chunks::<LOCATOR>().0.iter();
        let start = self.starts[index];
        visit_locators(&mut chunk, |bytes| {
            let length = wire::le32(bytes, 8);
            if length != 0 {
                let offset = start
                    .checked_add(wire::le64(bytes, 0))
                    .ok_or(Error::Integrity("chunk locator"))?;
                *bytes = locator(offset, length);
                return Ok(());
            }
            let entry = links.next().ok_or(Error::Integrity("chunk link count"))?;
            let distance = wire::le32(entry, 0) as usize;
            let target = index
                .checked_sub(distance)
                .filter(|_| distance != 0)
                .ok_or(Error::Integrity("chunk link distance"))?;
            let inner = u64::from(wire::le32(entry, 4));
            if inner >= self.layout.chunks[target].bytes {
                return Err(Error::Integrity("chunk link position"));
            }
            *bytes = locator(self.starts[target] + inner, wire::le32(entry, 8));
            Ok(())
        })?;
        if links.next().is_some() {
            return Err(Error::Integrity("chunk link count"));
        }
        Ok(chunk)
    }

    fn links(&self, first: u64, count: u64, source: &impl BlobSource) -> Result<Vec<u8>> {
        let (from, to) = (first * LOCATOR as u64, (first + count) * LOCATOR as u64);
        let mut bytes = Vec::with_capacity((to - from) as usize);
        let mut start = 0;
        for blob in &self.layout.links {
            let end = start + blob.bytes;
            if start < to && end > from {
                let data = source.links(blob)?;
                bytes.extend_from_slice(
                    &data[(from.max(start) - start) as usize..(to.min(end) - start) as usize],
                );
            }
            if end >= to {
                break;
            }
            start = end;
        }
        Ok(bytes)
    }

    /// Read one chunk's bytes back out of the original archive.
    pub fn chunk_from_archive(
        &self,
        index: usize,
        archive: &(impl ReadAt + ?Sized),
    ) -> Result<Vec<u8>> {
        let row = &self.layout.chunks[index];
        let mut chunk = vec![0; row.bytes as usize];
        archive.read_exact_at(self.starts[index], &mut chunk)?;
        detach(&mut chunk, &self.starts[..=index], &mut Vec::new())?;
        Ok(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Archive;
    use std::{collections::HashMap, sync::Mutex};

    fn archive(nodes: u64, edit: u64) -> Vec<u8> {
        Archive {
            nodes,
            edit,
            ..Archive::default()
        }
        .build()
    }

    #[derive(Default)]
    struct Memory(HashMap<String, Vec<u8>>);

    impl BlobSource for Memory {
        fn chunk(&self, blob: &Blob) -> Result<Vec<u8>> {
            let data = self.0.get(&blob.sha256).ok_or(Error::Missing(1))?.clone();
            blob.check(&data)?;
            Ok(data)
        }
        fn links(&self, blob: &Blob) -> Result<Arc<Vec<u8>>> {
            self.chunk(blob).map(Arc::new)
        }
    }

    fn store(archive: &[u8], memory: &mut Memory) -> Plan {
        let blobs = Mutex::new(std::mem::take(&mut memory.0));
        let split = split(archive, archive.len() as u64, |_, blob, data| {
            let mut blobs = blobs.lock().unwrap();
            blobs.insert(blob.sha256.clone(), data.to_vec());
            Ok(())
        })
        .unwrap();
        memory.0 = blobs.into_inner().unwrap();
        let artifact = Artifact {
            sha256: split.sha256.clone(),
            bytes: split.bytes,
            snapshot_id: "0".repeat(64),
            commit_id: "0".repeat(64),
            profiles: vec![],
            annotations: Default::default(),
        };
        Plan::new(split.into_layout(artifact), u64::MAX).unwrap()
    }

    fn restore(plan: &Plan, memory: &Memory) -> Vec<u8> {
        crate::archive::sections(plan)
            .flat_map(|(section, _)| plan.restore(section, memory).unwrap())
            .collect()
    }

    #[test]
    fn archives_of_any_size_survive_splitting_exactly() {
        for nodes in [0, 1, 60, 900, 6000] {
            let original = archive(nodes, 0);
            let mut memory = Memory::default();
            let plan = store(&original, &mut memory);
            assert_eq!(plan.layout.artifact.sha256, sha256(&original));
            assert_eq!(restore(&plan, &memory), original, "{nodes} nodes");
            for (index, chunk) in plan.layout.chunks.iter().enumerate() {
                let data = plan.chunk_from_archive(index, original.as_slice()).unwrap();
                assert_eq!(sha256(&data), chunk.sha256);
            }
        }
    }

    #[test]
    fn a_small_edit_reuses_almost_every_blob() {
        let mut memory = Memory::default();
        let first = archive(6000, 0);
        store(&first, &mut memory);
        let before = memory.0.len();
        assert!(before > 20, "{before} blobs");
        let second = archive(6000, 1);
        assert_ne!(first.len(), second.len());
        let plan = store(&second, &mut memory);
        assert_eq!(restore(&plan, &memory), second);
        let added = memory.0.len() - before;
        assert!(added * 4 < before, "{added} new blobs after {before}");
    }

    #[test]
    fn locate_finds_the_section_of_every_offset() {
        let original = archive(900, 0);
        let plan = store(&original, &mut Memory::default());
        assert_eq!(plan.locate(0), Some((Section::Preamble, 0)));
        assert_eq!(plan.locate(127), Some((Section::Preamble, 0)));
        assert_eq!(plan.locate(128), Some((Section::Chunk(0), 128)));
        for (index, start) in plan.starts.iter().enumerate().skip(1) {
            let previous = (Section::Chunk(index - 1), plan.starts[index - 1]);
            assert_eq!(plan.locate(start - 1), Some(previous));
        }
        let end = original.len() as u64;
        assert_eq!(
            plan.locate(end - 1),
            Some((Section::Trailer, end - wire::TRAILER_SIZE as u64))
        );
        assert_eq!(plan.locate(end), None);
    }

    #[test]
    fn inconsistent_layouts_and_links_are_rejected() {
        let mut memory = Memory::default();
        let plan = store(&archive(3000, 0), &mut memory);
        let valid = &plan.layout;
        assert!(valid.chunks.len() > 3 && !valid.links.is_empty());
        let rejects = |change: &dyn Fn(&mut Layout)| {
            let mut layout = valid.clone();
            change(&mut layout);
            assert!(layout.validate(u64::MAX).is_err());
        };
        rejects(&|layout| layout.format = "sac.registry.layout/v1".into());
        rejects(&|layout| layout.artifact.bytes += 8);
        rejects(&|layout| layout.chunks[0].bytes += 1);
        rejects(&|layout| layout.chunks[0].bytes = u64::MAX);
        rejects(&|layout| layout.chunks[0].sha256 = "../escape".into());
        rejects(&|layout| layout.chunks[1].links += 1);
        rejects(&|layout| layout.links[0].bytes = MAX_BLOB_BYTES + 12);
        rejects(&|layout| layout.trailer.truncate(8));
        rejects(&|layout| {
            layout.chunks.pop();
        });
        assert!(valid.validate(valid.artifact.bytes - 1).is_err());

        // Links that point outside the archive are caught when it is restored.
        let index = valid.chunks.iter().position(|row| row.links > 0).unwrap();
        for (at, value) in [(0, 0u32), (0, u32::MAX), (4, u32::MAX)] {
            let mut layout = valid.clone();
            let mut memory = Memory(memory.0.clone());
            let mut links = memory.0[&layout.links[0].sha256].clone();
            links[at..at + 4].copy_from_slice(&value.to_le_bytes());
            layout.links[0] = Blob::of(&links);
            memory.0.insert(layout.links[0].sha256.clone(), links);
            let plan = Plan::new(layout, u64::MAX).unwrap();
            assert!(plan.restore(Section::Chunk(index), &memory).is_err());
        }
        // Moving one link to the next chunk keeps the totals but not the count.
        let mut layout = valid.clone();
        layout.chunks[index].links -= 1;
        layout.chunks[index + 1].links += 1;
        let plan = Plan::new(layout, u64::MAX).unwrap();
        assert!(plan.restore(Section::Chunk(index), &memory).is_err());
    }

    #[test]
    fn damaged_archives_do_not_split() {
        let original = archive(60, 0);
        let attempt = |bytes: &[u8]| split(bytes, original.len() as u64, |_, _, _| Ok(()));
        assert!(attempt(&original).is_ok());
        assert!(attempt(&original[..original.len() - 1]).is_err());
        assert!(attempt(&[&original[..], &[0]].concat()).is_err());
        for end in [128, 140, 190, original.len() - 161, original.len() - 8] {
            let short = &original[..end];
            assert!(split(short, end as u64, |_, _, _| Ok(())).is_err(), "{end}");
        }
        let mut header = original.clone();
        header[wire::PREAMBLE_SIZE + 9] ^= 1;
        assert!(attempt(&header).is_err());
        assert!(split(&original[..100], 100, |_, _, _| Ok(())).is_err());
        // A failure while storing one blob stops the split.
        let full = split(original.as_slice(), original.len() as u64, |_, _, _| {
            Err(Error::Limit("test"))
        });
        assert!(matches!(full, Err(Error::Limit("test"))));
    }

    #[test]
    fn chunk_targets_bound_the_chunk_count() {
        assert_eq!(target(0), 128 << 10);
        assert_eq!(target(512 << 20), 128 << 10);
        assert_eq!(target((512 << 20) + 1), 256 << 10);
        assert_eq!(target(8 << 30), 2 << 20);
        assert_eq!(target(u64::MAX), 2 << 20);
    }
}
