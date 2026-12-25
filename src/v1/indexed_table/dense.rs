//! Direct ordinal routing through authenticated directories and value blocks.
use sha2::{Digest, Sha256};

use super::super::{
    ObjectRef, PositionalStore, ReadAt, ReadRequest, Reader,
    resources::{Budget, Profile},
    wire::{self, FrameDecoder},
};
use super::{Error, ID, Limits, ObjectStore, Result, Selection, VERSION, corrupt, profile_record};

const TAG: &[u8; 4] = b"DEN1";
const ROWS_PER_BLOCK: usize = 32;
const BLOCKS_PER_SHARD: usize = 256;
const ROWS_PER_SHARD: usize = ROWS_PER_BLOCK * BLOCKS_PER_SHARD;
const MAX_BLOCK: usize = 30 * 1024;
const MAX_SHARD: usize = (MAX_BLOCK + 4) * BLOCKS_PER_SHARD;
const DIRECTORY_ENTRY: usize = 36;
const SHARD_INFO: usize = 36;
const PREFIX: usize = 16;
const MAX_SHARDS: usize = super::super::MAX_CHILDREN / 2;
const COMPRESSED: u32 = 1 << 31;

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

fn digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// Build a table from consecutive values starting at `first`. Small groups
/// of values are independently compressed and authenticated. Use `build`
/// for sparse keys or when a group of 32 values exceeds the dense page limit.
pub fn build_dense<S, I, V>(
    store: &mut S,
    first: u32,
    values: I,
    limits: &Limits,
) -> Result<Profile>
where
    S: ObjectStore + ?Sized,
    I: IntoIterator<Item = V>,
    V: AsRef<[u8]>,
{
    let mut budget = Budget::new(limits.clone());
    budget.depth(2)?;
    let mut values = values.into_iter().peekable();
    let mut count = 0u64;
    let mut children = Vec::new();
    let mut metadata = Vec::new();
    let mut directory = Vec::new();
    let mut slab = Vec::new();
    let mut block = Vec::new();
    while values.peek().is_some() {
        if children.len() / 2 == MAX_SHARDS {
            return Err(Error::Limit("dense table shards"));
        }
        directory.clear();
        slab.clear();
        for _ in 0..BLOCKS_PER_SHARD {
            if values.peek().is_none() {
                break;
            }
            let mut offsets = [0u8; ROWS_PER_BLOCK * 2];
            block.clear();
            let mut rows = 0;
            for value in values.by_ref().take(ROWS_PER_BLOCK) {
                let value = value.as_ref();
                budget.entry(value.len() as u64)?;
                count += 1;
                if u64::from(first) + count > 1 << 32 {
                    return Err(Error::Limit("dense table key range"));
                }
                let length = block.len().saturating_add(value.len());
                if length > MAX_BLOCK - offsets.len() {
                    return Err(Error::Limit("dense table block bytes"));
                }
                budget
                    .memory(slab.len() + (length + offsets.len()) * 4 + directory.len() + 4096)?;
                block.extend_from_slice(value);
                offsets[2 * rows..2 * rows + 2].copy_from_slice(&(length as u16).to_le_bytes());
                rows += 1;
            }
            let start = slab.len();
            directory.extend_from_slice(&(start as u32).to_le_bytes());
            let raw_len = 2 * rows + block.len();
            block.splice(..0, offsets[..2 * rows].iter().copied());
            let compressed = lz4_flex::block::compress(&block);
            if compressed.len() < raw_len {
                slab.extend_from_slice(&((raw_len as u32) | COMPRESSED).to_le_bytes());
                slab.extend_from_slice(&compressed);
            } else {
                slab.extend_from_slice(&(raw_len as u32).to_le_bytes());
                slab.extend_from_slice(&block);
            }
            directory.extend_from_slice(&digest(&slab[start..]));
            budget.time()?;
        }
        metadata.extend_from_slice(&(slab.len() as u32).to_le_bytes());
        metadata.extend_from_slice(&digest(&directory));
        children.push(store.put_unretained(7, 1, &directory, &[])?);
        children.push(store.put_unretained(7, 1, &slab, &[])?);
    }
    let mut payload = TAG.to_vec();
    payload.extend_from_slice(&first.to_le_bytes());
    payload.extend_from_slice(&count.to_le_bytes());
    payload.extend_from_slice(&metadata);
    let root = store.put_unretained(8, 1, &profile_record("root", payload), &children)?;
    Ok(Profile {
        id: ID.into(),
        version: VERSION,
        root,
    })
}

#[derive(Clone, Copy)]
pub(super) struct Dense {
    first: u32,
    count: usize,
    max_shard: usize,
}

impl Dense {
    pub(super) fn open(payload: &[u8], children: &[ObjectRef]) -> Result<Self> {
        if payload.len() < PREFIX || &payload[..4] != TAG {
            return Err(corrupt("indexed table layout"));
        }
        let first = read_u32(&payload[4..]);
        let count = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        if count > (1 << 32) - u64::from(first) || count > (MAX_SHARDS * ROWS_PER_SHARD) as u64 {
            return Err(corrupt("dense table key range"));
        }
        let count = count as usize;
        let shards = count.div_ceil(ROWS_PER_SHARD);
        if children.len() != 2 * shards || payload.len() != PREFIX + shards * SHARD_INFO {
            return Err(corrupt("dense table shard count"));
        }
        let mut max_shard = 0;
        for shard in payload[PREFIX..].as_chunks::<SHARD_INFO>().0 {
            let length = read_u32(shard) as usize;
            if !(4..=MAX_SHARD).contains(&length) {
                return Err(corrupt("dense table shard bytes"));
            }
            max_shard = max_shard.max(length);
        }
        Ok(Self {
            first,
            count,
            max_shard,
        })
    }

    pub(super) fn scratch_bound(&self) -> usize {
        self.max_shard * 3 + BLOCKS_PER_SHARD * DIRECTORY_ENTRY * 3 + MAX_BLOCK
    }

    pub(super) fn partition_keys(self, mut keys: &[u32], mut max_parts: usize) -> Vec<&[u32]> {
        let group = |key: u32| match key.checked_sub(self.first) {
            None => 0,
            Some(key) if (key as usize) < self.count => key as usize / ROWS_PER_SHARD + 1,
            Some(_) => self.count.div_ceil(ROWS_PER_SHARD) + 1,
        };
        let mut ranges = Vec::new();
        while max_parts > 1 && keys.len() > 1 {
            let target = keys.len().div_ceil(max_parts);
            let cut = group(keys[target]);
            let above = target + keys[target..].partition_point(|&key| group(key) == cut);
            let below = keys[..target].partition_point(|&key| group(key) < cut);
            let split = if below != 0 && target - below < above - target {
                below
            } else {
                above
            };
            let (selected, remaining) = keys.split_at(split);
            ranges.push(selected);
            keys = remaining;
            max_parts -= 1;
        }
        if !keys.is_empty() {
            ranges.push(keys);
        }
        ranges
    }

    pub(super) fn traverse<S: ReadAt>(
        self,
        store: &PositionalStore<S>,
        root: &super::super::profiles::ProfileRoot,
        selection: Selection<'_>,
        limits: &Limits,
        mut visit: impl FnMut(u32, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut budget = Budget::new(limits.clone());
        budget.depth(2)?;
        let mut shard_work = ShardWorkspace::default();
        let mut decoded = [0u8; MAX_BLOCK];
        for region in self.regions(ROWS_PER_SHARD, 0..self.count, selection) {
            let (shard, selected) = match region {
                Region::Miss(key) => {
                    budget.entry(0)?;
                    visit(key, None)?;
                    continue;
                }
                Region::Values(shard, selected) => (shard, selected),
            };
            let shard_rows = self.rows(shard, ROWS_PER_SHARD);
            let blocks = shard_rows.div_ceil(ROWS_PER_BLOCK);
            let details = &root.payload()[PREFIX + shard * SHARD_INFO..][..SHARD_INFO];
            let slab_len = read_u32(details) as usize;
            let dir_len = blocks * DIRECTORY_ENTRY;
            let reader = store.reader();
            let source = &store.source;
            budget.edge()?;
            budget.edge()?;
            let (directory, slab) = shard_work.read(
                reader,
                source,
                [root.children()[2 * shard], root.children()[2 * shard + 1]],
                [dir_len, slab_len],
                &mut budget,
            )?;
            if digest(directory) != details[4..] {
                return Err(corrupt("dense table directory checksum"));
            }
            let shard_start = shard * ROWS_PER_SHARD;
            for block_region in self.regions(
                ROWS_PER_BLOCK,
                shard_start..shard_start + shard_rows,
                selected,
            ) {
                let Region::Values(block, selected) = block_region else {
                    unreachable!("shard selection contains only present keys");
                };
                let local_block = block - shard * BLOCKS_PER_SHARD;
                let at = local_block * DIRECTORY_ENTRY;
                let begin = read_u32(&directory[at..]) as usize;
                let end = if local_block + 1 == blocks {
                    slab.len()
                } else {
                    read_u32(&directory[at + DIRECTORY_ENTRY..]) as usize
                };
                let body = slab
                    .get(begin..end)
                    .filter(|body| (4..=MAX_BLOCK + 4).contains(&<[u8]>::len(body)))
                    .ok_or_else(|| corrupt("dense table block span"))?;
                if (local_block == 0 && begin != 0)
                    || digest(body) != directory[at + 4..at + DIRECTORY_ENTRY]
                {
                    return Err(corrupt("dense table block checksum"));
                }
                let block_rows = self.rows(block, ROWS_PER_BLOCK);
                let body = decode(body, block_rows, &mut decoded, &mut budget)?;
                let first = u64::from(self.first) + (block * ROWS_PER_BLOCK) as u64;
                let mut deliver = |key: u32| {
                    let slot = (u64::from(key) - first) as usize;
                    let begin = slot.checked_sub(1).map_or(0, |slot| end_offset(body, slot));
                    let end = end_offset(body, slot);
                    let value = &body[block_rows * 2 + begin..block_rows * 2 + end];
                    budget.entry(value.len() as u64)?;
                    visit(key, Some(value))
                };
                match selected {
                    Selection::Keys(keys) => keys.iter().copied().try_for_each(&mut deliver)?,
                    Selection::All(_) => (first..first + block_rows as u64)
                        .try_for_each(|key| deliver(key as u32))?,
                    Selection::Range { start, end, .. } => {
                        let lo = first.max(u64::from(start));
                        let hi = (first + block_rows as u64 - 1).min(u64::from(end));
                        if lo <= hi {
                            (lo..=hi).try_for_each(|key| deliver(key as u32))?;
                        }
                    }
                }
            }
            budget.time()?;
        }
        budget.time()
    }

    pub(super) fn traverse_store<S: ObjectStore + ?Sized>(
        self,
        store: &S,
        root: &super::super::profiles::ProfileRoot,
        selection: Selection<'_>,
        limits: &Limits,
        mut visit: impl FnMut(u32, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut budget = Budget::new(limits.clone());
        budget.depth(2)?;
        let mut decoded = [0u8; MAX_BLOCK];
        for region in self.regions(ROWS_PER_SHARD, 0..self.count, selection) {
            let (shard, selected) = match region {
                Region::Miss(key) => {
                    budget.entry(0)?;
                    visit(key, None)?;
                    continue;
                }
                Region::Values(shard, selected) => (shard, selected),
            };
            let shard_rows = self.rows(shard, ROWS_PER_SHARD);
            let blocks = shard_rows.div_ceil(ROWS_PER_BLOCK);
            let details = &root.payload()[PREFIX + shard * SHARD_INFO..][..SHARD_INFO];
            let slab_len = read_u32(details) as usize;
            let dir_len = blocks * DIRECTORY_ENTRY;
            budget.edge()?;
            budget.edge()?;
            let dir_obj = budget.get(store, root.children()[2 * shard])?;
            let slab_obj = budget.get(store, root.children()[2 * shard + 1])?;
            if (
                dir_obj.kind,
                dir_obj.version,
                dir_obj.children.len(),
                dir_obj.bytes.len(),
            ) != (7, 1, 0, dir_len)
                || (
                    slab_obj.kind,
                    slab_obj.version,
                    slab_obj.children.len(),
                    slab_obj.bytes.len(),
                ) != (7, 1, 0, slab_len)
            {
                return Err(corrupt("dense table byte leaf"));
            }
            let directory = dir_obj.bytes.as_slice();
            let slab = slab_obj.bytes.as_slice();
            if digest(directory) != details[4..] {
                return Err(corrupt("dense table directory checksum"));
            }
            let shard_start = shard * ROWS_PER_SHARD;
            for block_region in self.regions(
                ROWS_PER_BLOCK,
                shard_start..shard_start + shard_rows,
                selected,
            ) {
                let Region::Values(block, selected) = block_region else {
                    unreachable!("shard selection contains only present keys");
                };
                let local_block = block - shard * BLOCKS_PER_SHARD;
                let at = local_block * DIRECTORY_ENTRY;
                let begin = read_u32(&directory[at..]) as usize;
                let end = if local_block + 1 == blocks {
                    slab.len()
                } else {
                    read_u32(&directory[at + DIRECTORY_ENTRY..]) as usize
                };
                let body = slab
                    .get(begin..end)
                    .filter(|body| (4..=MAX_BLOCK + 4).contains(&<[u8]>::len(body)))
                    .ok_or_else(|| corrupt("dense table block span"))?;
                if (local_block == 0 && begin != 0)
                    || digest(body) != directory[at + 4..at + DIRECTORY_ENTRY]
                {
                    return Err(corrupt("dense table block checksum"));
                }
                let block_rows = self.rows(block, ROWS_PER_BLOCK);
                let body = decode(body, block_rows, &mut decoded, &mut budget)?;
                let first = u64::from(self.first) + (block * ROWS_PER_BLOCK) as u64;
                let mut deliver = |key: u32| {
                    let slot = (u64::from(key) - first) as usize;
                    let begin = slot.checked_sub(1).map_or(0, |slot| end_offset(body, slot));
                    let end = end_offset(body, slot);
                    let value = &body[block_rows * 2 + begin..block_rows * 2 + end];
                    budget.entry(value.len() as u64)?;
                    visit(key, Some(value))
                };
                match selected {
                    Selection::Keys(keys) => keys.iter().copied().try_for_each(&mut deliver)?,
                    Selection::All(_) => (first..first + block_rows as u64)
                        .try_for_each(|key| deliver(key as u32))?,
                    Selection::Range { start, end, .. } => {
                        let lo = first.max(u64::from(start));
                        let hi = (first + block_rows as u64 - 1).min(u64::from(end));
                        if lo <= hi {
                            (lo..=hi).try_for_each(|key| deliver(key as u32))?;
                        }
                    }
                }
            }
            budget.time()?;
        }
        budget.time()
    }

    fn rows(&self, region: usize, width: usize) -> usize {
        width.min(self.count - region * width)
    }

    fn regions<'a>(
        self,
        width: usize,
        ordinals: std::ops::Range<usize>,
        mut selection: Selection<'a>,
    ) -> impl Iterator<Item = Region<'a>> {
        let mut covered = match selection {
            Selection::Range { start, end, .. } if !ordinals.is_empty() => {
                let ord_lo = u64::from(self.first) + ordinals.start as u64;
                let ord_hi = u64::from(self.first) + (ordinals.end - 1) as u64;
                let lo = ord_lo.max(u64::from(start));
                let hi = ord_hi.min(u64::from(end));
                if lo <= hi {
                    let first_ord = (lo - u64::from(self.first)) as usize;
                    let last_ord = (hi - u64::from(self.first)) as usize;
                    first_ord / width..(last_ord / width) + 1
                } else {
                    0..0
                }
            }
            Selection::Range { .. } => 0..0,
            _ => ordinals.start / width..ordinals.end.div_ceil(width),
        };
        std::iter::from_fn(move || match &mut selection {
            Selection::All(_) => covered
                .next()
                .map(|region| Region::Values(region, Selection::All(0))),
            Selection::Range { base, start, end } => covered.next().map(|region| {
                Region::Values(
                    region,
                    Selection::Range {
                        base: *base,
                        start: *start,
                        end: *end,
                    },
                )
            }),
            Selection::Keys(keys) => {
                let first = *keys.first()?;
                let Some(ordinal) = first
                    .checked_sub(self.first)
                    .filter(|&key| (key as usize) < self.count)
                else {
                    *keys = &keys[1..];
                    return Some(Region::Miss(first));
                };
                let region = ordinal as usize / width;
                let end = u64::from(self.first) + ((region + 1) * width).min(self.count) as u64;
                let split = if keys.get(1).is_some_and(|&key| u64::from(key) < end) {
                    keys.partition_point(|&key| u64::from(key) < end)
                } else {
                    1
                };
                let (selected, rest) = keys.split_at(split);
                *keys = rest;
                Some(Region::Values(region, Selection::Keys(selected)))
            }
        })
    }
}

enum Region<'a> {
    Miss(u32),
    Values(usize, Selection<'a>),
}

#[derive(Default)]
struct ShardWorkspace {
    encoded: Vec<u8>,
    directory: FrameDecoder,
    slab: FrameDecoder,
}

impl ShardWorkspace {
    fn read<'a, S: ReadAt>(
        &'a mut self,
        reader: &Reader,
        source: &'a S,
        references: [ObjectRef; 2],
        expected: [usize; 2],
        budget: &mut Budget,
    ) -> Result<(&'a [u8], &'a [u8])> {
        let mut requests = [ReadRequest {
            offset: 0,
            length: 0,
        }; 2];
        for ((request, reference), expected) in requests.iter_mut().zip(references).zip(expected) {
            let maximum = expected + 8 + wire::FRAME + 7;
            if reference.address.length as usize > maximum {
                return Err(corrupt("dense table frame length"));
            }
            budget.charge_reference(reference)?;
            budget.charge_decoded(expected + 8)?;
            *request = reader.request(reference)?;
        }
        let [directory, slab] = read_pair(source, requests, &mut self.encoded, budget)?;
        Ok((
            proof_body(
                reader,
                references[0],
                directory,
                &mut self.directory,
                expected[0],
            )?,
            proof_body(reader, references[1], slab, &mut self.slab, expected[1])?,
        ))
    }
}

fn read_pair<'a, S: ReadAt>(
    source: &'a S,
    [directory, slab]: [ReadRequest; 2],
    scratch: &'a mut Vec<u8>,
    budget: &Budget,
) -> Result<[&'a [u8]; 2]> {
    let first_len = directory.length as usize;
    let second_len = slab.length as usize;
    let first = source.slice_at(directory.offset, first_len);
    let second = source.slice_at(slab.offset, second_len);
    if let (Some(first), Some(second)) = (first, second) {
        return Ok([first, second]);
    }

    let first_copy = if first.is_some() { 0 } else { first_len };
    let second_copy = if second.is_some() { 0 } else { second_len };
    let needed = first_copy + second_copy;
    budget.memory(needed)?;
    if scratch.len() < needed {
        scratch.resize(needed, 0);
    }
    if first.is_none()
        && second.is_none()
        && directory.offset.checked_add(u64::from(directory.length)) == Some(slab.offset)
    {
        source.read_exact_at(directory.offset, &mut scratch[..needed])?;
        let (directory, slab) = scratch[..needed].split_at(first_len);
        return Ok([directory, slab]);
    }

    let (directory_copy, slab_copy) = scratch[..needed].split_at_mut(first_copy);
    let directory = match first {
        Some(bytes) => bytes,
        None => {
            source.read_exact_at(directory.offset, directory_copy)?;
            directory_copy
        }
    };
    let slab = match second {
        Some(bytes) => bytes,
        None => {
            source.read_exact_at(slab.offset, slab_copy)?;
            slab_copy
        }
    };
    Ok([directory, slab])
}

fn proof_body<'a>(
    reader: &Reader,
    reference: ObjectRef,
    encoded: &'a [u8],
    decoder: &'a mut FrameDecoder,
    expected: usize,
) -> Result<&'a [u8]> {
    if let Some(body) = wire::stored_byte_body(reference, encoded)? {
        if body.len() != expected {
            return Err(corrupt("dense table byte length"));
        }
        // The root authenticates the directory, and the directory authenticates
        // the selected stored blocks. The reader never exposes unverified bytes.
        return Ok(body);
    }
    let view = reader.decode_frame_view(reference, encoded, decoder, expected + 8)?;
    if (view.kind, view.version, view.child_count(), view.body.len()) != (7, 1, 0, expected) {
        return Err(corrupt("dense table byte leaf"));
    }
    Ok(view.body)
}

fn end_offset(body: &[u8], slot: usize) -> usize {
    usize::from(u16::from_le_bytes(
        body[slot * 2..slot * 2 + 2].try_into().unwrap(),
    ))
}

fn decode<'a>(
    encoded: &'a [u8],
    rows: usize,
    decoded: &'a mut [u8; MAX_BLOCK],
    budget: &mut Budget,
) -> Result<&'a [u8]> {
    let header = read_u32(encoded);
    let length = (header & !COMPRESSED) as usize;
    if length < rows * 2 || length > MAX_BLOCK {
        return Err(corrupt("dense table decoded block size"));
    }
    budget.charge_decoded(length)?;
    let body = if header & COMPRESSED != 0 {
        let output = &mut decoded[..length];
        if lz4_flex::block::decompress_into(&encoded[4..], output)
            .map_err(|_| corrupt("dense table LZ4 block"))?
            != length
        {
            return Err(corrupt("dense table LZ4 length"));
        }
        output
    } else {
        if encoded.len() != length + 4 {
            return Err(corrupt("dense table stored block size"));
        }
        &encoded[4..]
    };
    let mut previous = 0;
    for slot in 0..rows {
        let end = end_offset(body, slot);
        if end < previous {
            return Err(corrupt("dense table value offsets"));
        }
        previous = end;
    }
    if previous != length - rows * 2 {
        return Err(corrupt("dense table block trailing bytes"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{
        MemoryStore,
        indexed_table::IndexedTable,
        resources::{ArchiveBuilder, snapshot},
        wire::FRAME,
    };

    fn publish(store: &mut MemoryStore, profile: Profile) {
        let directory = ArchiveBuilder::new(store).finish_directory().unwrap();
        let snapshot = snapshot(store, directory, vec![profile], Vec::new()).unwrap();
        store.publish(snapshot).unwrap();
    }

    fn row(ordinal: u32) -> Vec<u8> {
        if ordinal.is_multiple_of(5) {
            Vec::new()
        } else {
            ordinal.to_le_bytes().repeat((ordinal % 7 + 1) as usize)
        }
    }

    struct CountingRead<'a> {
        data: &'a [u8],
        reads: std::cell::RefCell<Vec<(u64, usize)>>,
    }

    impl ReadAt for CountingRead<'_> {
        fn len(&self) -> Result<u64> {
            Ok(self.data.len() as u64)
        }

        fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> Result<()> {
            self.reads.borrow_mut().push((offset, output.len()));
            self.data.read_exact_at(offset, output)
        }
    }

    #[test]
    fn positional_reads_combine_adjacent_ranges_and_preserve_gaps() {
        let source = CountingRead {
            data: b"directoryslab--separate",
            reads: Default::default(),
        };
        let mut scratch = Vec::new();
        let budget = Budget::new(Limits::default());
        let directory = ReadRequest {
            offset: 0,
            length: 9,
        };
        let adjacent = ReadRequest {
            offset: 9,
            length: 4,
        };
        let separate = ReadRequest {
            offset: 15,
            length: 8,
        };
        assert_eq!(
            read_pair(&source, [directory, adjacent], &mut scratch, &budget).unwrap(),
            [&b"directory"[..], &b"slab"[..]],
        );
        assert_eq!(*source.reads.borrow(), [(0, 13)]);
        source.reads.borrow_mut().clear();
        assert_eq!(
            read_pair(&source, [directory, separate], &mut scratch, &budget).unwrap(),
            [&b"directory"[..], &b"separate"[..]],
        );
        assert_eq!(*source.reads.borrow(), [(0, 9), (15, 8)]);
    }

    #[test]
    fn dense_partitions_preserve_order_without_splitting_a_shard() {
        use std::num::NonZeroUsize;
        let first = 42;
        let count = (3 * ROWS_PER_SHARD + 1) as u32;
        let limits = Limits::default();
        let mut memory = MemoryStore::sealed();
        let profile = build_dense(&mut memory, first, (0..count).map(row), &limits).unwrap();
        publish(&mut memory, profile);
        let store = PositionalStore::open(memory.as_bytes()).unwrap();
        let table = IndexedTable::open(&store, &limits).unwrap().unwrap();
        let width = ROWS_PER_SHARD as u32;
        let keys = [
            0,
            0,
            first - 1,
            first,
            first + 1,
            first + 2,
            first + width - 1,
            first + width,
            first + width,
            first + 2 * width,
            first + 3 * width,
            first + count,
            u32::MAX,
        ];
        for n in [1, 2, 3, 7, 12] {
            let ranges = table
                .partition_keys(&keys, NonZeroUsize::new(n).unwrap())
                .unwrap();
            assert!(ranges.len() <= n);
            assert!(ranges.iter().all(|range| !range.is_empty()));
            assert_eq!(ranges.concat(), keys);
            assert!(ranges.windows(2).all(|r| {
                let (a, b) = (*r[0].last().unwrap(), r[1][0]);
                a < first || b >= first + count || (a - first) / width != (b - first) / width
            }));
        }
        assert!(
            table
                .partition_keys(&[], NonZeroUsize::MIN)
                .unwrap()
                .is_empty()
        );
        assert!(table.partition_keys(&[3, 2], NonZeroUsize::MIN).is_err());
    }

    #[test]
    fn dense_tables_preserve_boundaries_and_exact_values_across_codecs() {
        let limits = Limits::default();
        let count = ROWS_PER_SHARD as u32 + 7;
        let first = u32::MAX - count + 1;
        for level in [0, 3] {
            let mut store = MemoryStore::sealed();
            store.set_compression_level(level);
            let profile = build_dense(&mut store, first, (0..count).map(row), &limits).unwrap();
            publish(&mut store, profile);
            let positional = PositionalStore::open(store.as_bytes()).unwrap();
            let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
            let query = [
                first - 1,
                first,
                first,
                first + 31,
                first + 32,
                first + ROWS_PER_SHARD as u32 - 1,
                first + ROWS_PER_SHARD as u32,
                u32::MAX,
            ];
            let mut output = Vec::new();
            reader
                .visit(&query, &limits, |key, value| {
                    output.push((key, value.map(<[u8]>::to_vec)));
                    Ok(())
                })
                .unwrap();
            let expected: Vec<_> = query
                .into_iter()
                .map(|key| (key, key.checked_sub(first).map(row)))
                .collect();
            assert_eq!(output, expected);
            let prepared = reader.prepare(&limits).unwrap();
            for key in first..=u32::MAX {
                assert_eq!(prepared.get(key), Some(row(key - first).as_slice()));
            }
            assert_eq!(prepared.get(first - 1), None);
        }
    }

    #[test]
    fn authenticated_block_ranges_detect_corruption_without_yielding_rows() {
        let limits = Limits::default();
        let mut store = MemoryStore::sealed();
        store.set_compression_level(0);
        let profile = build_dense(&mut store, 1, (0..64).map(row), &limits).unwrap();
        publish(&mut store, profile);
        let snapshot = store.reader().unwrap().snapshot().unwrap();
        let published =
            super::super::super::profiles::SnapshotProfiles::discover(&store, snapshot, &limits)
                .unwrap();
        let root = published
            .open_root(&store, ID, VERSION, &limits, |_| false)
            .unwrap()
            .unwrap();
        let [directory, data] = <[ObjectRef; 2]>::try_from(root.children()).unwrap();
        for corrupted in [data, directory] {
            let mut changed = store.as_bytes().to_vec();
            changed[corrupted.address.offset as usize + FRAME + 8 + 11] ^= 1;
            let positional = PositionalStore::open(changed).unwrap();
            let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
            assert!(matches!(
                reader.visit(&[1], &limits, |_, _| unreachable!()),
                Err(Error::Corrupt(_))
            ));
        }
        let mut changed = store.as_bytes().to_vec();
        let offset = store.get(directory).unwrap().bytes;
        let second = read_u32(&offset[DIRECTORY_ENTRY..]) as usize;
        changed[data.address.offset as usize + FRAME + 8 + second + 4] ^= 1;
        let source = CountingRead {
            data: &changed,
            reads: Default::default(),
        };
        let positional = PositionalStore::open(source).unwrap();
        let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
        reader
            .visit(&[1], &limits, |_, value| {
                assert_eq!(value, Some(&[][..]));
                Ok(())
            })
            .unwrap();
        assert!(matches!(reader.prepare(&limits), Err(Error::Corrupt(_))));
    }

    #[test]
    fn dense_writer_checks_range_and_empty_tables() {
        let limits = Limits::default();
        let mut store = MemoryStore::sealed();
        assert!(matches!(
            build_dense(&mut store, u32::MAX, [b"a", b"b"], &limits),
            Err(Error::Limit("dense table key range"))
        ));
        let oversized = vec![0; MAX_BLOCK];
        assert!(matches!(
            build_dense(&mut store, 0, [oversized], &limits),
            Err(Error::Limit("dense table block bytes"))
        ));
        let profile = build_dense(&mut store, 0, std::iter::empty::<&[u8]>(), &limits).unwrap();
        publish(&mut store, profile);
        let positional = PositionalStore::open(store.as_bytes()).unwrap();
        let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
        reader
            .visit(&[0, u32::MAX], &limits, |_, value| {
                assert_eq!(value, None);
                Ok(())
            })
            .unwrap();
    }
}
