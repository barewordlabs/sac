//! Explicit recovery. Only publication binding or an externally expected ID
//! chooses the recovered root. Candidate positions provide no authority.
use super::*;
use crate::v1::{ChunkAddress, LocatorPolicy, Preamble, ReadAt, Slot, Trailer, wire};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};

/// Fast identity hasher for 32-byte BLAKE3 [`ObjectHash`] keys (already
/// cryptographically uniform, so SipHash adds pure overhead).
#[derive(Default)]
struct Blake3PrefixHasher(u64);
impl Hasher for Blake3PrefixHasher {
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        } else {
            let mut acc = 0u64;
            for (i, &b) in bytes.iter().enumerate() {
                acc |= u64::from(b) << (i * 8);
            }
            self.0 = acc;
        }
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
type CandidateMap = HashMap<ObjectHash, CandidateRow, BuildHasherDefault<Blake3PrefixHasher>>;

/// What a salvage recovered, and on whose authority.
#[derive(Clone, Debug)]
pub struct SalvageReport {
    /// The recovered snapshot in the destination.
    pub snapshot: ObjectRef,
    /// Identity of the snapshot.
    pub snapshot_id: ObjectHash,
    /// Bytes that were searched.
    pub scanned_bytes: u64,
    /// Frames that could be objects.
    pub candidates: u64,
    /// What selected the snapshot: a publication of the file, or the caller.
    pub authority: String,
    /// The commit that selected it.
    pub selected_commit: Option<ObjectHash>,
    /// Whether data that belongs to one live file was kept.
    pub attachments_preserved: bool,
    /// Whether anything had to be repaired.
    pub repaired: bool,
}

/// Rebuild a snapshot from a file whose addresses are damaged. A publication in
/// the file or `expected_snapshot` selects it. Nothing that was only found by
/// searching ever does.
pub fn salvage<R: ReadAt + ?Sized, D: ObjectStore + ?Sized>(
    source: &R,
    expected_snapshot: Option<ObjectHash>,
    destination: &mut D,
    limits: Limits,
) -> Result<SalvageReport> {
    let mut accounting = Accounting::new(limits.clone());
    let (wanted, authority, selected_commit) = if let Some(expected) = expected_snapshot {
        (expected, "externally-expected-snapshot".to_owned(), None)
    } else {
        authorized_snapshot(source, &mut accounting)?
    };
    let len = source.len()?;
    let memory_entries = (accounting.limits.max_memory_bytes / 4) / 96;
    let mut index = CandidateIndex {
        source,
        storage: RefCell::new(CandidateStorage::InMemory {
            map: CandidateMap::default(),
            limit: memory_entries,
        }),
        accounting: RefCell::new(accounting),
        scratch: RefCell::new(Vec::new()),
    };
    let mut offset = 0u64;
    let mut candidates = 0u64;
    let mut window = Vec::new();
    let mut window_start = 0u64;
    while offset
        .checked_add(wire::FRAME as u64)
        .is_some_and(|end| end <= len)
    {
        index.accounting.borrow().time()?;
        if offset < window_start || offset + wire::FRAME as u64 > window_start + window.len() as u64
        {
            let n = (len - offset).min(1024 * 1024) as usize;
            index.accounting.borrow_mut().read(n as u64)?;
            window.resize(n, 0);
            source.read_exact_at(offset, &mut window)?;
            window_start = offset;
        }
        let relative = (offset - window_start) as usize;
        let header = &window[relative..relative + wire::FRAME];
        if header.starts_with(b"SO1\0") {
            index.accounting.borrow_mut().attempt()?;
            if let Ok(span) = wire::frame_span(header)
                && offset
                    .checked_add(span as u64)
                    .is_some_and(|end| end <= len)
            {
                let hash = ObjectHash(header[16..48].try_into().unwrap());
                let r = ObjectRef {
                    hash,
                    address: ChunkAddress {
                        offset,
                        length: span as u32,
                    },
                };
                // Every candidate is verified, including candidates inside
                // another frame. Failed claims advance exactly eight bytes.
                match index.read_candidate(r) {
                    Ok(_) => {
                        index.insert(r)?;
                        candidates += 1;
                    }
                    Err(Error::Corrupt(_) | Error::Unsupported(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        offset = offset
            .checked_add(8)
            .ok_or(Error::Limit("salvage scan offset"))?;
    }
    let snapshot = rebuild(&index, destination, wanted)?;
    let reader = ArchiveReader::open(destination, snapshot, limits)?;
    reader.verify()?;
    Ok(SalvageReport {
        snapshot,
        snapshot_id: wanted,
        scanned_bytes: len,
        candidates,
        authority,
        selected_commit,
        attachments_preserved: false,
        repaired: true,
    })
}

struct Accounting {
    limits: Limits,
    start: Instant,
    source: u64,
    decoded: u64,
    attempts: u64,
    temp: u64,
    edges: u64,
}
impl Accounting {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            start: Instant::now(),
            source: 0,
            decoded: 0,
            attempts: 0,
            temp: 0,
            edges: 0,
        }
    }
    fn time(&self) -> Result<()> {
        if self.start.elapsed() > self.limits.max_elapsed {
            Err(Error::Limit("salvage elapsed work"))
        } else {
            Ok(())
        }
    }
    fn read(&mut self, n: u64) -> Result<()> {
        self.time()?;
        charge(
            &mut self.source,
            n,
            self.limits.max_source_bytes,
            "salvage source bytes",
        )
    }
    fn attempt(&mut self) -> Result<()> {
        self.time()?;
        charge(
            &mut self.attempts,
            1,
            self.limits.max_frames,
            "salvage candidate attempts",
        )
    }
    fn decoded(&mut self, n: u64) -> Result<()> {
        charge(
            &mut self.decoded,
            n,
            self.limits.max_decoded_bytes,
            "salvage decoded bytes",
        )
    }
    fn temporary(&mut self, n: u64) -> Result<()> {
        charge(
            &mut self.temp,
            n,
            self.limits.max_temp_bytes,
            "salvage temporary storage",
        )
    }
    fn edge(&mut self) -> Result<()> {
        self.time()?;
        charge(
            &mut self.edges,
            1,
            self.limits.max_edges,
            "salvage dependency edges",
        )
    }
    fn memory(&self, bytes: usize) -> Result<()> {
        if bytes > self.limits.max_memory_bytes {
            Err(Error::Limit("salvage resident memory"))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
struct CandidateRow {
    source: ChunkAddress,
    /// 0 = unseen, 1 = completed, 2 = active (on DFS path)
    state: u8,
    dest: ChunkAddress,
}

const DISK_ROW: usize = 57; // 32 hash + 12 source + 1 state + 12 dest

struct DiskCandidateTable {
    file: File,
    capacity: u64,
    count: u64,
}
impl DiskCandidateTable {
    fn new(capacity: u64, accounting: &mut Accounting) -> Result<Self> {
        let capacity = capacity.max(64).next_power_of_two();
        let bytes = capacity
            .checked_mul(DISK_ROW as u64)
            .ok_or(Error::Limit("salvage candidate table"))?;
        accounting.temporary(bytes)?;
        let file = tempfile::tempfile()?;
        file.set_len(bytes)?;
        Ok(Self {
            file,
            capacity,
            count: 0,
        })
    }
    fn slot_of(hash: &ObjectHash, mask: u64) -> u64 {
        u64::from_le_bytes(hash.0[..8].try_into().unwrap()) & mask
    }
    fn read_slot(&mut self, slot: u64) -> Result<[u8; DISK_ROW]> {
        let mut row = [0u8; DISK_ROW];
        self.file.seek(SeekFrom::Start(slot * DISK_ROW as u64))?;
        self.file.read_exact(&mut row)?;
        Ok(row)
    }
    fn write_slot(&mut self, slot: u64, row: &[u8; DISK_ROW]) -> Result<()> {
        self.file.seek(SeekFrom::Start(slot * DISK_ROW as u64))?;
        self.file.write_all(row)?;
        Ok(())
    }
    fn encode_row(hash: ObjectHash, entry: CandidateRow) -> [u8; DISK_ROW] {
        let mut row = [0u8; DISK_ROW];
        row[..32].copy_from_slice(&hash.0);
        row[32..40].copy_from_slice(&entry.source.offset.to_le_bytes());
        row[40..44].copy_from_slice(&entry.source.length.to_le_bytes());
        row[44] = entry.state;
        row[45..53].copy_from_slice(&entry.dest.offset.to_le_bytes());
        row[53..57].copy_from_slice(&entry.dest.length.to_le_bytes());
        row
    }
    fn decode_row(row: &[u8; DISK_ROW]) -> Option<(ObjectHash, CandidateRow)> {
        let length = u32::from_le_bytes(row[40..44].try_into().unwrap());
        if length == 0 {
            return None;
        }
        Some((
            ObjectHash(row[..32].try_into().unwrap()),
            CandidateRow {
                source: ChunkAddress {
                    offset: u64::from_le_bytes(row[32..40].try_into().unwrap()),
                    length,
                },
                state: row[44],
                dest: ChunkAddress {
                    offset: u64::from_le_bytes(row[45..53].try_into().unwrap()),
                    length: u32::from_le_bytes(row[53..57].try_into().unwrap()),
                },
            },
        ))
    }
    fn grow(&mut self, accounting: &mut Accounting) -> Result<()> {
        let new_cap = self
            .capacity
            .checked_mul(2)
            .ok_or(Error::Limit("salvage candidate table"))?;
        let mut next = Self::new(new_cap, accounting)?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::with_capacity(64 * 1024, &mut self.file);
        let mut raw = [0u8; DISK_ROW];
        for _ in 0..self.capacity {
            reader.read_exact(&mut raw)?;
            if let Some((hash, entry)) = Self::decode_row(&raw) {
                next.insert_row(hash, entry, accounting)?;
            }
        }
        *self = next;
        Ok(())
    }
    fn find_slot(&mut self, hash: ObjectHash) -> Result<Option<(u64, CandidateRow)>> {
        let mask = self.capacity - 1;
        let mut slot = Self::slot_of(&hash, mask);
        for _ in 0..self.capacity {
            let raw = self.read_slot(slot)?;
            match Self::decode_row(&raw) {
                None => return Ok(None),
                Some((k, entry)) if k == hash => return Ok(Some((slot, entry))),
                Some(_) => slot = (slot + 1) & mask,
            }
        }
        Ok(None)
    }
    fn insert_row(
        &mut self,
        hash: ObjectHash,
        entry: CandidateRow,
        accounting: &mut Accounting,
    ) -> Result<()> {
        if self.count * 2 >= self.capacity {
            self.grow(accounting)?;
        }
        let mask = self.capacity - 1;
        let mut slot = Self::slot_of(&hash, mask);
        for _ in 0..self.capacity {
            let raw = self.read_slot(slot)?;
            match Self::decode_row(&raw) {
                None => {
                    self.write_slot(slot, &Self::encode_row(hash, entry))?;
                    self.count += 1;
                    return Ok(());
                }
                Some((k, _)) if k == hash => return Ok(()),
                Some(_) => slot = (slot + 1) & mask,
            }
        }
        Err(Error::Limit("salvage candidate table"))
    }
    fn update_row(
        &mut self,
        hash: ObjectHash,
        update: impl FnOnce(&mut CandidateRow),
    ) -> Result<()> {
        let Some((slot, mut entry)) = self.find_slot(hash)? else {
            return Err(Error::Missing);
        };
        update(&mut entry);
        self.write_slot(slot, &Self::encode_row(hash, entry))
    }
}

enum CandidateStorage {
    InMemory { map: CandidateMap, limit: usize },
    Disk(DiskCandidateTable),
}

struct CandidateIndex<'a, R: ReadAt + ?Sized> {
    source: &'a R,
    storage: RefCell<CandidateStorage>,
    accounting: RefCell<Accounting>,
    scratch: RefCell<Vec<u8>>,
}
impl<R: ReadAt + ?Sized> CandidateIndex<'_, R> {
    fn insert(&mut self, reference: ObjectRef) -> Result<()> {
        let row = CandidateRow {
            source: reference.address,
            state: 0,
            dest: ChunkAddress {
                offset: 0,
                length: 0,
            },
        };
        let mut storage = self.storage.borrow_mut();
        let need_spill = match &mut *storage {
            CandidateStorage::InMemory { map, limit } => {
                if map.contains_key(&reference.hash) {
                    return Ok(());
                }
                if map.len() < *limit {
                    map.insert(reference.hash, row);
                    return Ok(());
                }
                true
            }
            CandidateStorage::Disk(disk) => {
                return disk.insert_row(reference.hash, row, &mut self.accounting.borrow_mut());
            }
        };
        if need_spill {
            let mut accounting = self.accounting.borrow_mut();
            let old = match std::mem::replace(
                &mut *storage,
                CandidateStorage::InMemory {
                    map: CandidateMap::default(),
                    limit: 0,
                },
            ) {
                CandidateStorage::InMemory { map, .. } => map,
                CandidateStorage::Disk(_) => unreachable!(),
            };
            let mut disk =
                DiskCandidateTable::new(((old.len() as u64 + 1) * 2).max(64), &mut accounting)?;
            for (k, v) in old {
                disk.insert_row(k, v, &mut accounting)?;
            }
            disk.insert_row(reference.hash, row, &mut accounting)?;
            *storage = CandidateStorage::Disk(disk);
        }
        Ok(())
    }
    fn get_row(&self, hash: ObjectHash) -> Result<CandidateRow> {
        let mut storage = self.storage.borrow_mut();
        match &mut *storage {
            CandidateStorage::InMemory { map, .. } => map.get(&hash).copied().ok_or(Error::Missing),
            CandidateStorage::Disk(disk) => disk
                .find_slot(hash)?
                .map(|(_, row)| row)
                .ok_or(Error::Missing),
        }
    }
    fn source_ref(&self, hash: ObjectHash) -> Result<ObjectRef> {
        let row = self.get_row(hash)?;
        Ok(ObjectRef {
            hash,
            address: row.source,
        })
    }
    fn destination_ref(&self, hash: ObjectHash) -> Result<Option<ObjectRef>> {
        let row = self.get_row(hash)?;
        if row.state != 1 {
            return Ok(None);
        }
        Ok(Some(ObjectRef {
            hash,
            address: row.dest,
        }))
    }
    fn active(&self, hash: ObjectHash) -> Result<bool> {
        Ok(self.get_row(hash)?.state == 2)
    }
    fn mark_active(&self, hash: ObjectHash) -> Result<()> {
        let mut storage = self.storage.borrow_mut();
        match &mut *storage {
            CandidateStorage::InMemory { map, .. } => {
                map.get_mut(&hash).ok_or(Error::Missing)?.state = 2;
                Ok(())
            }
            CandidateStorage::Disk(disk) => disk.update_row(hash, |row| row.state = 2),
        }
    }
    fn completed(&self, reference: ObjectRef) -> Result<()> {
        let mut storage = self.storage.borrow_mut();
        match &mut *storage {
            CandidateStorage::InMemory { map, .. } => {
                let row = map.get_mut(&reference.hash).ok_or(Error::Missing)?;
                row.state = 1;
                row.dest = reference.address;
                Ok(())
            }
            CandidateStorage::Disk(disk) => disk.update_row(reference.hash, |row| {
                row.state = 1;
                row.dest = reference.address;
            }),
        }
    }
    fn read_candidate(&self, reference: ObjectRef) -> Result<CanonicalObject> {
        let length = reference.address.length as usize;
        self.accounting
            .borrow()
            .memory(1024 * 1024 + 3 * crate::v1::MAX_CHUNK_SIZE)?;
        self.accounting.borrow_mut().read(length as u64)?;
        let mut bytes = self.scratch.borrow_mut();
        bytes.resize(length, 0);
        self.source
            .read_exact_at(reference.address.offset, &mut bytes)?;
        let decoded = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as u64;
        self.accounting.borrow_mut().decoded(decoded)?;
        let object = wire::decode_frame_salvage(reference, &bytes)?;
        Ok(object)
    }
}

// A bounded on-disk LIFO keeps long retained histories off the call stack.
// Candidate rows already hold the active/completed color and rebuilt locator.
struct RebuildStack {
    file: File,
    len: u64,
    reserved: u64,
}
impl RebuildStack {
    fn new<R: ReadAt + ?Sized>(index: &CandidateIndex<'_, R>) -> Result<Self> {
        index.accounting.borrow_mut().temporary(4096)?;
        Ok(Self {
            file: tempfile::tempfile()?,
            len: 0,
            reserved: 4096,
        })
    }
    fn push<R: ReadAt + ?Sized>(
        &mut self,
        index: &CandidateIndex<'_, R>,
        hash: ObjectHash,
        exit: bool,
    ) -> Result<()> {
        let end = self
            .len
            .checked_add(1)
            .and_then(|n| n.checked_mul(33))
            .ok_or(Error::Limit("salvage stack storage"))?;
        let reserved = end
            .checked_add(4095)
            .ok_or(Error::Limit("salvage stack storage"))?
            / 4096
            * 4096;
        if reserved > self.reserved {
            index
                .accounting
                .borrow_mut()
                .temporary(reserved - self.reserved)?;
            self.reserved = reserved;
        }
        self.file.seek(SeekFrom::Start(self.len * 33))?;
        self.file.write_all(&hash.0)?;
        self.file.write_all(&[u8::from(exit)])?;
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Result<Option<(ObjectHash, bool)>> {
        if self.len == 0 {
            return Ok(None);
        }
        self.file.seek(SeekFrom::Start((self.len - 1) * 33))?;
        let mut frame = [0; 33];
        self.file.read_exact(&mut frame)?;
        self.len -= 1;
        Ok(Some((
            ObjectHash(frame[..32].try_into().unwrap()),
            frame[32] != 0,
        )))
    }
}
fn rebuild<R: ReadAt + ?Sized, D: ObjectStore + ?Sized>(
    index: &CandidateIndex<'_, R>,
    destination: &mut D,
    root: ObjectHash,
) -> Result<ObjectRef> {
    let mut stack = RebuildStack::new(index)?;
    index.accounting.borrow_mut().edge()?;
    stack.push(index, root, false)?;
    while let Some((hash, exit)) = stack.pop()? {
        index.accounting.borrow().time()?;
        if index.destination_ref(hash)?.is_some() {
            continue;
        }
        if !exit {
            if index.active(hash)? {
                return Err(corrupt("salvage cyclic dependencies"));
            }
            let object = index.read_candidate(index.source_ref(hash)?)?;
            if object.children.is_empty() {
                // Leaf objects (95%+ of chunks) have no dependencies: write and
                // complete immediately without a redundant second decode pass.
                let reference = destination.put(object.kind, object.version, &object.bytes, &[])?;
                if reference.hash != hash {
                    return Err(corrupt("salvage changed canonical object"));
                }
                index.completed(reference)?;
                continue;
            }
            index.mark_active(hash)?;
            stack.push(index, hash, true)?;
            for child in object.children.iter().rev() {
                index.accounting.borrow_mut().edge()?;
                stack.push(index, child.hash, false)?;
            }
        } else {
            let object = index.read_candidate(index.source_ref(hash)?)?;
            let mut children = Vec::with_capacity(object.children.len());
            for child in &object.children {
                children.push(
                    index
                        .destination_ref(child.hash)?
                        .ok_or_else(|| corrupt("salvage unfinished dependency"))?,
                );
            }
            let reference =
                destination.put(object.kind, object.version, &object.bytes, &children)?;
            if reference.hash != hash {
                return Err(corrupt("salvage changed canonical object"));
            }
            index.completed(reference)?;
        }
    }
    index
        .destination_ref(root)?
        .ok_or_else(|| corrupt("salvage root was not rebuilt"))
}

fn authorized_snapshot<R: ReadAt + ?Sized>(
    source: &R,
    budget: &mut Accounting,
) -> Result<(ObjectHash, String, Option<ObjectHash>)> {
    let len = source.len()?;
    if len < 128 {
        return Err(corrupt(
            "salvage requires publication authority or expected snapshot",
        ));
    }
    budget.read(128)?;
    let mut preamble = [0; 128];
    source.read_exact_at(0, &mut preamble)?;
    let header = Preamble::decode(&preamble)?;
    let (offset, selected) = match header.policy {
        LocatorPolicy::Sealed => (
            len.checked_sub(160)
                .ok_or_else(|| corrupt("short sealed trailer"))?,
            None,
        ),
        LocatorPolicy::Live => {
            budget.read(3968)?;
            let mut padding = [0; 3968];
            source.read_exact_at(128, &mut padding)?;
            // A note of interrupted maintenance is no obstacle: salvage looks at
            // each object that is there.
            if !padding.starts_with(&wire::MAINTENANCE_MAGIC) && padding.iter().any(|b| *b != 0) {
                return Err(corrupt("live bootstrap padding"));
            }
            budget.read(8192)?;
            let mut bytes = [0; 8192];
            source.read_exact_at(4096, &mut bytes)?;
            let mut slots = Vec::new();
            for i in 0..2 {
                match Slot::decode(&bytes[i * 4096..(i + 1) * 4096], &header, i) {
                    Ok(Some(slot)) => slots.push(slot),
                    Ok(None) => {}
                    Err(Error::Corrupt(reason)) if reason == "slot checksum" => {}
                    Err(e) => return Err(e),
                }
            }
            slots.sort_by_key(|s| s.generation);
            let slot = slots.pop().ok_or(Error::RecoveryRequired)?;
            (slot.trailer_offset, Some(slot))
        }
    };
    if offset.checked_add(160).is_none_or(|end| end > len) {
        return Err(corrupt("authorized trailer outside source"));
    }
    budget.read(160)?;
    let mut bytes = [0; 160];
    source.read_exact_at(offset, &mut bytes)?;
    let trailer = Trailer::decode(&bytes, &header, offset, len)?;
    if selected
        .is_some_and(|s| s.generation != trailer.generation || s.trailer_digest != trailer.digest())
    {
        return Err(corrupt("salvage slot trailer mismatch"));
    }
    wire::validate_address(
        trailer.commit.address,
        wire::control_start(header.first_record_offset(), trailer.committed_end)?,
        offset,
    )?;
    budget.read(trailer.commit.address.length as u64)?;
    let mut encoded = vec![0; trailer.commit.address.length as usize];
    source.read_exact_at(trailer.commit.address.offset, &mut encoded)?;
    let commit = wire::decode_frame_salvage(trailer.commit, &encoded)?;
    if commit.kind != 1 || commit.version != 1 {
        return Err(corrupt("authorized commit type"));
    }
    let body = cbor::decode(&commit.bytes)?;
    let fields = values(&body)?;
    if fields.len() != 3 {
        return Err(corrupt("authorized commit arity"));
    }
    if header.policy == LocatorPolicy::Sealed && fields[2] != Value::Null {
        return Err(corrupt("sealed publication has local root"));
    }
    let wanted = child(&commit, &fields[0])?.hash;
    Ok((
        wanted,
        if selected.is_some() {
            "selected-live-publication"
        } else {
            "sealed-eof-publication"
        }
        .into(),
        Some(trailer.commit.hash),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{MemoryStore, PositionalStore};

    #[test]
    fn candidate_index_spills_to_disk_grows_and_rebuilds_archive() {
        let mut source_store = MemoryStore::sealed();
        // > INLINE_LIMIT (48 KiB) with 1 KiB chunks produces 80+ distinct chunk
        // objects, exercising both InMemory->Disk spill and DiskCandidateTable::grow().
        let mut payload = vec![0u8; 80 * 1024];
        for (pos, b) in payload.iter_mut().enumerate() {
            *b = ((pos / 256 * 37 + pos * 13 + (pos >> 10) * 7) & 0xff) as u8;
        }
        {
            let mut builder = ArchiveBuilder::new(&mut source_store);
            builder.set_chunk_size(1024).unwrap();
            builder
                .add_file(&path_from_str("dir/big.bin").unwrap(), &payload)
                .unwrap();
            let snap = builder.finish().unwrap();
            source_store.publish(snap).unwrap();
        }
        let bytes = source_store.as_bytes().to_vec();
        let expected = PositionalStore::open(bytes.clone())
            .unwrap()
            .reader()
            .snapshot()
            .unwrap()
            .hash;

        // Force spill to DiskCandidateTable after just 2 entries so both
        // spill and DiskCandidateTable::grow() execute over 80+ objects.
        let limits = Limits::default();
        let mut index = CandidateIndex {
            source: &bytes,
            storage: RefCell::new(CandidateStorage::InMemory {
                map: CandidateMap::default(),
                limit: 2,
            }),
            accounting: RefCell::new(Accounting::new(limits.clone())),
            scratch: RefCell::new(Vec::new()),
        };
        let len = bytes.len() as u64;
        let mut offset = 0u64;
        while offset + wire::FRAME as u64 <= len {
            let header = &bytes[offset as usize..offset as usize + wire::FRAME];
            if header.starts_with(b"SO1\0")
                && let Ok(span) = wire::frame_span(header)
                && offset + span as u64 <= len
            {
                let r = ObjectRef {
                    hash: ObjectHash(header[16..48].try_into().unwrap()),
                    address: ChunkAddress {
                        offset,
                        length: span as u32,
                    },
                };
                if index.read_candidate(r).is_ok() {
                    index.insert(r).unwrap();
                }
            }
            offset += 8;
        }
        match &*index.storage.borrow() {
            CandidateStorage::Disk(d) => {
                assert!(
                    d.capacity >= 128 && d.count >= 35,
                    "expected disk spill and table growth, got capacity={} count={}",
                    d.capacity,
                    d.count
                );
            }
            CandidateStorage::InMemory { map, .. } => {
                panic!(
                    "expected disk spill, stayed InMemory with len={}",
                    map.len()
                );
            }
        }
        let mut destination = MemoryStore::sealed();
        let rebuilt = rebuild(&index, &mut destination, expected).unwrap();
        assert_eq!(rebuilt.hash, expected);
        let reader = ArchiveReader::open(&destination, rebuilt, limits).unwrap();
        reader.verify().unwrap();
        let recovered = reader
            .read_range(&path_from_str("dir/big.bin").unwrap(), 0, payload.len())
            .unwrap();
        assert_eq!(recovered, payload);
    }
}
