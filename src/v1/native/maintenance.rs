//! Same-inode maintenance. Destructive writes use durable redo records in the
//! file itself, see [`journal`]. Frames are never changed while reachable from
//! either slot or a native pin.
use super::*;
use journal::{Found, Note, Redo, Slide, Work};
use std::os::unix::fs::MetadataExt;

/// Most bytes that one frame can have.
const MAX_FRAME: u64 = MAX_CHUNK_SIZE as u64 + 16384;
/// How unused space inside a live file is reclaimed.
#[derive(Clone, Debug)]
pub struct ReclamationOptions {
    /// Bounds on the work.
    pub limits: resources::Limits,
    /// Return unused space to the filesystem, which leaves holes in the file.
    pub punch_holes: bool,
    /// Distinct sizes of unused space that are remembered for reuse.
    pub max_free_sizes: usize,
    /// A frame can exceed this batching target, but never the SAC frame bound.
    pub journal_batch_bytes: usize,
}
impl Default for ReclamationOptions {
    fn default() -> Self {
        Self {
            limits: resources::Limits::default(),
            punch_holes: true,
            max_free_sizes: 256,
            journal_batch_bytes: 4 << 20,
        }
    }
}
/// What a reclamation or an in-place compaction did.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReclamationStatistics {
    /// File length before.
    pub file_bytes_before: u64,
    /// File length after.
    pub file_bytes_after: u64,
    /// Disk space before.
    pub allocated_bytes_before: u64,
    /// Disk space after.
    pub allocated_bytes_after: u64,
    /// Objects that are in use.
    pub retained_frames: u64,
    /// Objects that are not.
    pub dead_frames: u64,
    /// Bytes returned to the filesystem.
    pub punched_bytes: u64,
    /// Bytes that later writes can reuse.
    pub indexed_reuse_bytes: u64,
    /// Bytes of objects that were moved.
    pub moved_bytes: u64,
    /// Largest size of the journal that makes moves safe.
    pub journal_peak_bytes: u64,
    /// Elapsed time.
    pub elapsed_ns: u64,
}
pub(super) struct FreeFrames {
    buckets: BTreeMap<u32, temporary::FixedRecordStack<8>>,
    budget: temporary::Budget,
    maximum: usize,
}
impl FreeFrames {
    fn new(o: &ReclamationOptions) -> Self {
        Self {
            buckets: BTreeMap::new(),
            budget: temporary::Budget::new(o.limits.max_temp_bytes),
            maximum: o.max_free_sizes,
        }
    }
    fn add(&mut self, r: ObjectRef) -> Result<bool> {
        let size = r.address.length;
        if !self.buckets.contains_key(&size) {
            if self.buckets.len() >= self.maximum {
                return Ok(false);
            }
            self.buckets.insert(
                size,
                temporary::FixedRecordStack::with_budget(self.budget.clone())?,
            );
        }
        self.buckets
            .get_mut(&size)
            .unwrap()
            .push(&r.address.offset.to_le_bytes())?;
        Ok(true)
    }
    pub(super) fn take(&mut self, size: u32) -> Result<Option<u64>> {
        let Some(bucket) = self.buckets.get_mut(&size) else {
            return Ok(None);
        };
        Ok(bucket.pop()?.map(u64::from_le_bytes))
    }
}
fn allocated(f: &File) -> Result<u64> {
    Ok(f.metadata()?.blocks().saturating_mul(512))
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn tick(start: Instant, o: &ReclamationOptions) -> Result<()> {
    if start.elapsed() > o.limits.max_elapsed {
        Err(Error::Limit("same-file maintenance elapsed work"))
    } else {
        Ok(())
    }
}
struct FrozenFile {
    file: File,
    header: wire::Preamble,
    end: u64,
}
impl FrozenFile {
    fn capture(store: &NativeStore) -> Result<Self> {
        Ok(Self {
            file: store.file.lock().unwrap().try_clone()?,
            header: store.reader.header,
            end: store.end,
        })
    }
}
fn prepare(
    store: &FrozenFile,
    o: &ReclamationOptions,
    disk: temporary::Budget,
) -> Result<temporary::GraphTable> {
    // Includes decoder, largest frame and redo buffers, fixed resident tables,
    // and bounded reader registrations. The store cache is released first.
    if o.limits.max_memory_bytes < 64 << 20 || o.max_free_sizes > 1024 {
        return Err(Error::Limit("maintenance memory budget"));
    }
    if store
        .end
        .checked_mul(3)
        .is_none_or(|n| n > o.limits.max_source_bytes)
    {
        return Err(Error::Limit("maintenance source bytes"));
    }
    let mut inventory = temporary::GraphTable::with_budget(256, disk);
    let start = Instant::now();
    let mut at = store.header.first_record_offset();
    let mut count = 0;
    let f = &store.file;
    while at < store.end {
        tick(start, o)?;
        let (span, header) = record(f, at, store.end)?;
        if let Some(h) = header {
            count += 1;
            if count > o.limits.max_frames {
                return Err(Error::Limit("maintenance source frames"));
            }
            let r = ObjectRef {
                hash: ObjectHash(h[16..48].try_into().unwrap()),
                address: ChunkAddress {
                    offset: at,
                    length: span as u32,
                },
            };
            inventory.insert_cancellable(&at.to_le_bytes(), &spill::encode_ref(r), &|| false)?;
        }
        at += span;
    }
    Ok(inventory)
}
fn mark(
    store: &FrozenFile,
    roots: &[ObjectRef],
    o: &ReclamationOptions,
    disk: temporary::Budget,
) -> Result<temporary::GraphTable> {
    let inventory = prepare(store, o, disk.clone())?;
    let start = Instant::now();
    let mut seen = temporary::GraphTable::with_budget(256, disk.clone());
    let mut stack = DiskStack::with_budget(256, disk)?;
    for r in roots {
        stack.push(*r, false)?;
    }
    let mut decoded = 0u64;
    let mut edges = 0u64;
    let file = &store.file;
    let mut decoder = wire::FrameDecoder::default();
    let mut frame = Vec::new();
    while let Some((r, _)) = stack.pop()? {
        tick(start, o)?;
        let encoded = spill::encode_ref(r);
        if inventory.get(&r.address.offset.to_le_bytes())?.as_deref() != Some(&encoded) {
            return Err(corrupt("maintenance reference is not a top-level frame"));
        }
        if seen.get(&r.address.offset.to_le_bytes())?.is_some() {
            continue;
        }
        frame.resize(r.address.length as usize, 0);
        read_at(file, &mut frame, r.address.offset)?;
        let view = decoder.decode(r, &frame, store.header.first_record_offset(), store.end)?;
        decoded = decoded
            .checked_add((8 + 32 * view.child_count() + view.body.len()) as u64)
            .ok_or(Error::Limit("maintenance decoded bytes"))?;
        edges = edges
            .checked_add(view.child_count() as u64)
            .ok_or(Error::Limit("maintenance edges"))?;
        if decoded > o.limits.max_decoded_bytes || edges > o.limits.max_edges {
            return Err(Error::Limit("maintenance graph work"));
        }
        seen.insert_cancellable(&r.address.offset.to_le_bytes(), &encoded, &|| false)?;
        for i in 0..view.child_count() {
            stack.push(view.child(i).ok_or(Error::Missing)?, false)?;
        }
    }
    Ok(seen)
}
fn selected_roots(store: &NativeStore) -> Result<Vec<ObjectRef>> {
    let mut roots = vec![store.root().ok_or(Error::Missing)?.root];
    let f = store.file.lock().unwrap();
    let length = f.metadata()?.len();
    for i in 0..2 {
        let mut b = [0; 4096];
        read_at(&f, &mut b, 4096 + i as u64 * 4096)?;
        if let Some(slot) = wire::Slot::decode(&b, &store.reader.header, i)? {
            let trailer = read_trailer(&f, &store.reader.header, slot.trailer_offset, &store.io)?;
            if trailer.digest() != slot.trailer_digest
                || trailer.generation != slot.generation
                || trailer.committed_end > length
            {
                return Err(corrupt("maintenance slot authority"));
            }
            roots.push(trailer.commit);
        }
    }
    Ok(roots)
}
fn record(f: &File, offset: u64, end: u64) -> Result<(u64, Option<[u8; 56]>)> {
    let mut h = [0; 56];
    read_at(f, &mut h, offset)?;
    let span = if &h[..8] == b"SAC1END\0" {
        160
    } else {
        wire::frame_span(&h)? as u64
    };
    if offset.checked_add(span).is_none_or(|n| n > end) {
        return Err(corrupt("maintenance record extent"));
    }
    Ok((
        span,
        if span == 160 && &h[..8] == b"SAC1END\0" {
            None
        } else {
            Some(h)
        },
    ))
}
fn owner_private(file: &File) -> Result<()> {
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != platform::uid() || m.mode() & 0o077 != 0 {
        return Err(Error::Unsupported(
            "same-file maintenance requires an owner-private file".into(),
        ));
    }
    Ok(())
}
impl NativeStore {
    /// Capture the old prefix and reader roots, then release writer ownership.
    /// The returned job may mark and punch on a background thread while normal
    /// publications append. Call finish_reclamation to install its free index.
    pub fn begin_reclamation(&mut self, options: ReclamationOptions) -> Result<OnlineReclamation> {
        if self
            .compaction_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::Busy);
        }
        self.check_writable()?;
        if self.reader.header.policy != wire::LocatorPolicy::Live {
            return Err(Error::Unsupported(
                "same-file maintenance requires a live container".into(),
            ));
        }
        self.verify_current_path()?;
        if self.reused_unpublished
            || self.pending.is_some()
            || self.end != self.reader.committed_end()
            || self.file_len() != self.end
        {
            return Err(Error::Busy);
        }
        owner_private(self.file.get_mut().unwrap())?;
        let domain = self.domain()?;
        let _gate = domain.gate(true)?;
        if self.end > options.limits.max_file_bytes {
            return Err(Error::Limit("maintenance file bytes"));
        }
        let start = Instant::now();
        self.discard_disposable_caches();
        self.encoder = wire::FrameEncoder::default();
        self.free_frames = None;
        let (mut pins, protected) = leases::roots(
            &domain,
            &self.reader.header,
            4096.min(options.limits.max_frames),
        )?;
        pins.extend(selected_roots(self)?);
        self.file_identity = next_file_identity();
        let source = FrozenFile::capture(self)?;
        let stats = ReclamationStatistics {
            file_bytes_before: source.end,
            allocated_bytes_before: allocated(&source.file)?,
            ..Default::default()
        };
        if self
            .compaction_active
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(Error::Busy);
        }
        Ok(OnlineReclamation {
            source,
            _writer: self.data_lock.clone(),
            options,
            roots: pins,
            protected,
            stats,
            start,
            active: self.compaction_active.clone(),
            identity: self.file_identity,
            free: None,
            completed: false,
            attempted: false,
        })
    }
    /// Let the writer use what a completed job found.
    pub fn finish_reclamation(
        &mut self,
        mut job: OnlineReclamation,
    ) -> Result<ReclamationStatistics> {
        self.check_writable()?;
        self.verify_current_path()?;
        if !job.completed
            || !Arc::ptr_eq(&self.compaction_active, &job.active)
            || self.file_identity != job.identity
        {
            return Err(corrupt("reclamation job owner or completion"));
        }
        self.free_frames = job.free.take();
        job.stats.file_bytes_after = self.file_len();
        job.stats.allocated_bytes_after = allocated(self.file.get_mut().unwrap())?;
        Ok(job.stats)
    }
    /// Synchronous convenience. Use begin/finish_reclamation to publish while
    /// the background job is marking and punching the captured old prefix.
    pub fn reclaim_online(&mut self, options: ReclamationOptions) -> Result<ReclamationStatistics> {
        let mut job = self.begin_reclamation(options)?;
        job.reclaim()?;
        self.finish_reclamation(job)
    }
    /// Offline sliding compaction preserves the inode. A durable plan and one
    /// bounded redo batch make every destructive write resumable after a crash.
    pub fn compact_in_place(
        &mut self,
        options: ReclamationOptions,
    ) -> Result<ReclamationStatistics> {
        self.check_writable()?;
        if self.reader.header.policy != wire::LocatorPolicy::Live {
            return Err(Error::Unsupported(
                "same-file maintenance requires a live container".into(),
            ));
        }
        self.verify_current_path()?;
        if self.reused_unpublished
            || self.pending.is_some()
            || self.end != self.reader.committed_end()
            || self.file_len() != self.end
        {
            return Err(Error::Busy);
        }
        if self
            .compaction_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::Busy);
        }
        owner_private(self.file.get_mut().unwrap())?;
        let domain = self.domain()?;
        let mut gate = domain.gate(true)?;
        let (pins, protected) =
            leases::roots(&domain, &self.reader.header, options.limits.max_frames)?;
        if !pins.is_empty() || protected != 0 {
            return Err(Error::Busy);
        }
        if options.journal_batch_bytes == 0 || options.journal_batch_bytes > 8 << 20 {
            return Err(Error::Limit("journal batching bytes"));
        }
        let start = Instant::now();
        let root = self.root().ok_or(Error::Missing)?;
        self.discard_disposable_caches();
        self.encoder = wire::FrameEncoder::default();
        self.free_frames = None;
        let disk = temporary::Budget::new(options.limits.max_temp_bytes);
        let live = mark(
            &FrozenFile::capture(self)?,
            &[root.root],
            &options,
            disk.clone(),
        )?;
        let mut journal_reservation = disk.reserve(0)?;
        let mut stats = ReclamationStatistics {
            file_bytes_before: self.file_len(),
            allocated_bytes_before: allocated(self.file.get_mut().unwrap())?,
            ..Default::default()
        };
        // The file grows only once it is certain that there is something to do.
        let mut rows = std::io::BufWriter::new(tempfile::tempfile()?);
        let mut at = self.reader.first_record_offset();
        let mut dest = at;
        let mut count = 0u64;
        let mut maximum_span = 0u64;
        let mut new_root = None;
        let mut hash = blake3::Hasher::new();
        while at < self.end {
            tick(start, &options)?;
            let (span, header) = record(self.file.get_mut().unwrap(), at, self.end)?;
            if header.is_some() {
                if let Some(encoded) = live.get(&at.to_le_bytes())? {
                    let r = spill::decode_ref(&encoded)?;
                    if r.address.length as u64 != span {
                        return Err(corrupt("plan physical span"));
                    }
                    let mut row = [0; journal::ROW];
                    row[..44].copy_from_slice(&encoded);
                    row[44..].copy_from_slice(&dest.to_le_bytes());
                    rows.write_all(&row)?;
                    hash.update(&row);
                    count += 1;
                    maximum_span = maximum_span.max(span);
                    journal_reservation.grow_to(count * journal::ROW as u64)?;
                    if r == root.root {
                        new_root = Some(ObjectRef {
                            hash: r.hash,
                            address: ChunkAddress {
                                offset: dest,
                                length: r.address.length,
                            },
                        });
                    }
                    dest += span;
                    stats.retained_frames += 1;
                } else {
                    stats.dead_frames += 1;
                }
            }
            at += span;
        }
        // Repeating compaction must not rewrite an already compact file or
        // grow a one-head file just to add redundant publication metadata.
        if dest
            .checked_add(320)
            .is_some_and(|end| end >= stats.file_bytes_before)
        {
            stats.file_bytes_after = stats.file_bytes_before;
            stats.allocated_bytes_after = allocated(self.file.get_mut().unwrap())?;
            stats.elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            return Ok(stats);
        }
        let first_generation = root
            .generation
            .checked_add(2)
            .ok_or(Error::Limit("maintenance generation"))?
            - 1;
        let payload_bound = (options.journal_batch_bytes as u64 + maximum_span)
            .min(dest - self.reader.first_record_offset());
        let journal_bound = 2 * count * journal::ROW as u64 + 2 * (payload_bound + 4096) + 8192;
        journal_reservation.grow_to(journal_bound)?;
        if dest
            .checked_add(320)
            .is_none_or(|n| n > options.limits.max_file_bytes)
        {
            return Err(Error::Limit("maintenance output bytes"));
        }
        let mut rows = rows.into_inner().map_err(|error| error.into_error())?;
        let file = self.file.get_mut().unwrap();
        let slide = Slide {
            id: journal::random()?,
            at: journal::after(self.end)?,
            old: self.reader.header,
            new: wire::Preamble::live(journal::random()?)?,
            root: new_root.ok_or(Error::Missing)?,
            generation: first_generation,
            rows: count,
            rows_hash: *hash.finalize().as_bytes(),
            end: dest,
            original_end: self.end,
            batch: options.journal_batch_bytes as u64,
            capacity: payload_bound,
        };
        if let Err(error) = slide.write(file, &mut rows).and_then(|()| durable(file)) {
            // Nothing refers to the journal yet. If this fails too, the next
            // writer cuts it off.
            let _ = file.set_len(self.end);
            return Err(error);
        }
        fault("journal");
        self.poisoned = true;
        let note = Note {
            work: Work::Slide,
            id: slide.id,
            at: slide.at,
            length: self.end,
        };
        note.write(file)?;
        durable(file)?;
        fault("note");
        // Readers of earlier builds reject the file from now on. One that was
        // faster than the note has registered by now.
        if let Err(error) = gate.exclude_late_readers() {
            Note::clear(file)?;
            durable(file)?;
            file.set_len(self.end)?;
            self.poisoned = false;
            return Err(error);
        }
        stats.journal_peak_bytes = journal_bound;
        self.cache.lock().unwrap().clear();
        self.free_frames = None;
        drop(live);
        drop(journal_reservation);
        stats.moved_bytes = resume(self.file.get_mut().unwrap(), &note)?;
        self.refresh_after_maintenance()?;
        stats.file_bytes_after = self.file_len();
        stats.allocated_bytes_after = allocated(self.file.get_mut().unwrap())?;
        stats.elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        Ok(stats)
    }
    fn refresh_after_maintenance(&mut self) -> Result<()> {
        self.reader = admit_file(self.file.get_mut().unwrap(), &self.io)?;
        self.end = self.reader.committed_end();
        self.file_identity = next_file_identity();
        self.generation = Arc::new(FileGeneration::default());
        self.discard_disposable_caches();
        self.poisoned = false;
        Ok(())
    }
}
/// Background reclamation of a captured prefix. New writer frames append
/// outside that prefix; old root closures and native pins remain protected.
/// Dropping a job is safe and discards only its optional reuse index.
pub struct OnlineReclamation {
    source: FrozenFile,
    // The job can punch holes after its store is dropped, so it keeps other
    // writers out of the file for as long as it exists.
    _writer: Option<Arc<WriterLock>>,
    options: ReclamationOptions,
    roots: Vec<ObjectRef>,
    protected: u64,
    stats: ReclamationStatistics,
    start: Instant,
    active: Arc<std::sync::atomic::AtomicBool>,
    identity: u64,
    free: Option<FreeFrames>,
    completed: bool,
    attempted: bool,
}
impl Drop for OnlineReclamation {
    fn drop(&mut self) {
        self.active
            .store(false, std::sync::atomic::Ordering::Release);
    }
}
impl OnlineReclamation {
    /// Progress so far.
    pub fn statistics(&self) -> ReclamationStatistics {
        self.stats
    }
    /// Find and return unused space. It can run in the background while the
    /// store is written.
    pub fn reclaim(&mut self) -> Result<()> {
        if self.attempted {
            return Err(Error::Busy);
        }
        self.attempted = true;
        let disk = temporary::Budget::new(self.options.limits.max_temp_bytes);
        let live = mark(&self.source, &self.roots, &self.options, disk.clone())?;
        self.sweep(live, disk)
    }
    fn sweep(&mut self, live: temporary::GraphTable, disk: temporary::Budget) -> Result<()> {
        let mut free = FreeFrames::new(&self.options);
        free.budget = disk;
        let mut at = self.source.header.first_record_offset();
        while at < self.source.end {
            tick(self.start, &self.options)?;
            let (span, header) = record(&self.source.file, at, self.source.end)?;
            if let Some(h) = header {
                if at < self.protected || live.get(&at.to_le_bytes())?.is_some() {
                    self.stats.retained_frames += 1;
                } else {
                    self.stats.dead_frames += 1;
                    let r = ObjectRef {
                        hash: ObjectHash(h[16..48].try_into().unwrap()),
                        address: ChunkAddress {
                            offset: at,
                            length: span as u32,
                        },
                    };
                    if free.add(r)? {
                        self.stats.indexed_reuse_bytes += span;
                    }
                    if self.options.punch_holes {
                        // Keep headers, locators, and padding intact: physical
                        // verification of pinned generations still scans them.
                        let stored = u32::from_le_bytes(h[8..12].try_into().unwrap()) as u64;
                        // 16 KiB is aligned on supported native hosts. Only
                        // complete interior allocation units are discarded.
                        let begin = (at + 56).div_ceil(16384) * 16384;
                        let end = (at + 56 + stored) / 16384 * 16384;
                        if end > begin {
                            platform::punch(&self.source.file, begin, end - begin)?;
                            self.stats.punched_bytes += end - begin;
                            fault("punch");
                        }
                    }
                }
            }
            at += span;
        }
        durable(&self.source.file)?;
        self.free = Some(free);
        self.completed = true;
        self.stats.file_bytes_after = self.source.file.metadata()?.len();
        self.stats.allocated_bytes_after = allocated(&self.source.file)?;
        self.stats.elapsed_ns = self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        Ok(())
    }
}
/// Whether a change of data in place is incomplete.
pub(super) fn is_interrupted(file: &File) -> Result<bool> {
    Ok(!matches!(Note::read(file)?, Found::Nothing))
}
/// Complete what a crash has interrupted. The caller is the only writer, and no
/// reader can be admitted before this is done. Returns whether there was
/// anything to do.
pub(super) fn recover(file: &mut File, domain: &Arc<leases::Domain>) -> Result<bool> {
    let found = Note::read(file)?;
    if matches!(found, Found::Nothing) {
        return Ok(false);
    }
    owner_private(file)?;
    let _gate = domain.gate(true)?;
    match found {
        Found::Nothing => (),
        Found::Note(note) => match note.work {
            Work::Slide => {
                resume(file, &note)?;
            }
            Work::Reuse => {
                // If the record is not complete, the change has not started or
                // is done already.
                if let Some(redo) = Redo::read(file, note.at, &note.id, MAX_FRAME)? {
                    let frame = redo.payload();
                    if redo.begin < BOOTSTRAP_SIZE as u64
                        || wire::frame_span(frame)? != frame.len()
                        || redo
                            .begin
                            .checked_add(frame.len() as u64)
                            .is_none_or(|end| end > note.length)
                    {
                        return Err(corrupt("reuse extent"));
                    }
                    write_at(file, frame, redo.begin)?;
                }
                truncate(file, &note)?;
            }
            Work::Truncate => truncate(file, &note)?,
        },
        Found::Damaged => {
            // Trust the data only after a look at all of it.
            let source = journal::WithoutNote(file);
            let damaged = || corrupt("note of in-place maintenance");
            let reader = Reader::open_at(&source).map_err(|_| damaged())?;
            let root = reader.publication.ok_or_else(damaged)?.root;
            let options = ReclamationOptions::default();
            let selected = FrozenFile {
                file: file.try_clone()?,
                header: reader.header,
                end: reader.committed_end(),
            };
            let budget = temporary::Budget::new(options.limits.max_temp_bytes);
            mark(&selected, &[root], &options, budget).map_err(|error| match error {
                Error::Corrupt(_) => damaged(),
                error => error,
            })?;
            Note::clear(file)?;
            durable(file)?;
        }
    }
    Ok(true)
}
/// Cut the journal off, and then remove the note.
fn truncate(file: &mut File, note: &Note) -> Result<()> {
    if note.length < BOOTSTRAP_SIZE as u64 {
        return Err(corrupt("maintenance file extent"));
    }
    durable(file)?;
    if file.metadata()?.len() > note.length {
        file.set_len(note.length)?;
        durable(file)?;
    }
    fault("truncate");
    Note::clear(file)?;
    durable(file)?;
    fault("commit");
    Ok(())
}
/// Permission to replace unused frames. There is none while a reader is admitted
/// or validates the file. The writer does not have to wait for that, because it
/// can append.
pub(super) fn reuse_gate(domain: &Arc<leases::Domain>) -> Result<Option<leases::Gate>> {
    match domain.gate(true) {
        Err(Error::Busy) => Ok(None),
        gate => gate.map(Some),
    }
}
/// Replace an unused frame by another one of the same size.
pub(super) fn reuse(file: &mut File, _: &leases::Gate, offset: u64, bytes: &[u8]) -> Result<()> {
    if is_interrupted(file)? {
        return Err(Error::RecoveryRequired);
    }
    let length = file.metadata()?.len();
    let note = Note {
        work: Work::Reuse,
        id: journal::random()?,
        at: journal::after(length)?,
        length,
    };
    let mut redo = Redo::with_capacity(bytes.len());
    redo.begin = offset;
    redo.push(bytes);
    redo.write(file, note.at, &note.id)?;
    note.write(file)?;
    // One flush for both is enough. After a crash before its end, there can be
    // a note without a record, and nothing has changed.
    durable(file)?;
    fault("reuse-redo");
    #[cfg(test)]
    if fault_selected("reuse-partial") {
        write_at(file, &bytes[..bytes.len() / 2], offset)?;
        fault("reuse-partial");
    }
    write_at(file, bytes, offset)?;
    durable(file)?;
    fault("reuse-data");
    // The next flush makes this durable, before anything can refer to later
    // data. Until then the note means that the same bytes are written again, or
    // that unpublished data goes.
    file.set_len(length)?;
    Note::clear(file)
}
/// Move all frames that are not at their new place yet, and publish the result.
/// Returns how many bytes it moved.
fn resume(file: &mut File, note: &Note) -> Result<u64> {
    let slide = Slide::read(file, note.at)?;
    if slide.id != note.id {
        return Err(corrupt("in-place compaction journal"));
    }
    let Slide {
        old,
        new,
        root,
        end,
        original_end,
        ..
    } = slide;
    let first = old.first_record_offset();
    let mut current = [0; wire::PREAMBLE_SIZE];
    read_at(file, &mut current, 0)?;
    // Until finalization the old preamble is intact. During a torn final write
    // each byte must belong to this transaction's old/new preamble.
    if current
        .iter()
        .zip(old.encode().iter().zip(&new.encode()))
        .any(|(byte, (old, new))| byte != old && byte != new)
    {
        return Err(corrupt("maintenance file identity"));
    }
    let mut mapping =
        temporary::GraphTable::with_budget(256, temporary::Budget::new(temporary::MAX_DISK));
    let mut hasher = blake3::Hasher::new();
    let mut expected = first;
    let mut last_source = 0;
    let mut maximum_span = 0usize;
    let mut rows = slide.rows(file, 0);
    for _ in 0..slide.rows {
        let mut row = [0; journal::ROW];
        rows.read_exact(&mut row)?;
        hasher.update(&row);
        let r = spill::decode_ref(&row[..44])?;
        let dest = u64_at(&row, 44);
        if r.address.length < 64
            || u64::from(r.address.length) > MAX_FRAME
            || r.address.length % 8 != 0
            || dest != expected
            || dest > r.address.offset
            || r.address.offset < last_source
            || r.address
                .offset
                .checked_add(r.address.length as u64)
                .is_none_or(|n| n > original_end)
        {
            return Err(corrupt("maintenance plan order"));
        }
        maximum_span = maximum_span.max(r.address.length as usize);
        let mut mapped = r;
        mapped.address.offset = dest;
        mapping.insert_cancellable(
            &r.address.offset.to_le_bytes(),
            &spill::encode_ref(mapped),
            &|| false,
        )?;
        expected += r.address.length as u64;
        last_source = r.address.offset + r.address.length as u64;
    }
    drop(rows);
    if hasher.finalize().as_bytes() != &slide.rows_hash {
        return Err(corrupt("maintenance plan checksum"));
    }
    if expected != end {
        return Err(corrupt("maintenance plan output"));
    }
    let mut done = 0;
    let mut turn = 0;
    if let Some((newest, redo)) = slide.newest_redo(file)? {
        if redo.next > slide.rows
            || redo.begin < first
            || redo
                .begin
                .checked_add(redo.payload().len() as u64)
                .is_none_or(|n| n > end)
        {
            return Err(corrupt("maintenance redo extent"));
        }
        write_at(file, redo.payload(), redo.begin)?;
        durable(file)?;
        done = redo.next;
        turn = 1 - newest;
    }
    let mut decoder = wire::FrameDecoder::default();
    let mut frame = Vec::with_capacity(maximum_span);
    let mut redo = Redo::with_capacity(slide.capacity as usize);
    let mut moved = 0;
    // The rows are read through another descriptor of the same file, because
    // the loop writes to this one.
    let source = file.try_clone()?;
    let mut rows = slide.rows(&source, done);
    while done < slide.rows {
        let mut next = done;
        redo.clear();
        while next < slide.rows
            && (redo.payload().is_empty() || (redo.payload().len() as u64) < slide.batch)
        {
            let mut row = [0; journal::ROW];
            rows.read_exact(&mut row)?;
            let r = spill::decode_ref(&row[..44])?;
            let dest = u64_at(&row, 44);
            if redo.payload().is_empty() {
                redo.begin = dest;
            }
            frame.resize(r.address.length as usize, 0);
            read_at(file, &mut frame, r.address.offset)?;
            let view = decoder.decode(r, &frame, first, original_end)?;
            let mut locators = [[0u8; 12]; 1024];
            for (i, entry) in locators.iter_mut().enumerate().take(view.child_count()) {
                let c = view.child(i).ok_or(Error::Missing)?;
                let mapped = spill::decode_ref(
                    &mapping
                        .get(&c.address.offset.to_le_bytes())?
                        .ok_or(Error::Missing)?,
                )?;
                if c.hash != mapped.hash
                    || mapped.address.offset + mapped.address.length as u64 > dest
                {
                    return Err(corrupt("maintenance child mapping"));
                }
                entry[..8].copy_from_slice(&mapped.address.offset.to_le_bytes());
                entry[8..].copy_from_slice(&mapped.address.length.to_le_bytes());
            }
            let children = view.child_count();
            let start = 56 + u32::from_le_bytes(frame[8..12].try_into().unwrap()) as usize;
            for (i, locator) in locators.iter().take(children).enumerate() {
                frame[start + i * 12..start + (i + 1) * 12].copy_from_slice(locator);
            }
            redo.push(&frame);
            next += 1;
        }
        if redo.payload().len() as u64 > slide.capacity {
            return Err(corrupt("maintenance batch bounds"));
        }
        redo.next = next;
        // This replaces the record before the previous one. All data up to the
        // previous one is durable already.
        slide.write_redo(file, turn, &redo)?;
        durable(file)?;
        fault("redo");
        #[cfg(test)]
        if fault_selected("partial-data") {
            write_at(
                file,
                &redo.payload()[..redo.payload().len() / 2],
                redo.begin,
            )?;
            fault("partial-data");
        }
        write_at(file, redo.payload(), redo.begin)?;
        durable(file)?;
        done = next;
        turn = 1 - turn;
        moved += redo.payload().len() as u64;
        fault("data-sync");
    }
    drop(rows);
    // Repeating finalization is safe even after a partial preamble or slot
    // write. The note refers to the journal until both heads are durable.
    #[cfg(test)]
    if fault_selected("partial-preamble") {
        write_at(file, &new.encode()[..51], 0)?;
        fault("partial-preamble");
    }
    write_at(file, &new.encode(), 0)?;
    fault("preamble");
    for delta in 0..2 {
        let publication_generation = slide
            .generation
            .checked_add(delta)
            .ok_or(Error::Limit("maintenance generation"))?;
        let at = end + 160 * delta;
        let trailer = wire::Trailer {
            preamble_digest: new.digest(),
            generation: publication_generation,
            committed_end: at + 160,
            commit: root,
        };
        write_at(file, &trailer.encode(), at)?;
        let slot = wire::Slot {
            preamble_digest: new.digest(),
            generation: publication_generation,
            trailer_offset: at,
            trailer_digest: trailer.digest(),
        };
        #[cfg(test)]
        if fault_selected("partial-slot") {
            write_at(
                file,
                &slot.encode()[..900],
                slot_offset(publication_generation),
            )?;
            fault("partial-slot");
        }
        write_at(file, &slot.encode(), slot_offset(publication_generation))?;
        fault("slot");
    }
    durable(file)?;
    // From here on the journal is not needed, and it goes before the note does.
    let note = Note {
        work: Work::Truncate,
        length: end + 320,
        ..*note
    };
    note.write(file)?;
    truncate(file, &note)?;
    Ok(moved)
}

#[cfg(test)]
fn fault_selected(point: &str) -> bool {
    std::env::var("SAC_TEST_MAINTENANCE_FAULT").as_deref() == Ok(point)
}
fn fault(point: &str) {
    #[cfg(test)]
    if fault_selected(point) {
        std::process::exit(86);
    }
    let _ = point;
}
#[cfg(test)]
mod tests;
