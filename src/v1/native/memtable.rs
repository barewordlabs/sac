//! Bounded write-back key/value storage with synchronous WAL acknowledgement.
//!
//! The `sac.memtable.v2` profile binds a checkpoint sequence to the resource
//! directory in the same snapshot. A separate WAL holds atomic mutation batches.
//! A worker publishes one immutable generation while a bounded active table and
//! a second durable WAL segment accept writes. Reads use a pinned checkpoint.
use super::{FileLock, durable, sync_parent, verify_file_path};
use crate::v1::{
    Error, NativeReader, NativeStore, ObjectRef, ObjectStore, Result, cbor, corrupt, resources,
};
use resources::{ArchiveBuilder, ArchiveReader, EntryKind, Limits, Profile};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod base;
mod compact;
mod view;
mod wal_io;
use base::Base;
pub use view::{MemtableRange, MemtableSnapshot};

const PROFILE: &str = "sac.memtable.v2";
const LEGACY_PROFILE: &str = "sac.memtable.v1";
const WAL_MAGIC: &[u8; 8] = b"SACMTW01";
const RECORD_MAGIC: &[u8; 8] = b"SACMTB01";
const HEADER: u64 = 64;
const RECORD_OVERHEAD: u64 = 96;
const ENTRY_OVERHEAD: usize = 512;
/// Hex-encoded keys fit a single SAC resource name, including its `k` prefix.
const MAX_KEY: usize = 2047;
const MAX_BATCH: usize = 1024;
const MAX_VALUE: usize = 8 * 1024 * 1024;
/// `None` is a deletion. Snapshots share keys and values with the tables.
type Table = BTreeMap<Arc<[u8]>, Option<Arc<[u8]>>>;

/// All limits are finite. The memory bound charges pending keys, values and a
/// conservative 512 bytes per entry (including tombstones and tree nodes).
/// Active, immutable and incoming tables share this single budget.
/// It excludes caller buffers, bounded WAL/encoding scratch and NativeStore's
/// independently bounded caches. A single batch must fit this memory bound.
#[derive(Clone, Debug)]
pub struct MemtableOptions {
    /// Memory for changes that no checkpoint holds yet. Writers wait when it is
    /// full.
    pub max_memory_bytes: usize,
    /// Longest log. Writers wait when it is full.
    pub max_wal_bytes: u64,
    /// Largest value.
    pub max_value_bytes: usize,
    /// Maximum dirty age before the worker starts a checkpoint. An in-progress
    /// operation or slow filesystem can delay completion beyond this interval.
    pub flush_interval: Duration,
    /// Bounds SAC reads and checkpoint construction, separately from the overlay.
    pub limits: Limits,
    /// Zstandard level of checkpoints.
    pub compression_level: i32,
}
impl Default for MemtableOptions {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024,
            max_wal_bytes: 64 * 1024 * 1024,
            max_value_bytes: 4 * 1024 * 1024,
            flush_interval: Duration::from_secs(1),
            limits: Limits::default(),
            compression_level: 1,
        }
    }
}
impl MemtableOptions {
    fn validate(&self) -> Result<()> {
        if self.max_memory_bytes < ENTRY_OVERHEAD
            || self.max_memory_bytes > 1024 * 1024 * 1024
            || self.max_wal_bytes < HEADER + RECORD_OVERHEAD + 13
            || self.max_wal_bytes > 1024 * 1024 * 1024 * 1024
            || self.max_value_bytes > MAX_VALUE
            || self.flush_interval.is_zero()
            || Instant::now().checked_add(self.flush_interval).is_none()
            || self.max_value_bytes as u64 > self.limits.max_file_bytes
            || self.max_value_bytes > self.limits.max_memory_bytes / 8
            || self.limits.max_depth == 0
        {
            return Err(Error::Limit("memtable options"));
        }
        Ok(())
    }
}

/// A write batch is one checksummed WAL record and one recovery unit. At most
/// 1024 mutations are accepted per call; repeated keys use their last mutation.
#[derive(Clone, Copy, Debug)]
pub enum Mutation<'a> {
    /// Set a value.
    Put {
        /// The key.
        key: &'a [u8],
        /// The new value.
        value: &'a [u8],
    },
    /// Remove a key. A key that is absent stays so.
    Delete {
        /// The key.
        key: &'a [u8],
    },
}
impl<'a> Mutation<'a> {
    fn parts(self) -> (&'a [u8], Option<&'a [u8]>) {
        match self {
            Self::Put { key, value } => (key, Some(value)),
            Self::Delete { key } => (key, None),
        }
    }
}

/// The state of a store and what it has done since it was opened.
#[derive(Clone, Debug, Default)]
pub struct MemtableStatistics {
    /// Keys that have a value.
    pub live_entries: u64,
    /// Bytes of all values.
    pub logical_bytes: u64,
    /// Changes that no checkpoint holds yet.
    pub pending_entries: usize,
    /// Memory of these changes.
    pub pending_memory_bytes: usize,
    /// Retained record bytes plus one header. A second segment adds one fixed
    /// 64-byte header on disk while a successor is prepared or in use.
    pub wal_bytes: u64,
    /// Memory of the changes that arrive now.
    pub active_memory_bytes: usize,
    /// Memory of the changes that a checkpoint is writing.
    pub immutable_memory_bytes: usize,
    /// Changes that a checkpoint is writing.
    pub immutable_entries: usize,
    /// Whether a checkpoint is being written.
    pub flush_in_progress: bool,
    /// How often a writer waited for a checkpoint.
    pub backpressure_waits: u64,
    /// Number of the latest change.
    pub sequence: u64,
    /// Number of the latest change in a checkpoint.
    pub checkpoint_sequence: u64,
    /// Checkpoints so far.
    pub checkpoints: u64,
    /// Compactions so far.
    pub compactions: u64,
    /// Length of the file, without its logs. Each checkpoint adds to it, and
    /// [`compact`](MemtableStore::compact) removes what is not used any more.
    pub file_bytes: u64,
    /// Batches that opening restored from the log.
    pub recovered_batches: u64,
    /// Bytes of an incomplete last record that opening discarded.
    pub discarded_tail_bytes: u64,
    /// Cumulative wall-clock attribution since open. Timings overlap between
    /// foreground and worker threads; they must not be added as process time.
    pub io: MemtableIoStatistics,
    /// The first WAL/checkpoint failure. Further operations require reopening.
    pub failure: Option<String>,
}

/// Fixed-size diagnostic counters. WAL stage totals cover successful batches;
/// checkpoint totals cover successfully returned work (failed jobs can omit
/// elapsed time). Native publication counters include attempted barriers, as
/// defined by `PublicationStatistics`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemtableIoStatistics {
    /// Batches written to the log.
    pub wal_batches: u64,
    /// Time to encode batches.
    pub wal_prepare_total_ns: u64,
    /// Time to flush the log.
    pub wal_sync_total_ns: u64,
    /// Longest flush of the log.
    pub wal_sync_max_ns: u64,
    /// Time to apply batches after their flush.
    pub wal_finish_total_ns: u64,
    /// Time to check batches before they are written.
    pub write_prepare_total_ns: u64,
    /// Time that writers waited for each other.
    pub wal_gate_wait_total_ns: u64,
    /// Time that writers waited for a checkpoint.
    pub admission_wait_total_ns: u64,
    /// Time to prepare the next log.
    pub successor_prepare_total_ns: u64,
    /// Time to flush the next log.
    pub successor_sync_total_ns: u64,
    /// Time to flush the directory entry of the next log.
    pub successor_directory_sync_total_ns: u64,
    /// Time to switch to the next log.
    pub handoff_wait_total_ns: u64,
    /// Time to write the changes of a checkpoint.
    pub checkpoint_materialize_total_ns: u64,
    /// Time to publish checkpoints.
    pub checkpoint_publish_total_ns: u64,
    /// Time to pin checkpoints for reading.
    pub checkpoint_pin_total_ns: u64,
    /// Time to retire logs that a checkpoint replaced.
    pub checkpoint_retire_total_ns: u64,
    /// Publications of the underlying file.
    pub native_publication: super::PublicationStatistics,
}

struct WalTiming {
    prepare_ns: u64,
    sync_ns: u64,
    finish_ns: u64,
}
#[derive(Default)]
struct CheckpointTiming {
    materialize_ns: u64,
    publish_ns: u64,
    pin_ns: u64,
}
fn elapsed_ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

struct Frozen {
    table: Table,
    sequence: u64,
    memory: usize,
    totals: Totals,
}
/// What a store holds after a change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Totals {
    entries: u64,
    logical_bytes: u64,
}
impl Totals {
    /// Replace a value of length `old` by one of length `new`. `None` is no value.
    fn replace(&mut self, old: Option<u64>, new: Option<u64>) -> Result<()> {
        if let Some(old) = old {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| corrupt("memtable entry total"))?;
            self.logical_bytes = self
                .logical_bytes
                .checked_sub(old)
                .ok_or_else(|| corrupt("memtable byte total"))?;
        }
        if let Some(new) = new {
            self.entries = self
                .entries
                .checked_add(1)
                .ok_or(Error::Limit("memtable entries"))?;
            self.logical_bytes = self
                .logical_bytes
                .checked_add(new)
                .ok_or(Error::Limit("memtable logical bytes"))?;
        }
        Ok(())
    }
    fn check(self, limits: &Limits) -> Result<()> {
        if self.entries > limits.max_entries || self.logical_bytes > limits.max_logical_bytes {
            return Err(Error::Limit("memtable collection"));
        }
        Ok(())
    }
}
struct State {
    #[cfg(test)]
    fault: Option<Fault>,
    base: Arc<Base>,
    pending: Table,
    frozen: Option<Arc<Frozen>>,
    stats: MemtableStatistics,
    dirty_since: Option<Instant>,
    requested: u64,
    stop: bool,
    options: MemtableOptions,
}

enum CommitStatus {
    Waiting,
    Promoted,
    Done(Result<u64>),
}

struct CommitItem {
    batch: Mutex<Option<Table>>,
    incoming: usize,
    payload_bytes: u64,
    status: Mutex<CommitStatus>,
    done: Condvar,
}

#[derive(Default)]
struct CommitQueue {
    leader_active: bool,
    waiting: VecDeque<Arc<CommitItem>>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<CommitQueue>,
    /// The item of the leader itself, if it has one.
    own: Option<&'a Arc<CommitItem>>,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        // Nobody waits for the item of a leader that returns early. Promoting
        // it would leave the other writers without a leader.
        if let Some(own) = self.own {
            q.waiting.retain(|item| !Arc::ptr_eq(item, own));
        }
        if let Some(next) = q.waiting.front().cloned() {
            let mut status = next.status.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*status, CommitStatus::Waiting) {
                *status = CommitStatus::Promoted;
                next.done.notify_one();
                return;
            }
        }
        q.leader_active = false;
    }
}

/// An item that a leader took from the queue. Its writer waits for a result, so
/// it gets one on every way out: `Poisoned` if the leader did not set another,
/// because the outcome of the write is then not known.
struct Admitted(Option<Arc<CommitItem>>);
impl Admitted {
    fn complete(mut self, result: Result<u64>) {
        if let Some(item) = self.0.take() {
            item.complete(result);
        }
    }
}
impl Drop for Admitted {
    fn drop(&mut self) {
        if let Some(item) = self.0.take() {
            item.complete(Err(Error::Poisoned));
        }
    }
}
struct Wal {
    file: FileLock,
    primary: PathBuf,
    id: [u8; 16],
    bytes: u64,
}
struct PreparedWal {
    file: FileLock,
    primary: PathBuf,
    next: PathBuf,
}
struct Checkpoint {
    store: NativeStore,
    directory: ObjectRef,
    id: [u8; 16],
    options: MemtableOptions,
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    WalHeader,
    WalSync,
    WalSynced,
    Published,
    WalRenamed,
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Prepared,
    Frozen,
    Published,
    Renamed,
}
#[cfg(test)]
type StageHook = Box<dyn Fn(Stage) + Send + Sync>;
struct Shared {
    commit_queue: Mutex<CommitQueue>,
    state: Mutex<State>,
    // Lock order is WAL then state (commit_queue is never held across WAL/state).
    // State is never held for durability barriers or base reads. The WAL gate
    // serializes foreground sync and group commit, and is released during SAC
    // publication and successor file/namespace synchronization.
    wal: Mutex<Wal>,
    checkpoint: Mutex<Checkpoint>,
    // Held from the start of a checkpoint until readers use it, and while a
    // compaction replaces the file. Taken before all other locks.
    maintenance: Mutex<()>,
    // One compaction at a time. Taken before `maintenance`.
    compaction: Mutex<()>,
    path: PathBuf,
    wake: Condvar,
    #[cfg(test)]
    hook: Mutex<Option<StageHook>>,
    /// Runs after each log flush, with the log locked.
    #[cfg(test)]
    synced: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

/// Thread-safe byte-key/value storage with synchronous WAL acknowledgment.
/// Keys are arbitrary bytes, including empty keys, up to 2047 bytes. Reads
/// consult active and immutable tables, then a pinned published SAC snapshot.
/// The worker owns checkpoint I/O; writers wait only for WAL durability and
/// admission when the combined table/WAL budgets are exhausted.
///
/// A dedicated `sac.memtable.v2` profile prevents older writers from ignoring
/// the second WAL segment. `open` recovers and upgrades v1 stores durably before
/// accepting new writes. Backups must include `.wal` and any `.wal.next` file.
/// Drop joins in-flight work, retaining active WAL records; `close` flushes and
/// reports errors. An I/O error may have an indeterminate outcome: reopen before
/// retrying non-idempotent application operations.
pub struct MemtableStore {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
impl MemtableStore {
    /// Create a store. Its log lies beside the file. The incarnation must be
    /// new and random.
    pub fn create(
        path: impl AsRef<Path>,
        incarnation: [u8; 16],
        options: MemtableOptions,
    ) -> Result<Self> {
        options.validate()?;
        let mut store = NativeStore::create_live(path, incarnation)?;
        store.set_compression_level(options.compression_level);
        let primary = wal_path(&store.path);
        if primary.try_exists()? || next_wal_path(&primary).try_exists()? {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        let directory =
            ArchiveBuilder::with_limits(&mut store, options.limits.clone()).finish_directory()?;
        let snapshot =
            checkpoint_snapshot(&mut store, directory, incarnation, 0, Totals::default())?;
        store.publish(snapshot)?;
        let mut file = private_wal(&primary)?;
        file.write_all(&wal_header(incarnation, 0))?;
        durable(&file)?;
        sync_parent(&primary)?;
        Self::start(
            Checkpoint {
                store,
                directory,
                id: incarnation,
                options: options.clone(),
            },
            Wal {
                file,
                primary,
                id: incarnation,
                bytes: HEADER,
            },
            snapshot,
            MemtableStatistics {
                wal_bytes: HEADER,
                ..Default::default()
            },
        )
    }

    /// Fully validate both WAL segments before replay. Only an incomplete last
    /// record can be discarded. Recovery checkpoints retain both original logs
    /// until the entire replay is durable, including under a smaller budget.
    pub fn open(path: impl AsRef<Path>, options: MemtableOptions) -> Result<Self> {
        options.validate()?;
        let mut store = NativeStore::open_with_recovery_check(
            path.as_ref(),
            true,
            Some(&|store| {
                let snapshot = store.reader.snapshot().ok_or(Error::Missing)?;
                let Admission {
                    id,
                    sequence,
                    legacy,
                    ..
                } = admit_checkpoint(store, snapshot, &options)?;
                validate_logs(&wal_path(&store.path), id, sequence, legacy, &options).map(|_| ())
            }),
        )?;
        store.set_compression_level(options.compression_level);
        let snapshot = store.reader.snapshot().ok_or(Error::Missing)?;
        let Admission {
            directory,
            id,
            sequence,
            totals,
            legacy,
        } = admit_checkpoint(&store, snapshot, &options)?;
        let primary = wal_path(&store.path);
        let logs = validate_logs(&primary, id, sequence, legacy, &options)?;
        let stats = MemtableStatistics {
            sequence,
            checkpoint_sequence: sequence,
            live_entries: totals.entries,
            logical_bytes: totals.logical_bytes,
            discarded_tail_bytes: logs.iter().map(|log| log.length - log.end).sum(),
            ..Default::default()
        };
        let mut checkpoint = Checkpoint {
            store,
            directory,
            id,
            options: options.clone(),
        };
        let base = Base::new(checkpoint.store.pin()?, snapshot, directory);
        let mut state = State::new(base, stats, options);
        for log in &logs {
            let mut file = log.file.try_clone()?;
            verify_file_path(&file, &log.path)?;
            let mut cursor = HEADER;
            while let Some(record) = read_record(&mut file, cursor, log.end, &state.options)? {
                cursor = record.end;
                if record.sequence <= sequence {
                    continue;
                }
                if state
                    .stats
                    .pending_memory_bytes
                    .saturating_add(record.charge)
                    > state.options.max_memory_bytes
                {
                    checkpoint.replay_checkpoint(&mut state)?;
                }
                let batch = record.decode()?;
                let totals = state.batch_totals(&batch)?;
                state.apply(batch, totals);
                state.stats.sequence = record.sequence;
                state.stats.recovered_batches += 1;
            }
        }
        checkpoint.replay_checkpoint(&mut state)?;
        if legacy {
            // A durable capability change makes v1 writers fail closed before
            // any acknowledged records can be placed in a secondary segment.
            let snapshot = checkpoint_snapshot(
                &mut checkpoint.store,
                checkpoint.directory,
                id,
                state.stats.sequence,
                state.totals(),
            )?;
            checkpoint.store.publish(snapshot)?;
            state.base = Base::new(checkpoint.store.pin()?, snapshot, checkpoint.directory);
        }
        // Normalize only after complete replay. Promote an empty next segment
        // FIRST. A crash before/after rename sees either both replayable logs,
        // or the new header-only primary, never an old prefix with a gap.
        let next = next_wal_path(&primary);
        let (file, temp) = tempfile::Builder::new()
            .prefix(".sac-memtable-wal-")
            .tempfile_in(primary.parent().unwrap())?
            .into_parts();
        let mut file = FileLock::data(file)?;
        file.write_all(&wal_header(id, state.stats.sequence))?;
        durable(&file)?;
        std::fs::rename(&temp, &next)?;
        sync_parent(&next)?;
        std::fs::rename(&next, &primary)?;
        sync_parent(&primary)?;
        drop(logs);
        state.stats.wal_bytes = HEADER;
        Self::start_with_state(
            checkpoint,
            Wal {
                file,
                primary,
                id,
                bytes: HEADER,
            },
            state,
        )
    }
    fn start(
        checkpoint: Checkpoint,
        wal: Wal,
        snapshot: ObjectRef,
        stats: MemtableStatistics,
    ) -> Result<Self> {
        let base = Base::new(checkpoint.store.pin()?, snapshot, checkpoint.directory);
        let state = State::new(base, stats, checkpoint.options.clone());
        Self::start_with_state(checkpoint, wal, state)
    }
    fn start_with_state(checkpoint: Checkpoint, wal: Wal, mut state: State) -> Result<Self> {
        state.stats.file_bytes = checkpoint.store.file_len();
        let path = checkpoint.store.path.clone();
        let shared = Arc::new(Shared {
            commit_queue: Mutex::new(CommitQueue::default()),
            state: Mutex::new(state),
            wal: Mutex::new(wal),
            checkpoint: Mutex::new(checkpoint),
            maintenance: Mutex::default(),
            compaction: Mutex::default(),
            wake: Condvar::new(),
            path,
            #[cfg(test)]
            hook: Mutex::new(None),
            #[cfg(test)]
            synced: Mutex::new(None),
        });
        let background = shared.clone();
        let worker = thread::Builder::new()
            .name("sac-memtable".into())
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker(&background)));
                if result.is_err() {
                    background.poison("memtable checkpoint worker panicked".into());
                }
            })?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.shared.state.lock().map_err(|_| Error::Poisoned)
    }
    /// The value of a key.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        let state = self.state()?;
        state.healthy()?;
        if let Some(value) = state.lookup(key) {
            return Ok(value.as_ref().map(|bytes| bytes.to_vec()));
        }
        let base = state.base.clone();
        let (maximum, limits) = (state.options.max_value_bytes, state.options.limits.clone());
        drop(state);
        base.get(key, maximum, &limits)
    }
    /// The content at this moment, for scans and for reads that belong together.
    /// It copies references to the changes that no checkpoint holds yet, and
    /// neither keys, values nor stored pages.
    pub fn snapshot(&self) -> Result<MemtableSnapshot> {
        let state = self.state()?;
        state.healthy()?;
        let pending = state.pending.clone();
        let frozen = state.frozen.clone();
        let view = MemtableSnapshot {
            base: state.base.clone(),
            changes: Table::new(),
            entries: state.stats.live_entries,
            logical_bytes: state.stats.logical_bytes,
            sequence: state.stats.sequence,
            maximum: state.options.max_value_bytes,
            limits: state.options.limits.clone(),
        };
        drop(state);
        let changes = match frozen {
            Some(frozen) => {
                let mut changes = frozen.table.clone();
                changes.extend(pending);
                changes
            }
            None => pending,
        };
        Ok(MemtableSnapshot { changes, ..view })
    }
    /// Set a value and return the number of the change. It is durable when this
    /// returns.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        self.write_batch(&[Mutation::Put { key, value }])
    }
    /// Remove a key and return the number of the change. It is durable when
    /// this returns.
    pub fn delete(&self, key: &[u8]) -> Result<u64> {
        self.write_batch(&[Mutation::Delete { key }])
    }
    /// Apply several changes as one: after a crash, all of them are there or
    /// none.
    pub fn write_batch(&self, mutations: &[Mutation<'_>]) -> Result<u64> {
        let options = {
            let state = self.state()?;
            state.healthy()?;
            state.options.clone()
        };
        if mutations.len() > MAX_BATCH {
            return Err(Error::Limit("memtable batch entries"));
        }
        let mut incoming = 0usize;
        for mutation in mutations {
            let (key, value) = mutation.parts();
            check_key(key)?;
            if value.is_some_and(|v| v.len() > options.max_value_bytes) {
                return Err(Error::Limit("memtable value bytes"));
            }
            incoming = incoming
                .checked_add(charge(key, value))
                .ok_or(Error::Limit("memtable memory"))?;
            if incoming > options.max_memory_bytes {
                return Err(Error::Limit("memtable batch memory"));
            }
        }
        let payload_bound = incoming - mutations.len() * (ENTRY_OVERHEAD - 13);
        if !mutations.is_empty()
            && HEADER + RECORD_OVERHEAD + payload_bound as u64 > options.max_wal_bytes
        {
            return Err(Error::Limit("memtable WAL record bytes"));
        }
        if mutations.is_empty() {
            let state = self.state()?;
            state.healthy()?;
            return Ok(state.stats.sequence);
        }
        let mut batch = Table::new();
        for mutation in mutations {
            let (key, value) = mutation.parts();
            batch.insert(key.into(), value.map(Into::into));
        }
        let payload_bytes: u64 = batch
            .iter()
            .map(|(k, v)| (13 + k.len() + v.as_ref().map_or(0, |v| v.len())) as u64)
            .sum();
        let uncontended = {
            let mut queue = self
                .shared
                .commit_queue
                .lock()
                .map_err(|_| Error::Poisoned)?;
            if !queue.leader_active && queue.waiting.is_empty() {
                queue.leader_active = true;
                true
            } else {
                false
            }
        };
        if uncontended {
            return self.commit_uncontended(&options, batch, incoming, payload_bytes);
        }
        let item = Arc::new(CommitItem {
            batch: Mutex::new(Some(batch)),
            incoming,
            payload_bytes,
            status: Mutex::new(CommitStatus::Waiting),
            done: Condvar::new(),
        });
        let is_leader = {
            let mut queue = self
                .shared
                .commit_queue
                .lock()
                .map_err(|_| Error::Poisoned)?;
            queue.waiting.push_back(item.clone());
            if !queue.leader_active {
                queue.leader_active = true;
                true
            } else {
                false
            }
        };
        if !is_leader {
            let mut status = item.status.lock().map_err(|_| Error::Poisoned)?;
            loop {
                match std::mem::replace(&mut *status, CommitStatus::Waiting) {
                    CommitStatus::Done(result) => return result,
                    CommitStatus::Promoted => {
                        drop(status);
                        break;
                    }
                    CommitStatus::Waiting => {
                        status = item.done.wait(status).map_err(|_| Error::Poisoned)?;
                    }
                }
            }
        }
        self.run_group_commit(&options, &item)
    }

    /// Zero-scaffolding fast path when no other writer is active or waiting.
    /// If concurrent writers arrive before WAL submission, seamlessly promotes
    /// into [`Self::run_group_commit`] to coalesce all waiting batches into one
    /// durability barrier.
    fn commit_uncontended(
        &self,
        options: &MemtableOptions,
        batch: Table,
        incoming: usize,
        payload_bytes: u64,
    ) -> Result<u64> {
        let guard = LeaderGuard {
            queue: &self.shared.commit_queue,
            own: None,
        };
        loop {
            let gate_start = Instant::now();
            let mut wal = self.shared.wal.lock().map_err(|_| Error::Poisoned)?;
            let gate_ns = elapsed_ns(gate_start);
            let mut state = self.state()?;
            state.stats.io.wal_gate_wait_total_ns = state
                .stats
                .io
                .wal_gate_wait_total_ns
                .saturating_add(gate_ns);
            if let Err(error) = state.healthy() {
                drop(state);
                drop(wal);
                self.fail_queued(&error);
                return Err(error);
            }
            // If peers arrived while we waited for locks, coalesce with them.
            let peers_waiting = {
                let queue = self
                    .shared
                    .commit_queue
                    .lock()
                    .map_err(|_| Error::Poisoned)?;
                !queue.waiting.is_empty()
            };
            if peers_waiting {
                drop(state);
                drop(wal);
                let item = Arc::new(CommitItem {
                    batch: Mutex::new(Some(batch)),
                    incoming,
                    payload_bytes,
                    status: Mutex::new(CommitStatus::Waiting),
                    done: Condvar::new(),
                });
                {
                    let mut queue = self
                        .shared
                        .commit_queue
                        .lock()
                        .map_err(|_| Error::Poisoned)?;
                    queue.waiting.push_front(item.clone());
                }
                // Transfer leader ownership directly to `run_group_commit`
                // without releasing `leader_active`.
                std::mem::forget(guard);
                return self.run_group_commit(options, &item);
            }
            if state.stats.pending_memory_bytes.saturating_add(incoming) > options.max_memory_bytes
                || state.stats.wal_bytes + RECORD_OVERHEAD + payload_bytes > options.max_wal_bytes
            {
                if !state.stats.flush_in_progress {
                    state.requested = state.requested.max(state.stats.sequence);
                }
                state.stats.backpressure_waits += 1;
                self.shared.wake.notify_all();
                drop(wal);
                let wait_start = Instant::now();
                state = self.shared.wake.wait(state).map_err(|_| Error::Poisoned)?;
                state.stats.io.admission_wait_total_ns = state
                    .stats
                    .io
                    .admission_wait_total_ns
                    .saturating_add(elapsed_ns(wait_start));
                if let Err(error) = state.healthy() {
                    drop(state);
                    self.fail_queued(&error);
                    return Err(error);
                }
                drop(state);
                continue;
            }
            let seq = state
                .stats
                .sequence
                .checked_add(1)
                .ok_or(Error::Limit("memtable sequence"))?;
            let base = state.base.clone();
            let limits = state.options.limits.clone();
            let mut totals = state.totals();
            // Take the lengths that the tables know with the state locked, and
            // read the others from the file without it.
            let single: Option<Option<u64>>;
            let mut several = Vec::new();
            if batch.len() == 1 {
                single = batch.keys().next().and_then(|key| state.length(key));
            } else {
                single = None;
                several.extend(batch.keys().map(|key| state.length(key)));
            }
            drop(state);

            let prepare_start = Instant::now();
            for (index, (key, value)) in batch.iter().enumerate() {
                let old = match several.get(index).copied().unwrap_or(single) {
                    Some(length) => length,
                    None => base.length(key, &limits)?,
                };
                totals.replace(old, value.as_ref().map(|value| value.len() as u64))?;
            }
            totals.check(&limits)?;
            let prepare_ns = elapsed_ns(prepare_start);
            let before = wal.bytes;
            let timing = match wal.append_group(&[(seq, &batch)], &self.shared) {
                Ok(timing) => timing,
                Err(error) => {
                    self.shared.poison(error.to_string());
                    return Err(error);
                }
            };
            let mut state = self.state()?;
            state.healthy()?;
            let previous_bytes = state.stats.wal_bytes;
            state.apply(batch, totals);
            state.stats.sequence = seq;
            state.stats.wal_bytes = previous_bytes + wal.bytes - before;
            let io = &mut state.stats.io;
            io.wal_batches = io.wal_batches.saturating_add(1);
            io.write_prepare_total_ns = io.write_prepare_total_ns.saturating_add(prepare_ns);
            io.wal_prepare_total_ns = io.wal_prepare_total_ns.saturating_add(timing.prepare_ns);
            io.wal_sync_total_ns = io.wal_sync_total_ns.saturating_add(timing.sync_ns);
            io.wal_sync_max_ns = io.wal_sync_max_ns.max(timing.sync_ns);
            io.wal_finish_total_ns = io.wal_finish_total_ns.saturating_add(timing.finish_ns);
            if state.dirty_since.is_none() {
                state.dirty_since = Some(Instant::now());
            }
            self.shared.wake.notify_all();
            drop(state);
            drop(wal);
            return Ok(seq);
        }
    }

    /// Execute one group-commit round as the active leader, coalescing all
    /// currently queued batches that fit admission bounds into one WAL
    /// durability barrier while preserving per-batch sequence numbers and
    /// atomic WAL records.
    fn run_group_commit(&self, options: &MemtableOptions, own: &Arc<CommitItem>) -> Result<u64> {
        let _guard = LeaderGuard {
            queue: &self.shared.commit_queue,
            own: Some(own),
        };
        loop {
            let gate_start = Instant::now();
            let mut wal = self.shared.wal.lock().map_err(|_| Error::Poisoned)?;
            let gate_ns = elapsed_ns(gate_start);
            let mut state = self.state()?;
            state.stats.io.wal_gate_wait_total_ns = state
                .stats
                .io
                .wal_gate_wait_total_ns
                .saturating_add(gate_ns);
            if let Err(error) = state.healthy() {
                drop(state);
                drop(wal);
                self.fail_queued(&error);
                return Err(error);
            }
            // Peek the front waiter (which may be `own` or an earlier promoted item).
            let head = {
                let queue = self
                    .shared
                    .commit_queue
                    .lock()
                    .map_err(|_| Error::Poisoned)?;
                queue.waiting.front().cloned()
            };
            let Some(head) = head else {
                // `own` was already completed by an earlier leader before promotion.
                drop(state);
                drop(wal);
                let mut status = own.status.lock().map_err(|_| Error::Poisoned)?;
                if let CommitStatus::Done(result) =
                    std::mem::replace(&mut *status, CommitStatus::Waiting)
                {
                    return result;
                }
                return Err(Error::Poisoned);
            };
            if state
                .stats
                .pending_memory_bytes
                .saturating_add(head.incoming)
                > options.max_memory_bytes
                || state.stats.wal_bytes + RECORD_OVERHEAD + head.payload_bytes
                    > options.max_wal_bytes
            {
                if !state.stats.flush_in_progress {
                    state.requested = state.requested.max(state.stats.sequence);
                }
                state.stats.backpressure_waits += 1;
                self.shared.wake.notify_all();
                drop(wal);
                let wait_start = Instant::now();
                state = self.shared.wake.wait(state).map_err(|_| Error::Poisoned)?;
                state.stats.io.admission_wait_total_ns = state
                    .stats
                    .io
                    .admission_wait_total_ns
                    .saturating_add(elapsed_ns(wait_start));
                if let Err(error) = state.healthy() {
                    drop(state);
                    self.fail_queued(&error);
                    return Err(error);
                }
                drop(state);
                continue;
            }
            // Admit `head` plus any additional queued batches that fit within
            // active memory and WAL budgets.
            let mut admitted: Vec<(Admitted, Table)> = Vec::new();
            let mut running_mem = state.stats.pending_memory_bytes;
            let mut running_wal = state.stats.wal_bytes;
            let mut next_seq = state.stats.sequence;
            let mut own_limit_err = false;
            {
                let mut queue = self
                    .shared
                    .commit_queue
                    .lock()
                    .map_err(|_| Error::Poisoned)?;
                while let Some(front) = queue.waiting.front() {
                    let mem_after = running_mem.saturating_add(front.incoming);
                    let wal_after = running_wal + RECORD_OVERHEAD + front.payload_bytes;
                    if !admitted.is_empty()
                        && (mem_after > options.max_memory_bytes
                            || wal_after > options.max_wal_bytes)
                    {
                        break;
                    }
                    let Some(seq) = next_seq.checked_add(1) else {
                        if admitted.is_empty() {
                            let item = queue.waiting.pop_front().unwrap();
                            item.complete(Err(Error::Limit("memtable sequence")));
                            if Arc::ptr_eq(&item, own) {
                                own_limit_err = true;
                            }
                        }
                        break;
                    };
                    let item = queue.waiting.pop_front().unwrap();
                    let batch = item.batch.lock().unwrap_or_else(|e| e.into_inner()).take();
                    let item = Admitted(Some(item));
                    let Some(batch) = batch else {
                        continue;
                    };
                    running_mem = mem_after;
                    running_wal = wal_after;
                    next_seq = seq;
                    admitted.push((item, batch));
                }
            }
            if own_limit_err {
                drop(state);
                drop(wal);
                return Err(Error::Limit("memtable sequence"));
            }
            if admitted.is_empty() {
                drop(state);
                drop(wal);
                continue;
            }
            let base = state.base.clone();
            let limits = state.options.limits.clone();
            let mut totals = state.totals();
            // Take the lengths that the tables know for every key of the group
            // with the state locked. File reads and the flush happen without it.
            let mut lengths: BTreeMap<Arc<[u8]>, Option<u64>> = BTreeMap::new();
            for (_, batch) in &admitted {
                for key in batch.keys() {
                    if !lengths.contains_key(key)
                        && let Some(length) = state.length(key)
                    {
                        lengths.insert(key.clone(), length);
                    }
                }
            }
            drop(state);

            let prepare_start = Instant::now();
            // Calculate per-batch totals sequentially across the group. If an
            // individual batch hits collection limits, reject ONLY that batch
            // without poisoning the store or aborting valid peer batches.
            let mut valid: Vec<(Admitted, Table, u64, Totals)> = Vec::with_capacity(admitted.len());
            let mut group_seq = next_seq - admitted.len() as u64;
            for (item, batch) in admitted {
                let mut next = totals;
                let checked = batch
                    .iter()
                    .try_for_each(|(key, value)| {
                        let old = match lengths.get(key) {
                            Some(length) => *length,
                            None => base.length(key, &limits)?,
                        };
                        next.replace(old, value.as_ref().map(|value| value.len() as u64))
                    })
                    .and_then(|()| next.check(&limits));
                if let Err(error) = checked {
                    item.complete(Err(error));
                    continue;
                }
                totals = next;
                for (key, value) in &batch {
                    lengths.insert(key.clone(), value.as_ref().map(|value| value.len() as u64));
                }
                group_seq += 1;
                valid.push((item, batch, group_seq, totals));
            }
            let prepare_ns = elapsed_ns(prepare_start);
            if !valid.is_empty() {
                let before = wal.bytes;
                let batches_ref: Vec<(u64, &Table)> =
                    valid.iter().map(|(_, b, seq, _)| (*seq, b)).collect();
                let timing = match wal.append_group(&batches_ref, &self.shared) {
                    Ok(timing) => timing,
                    Err(error) => {
                        // The other writers of the group get `Poisoned`, and
                        // the leader the cause.
                        self.shared.poison(error.to_string());
                        return Err(error);
                    }
                };
                // A checkpoint can have failed during the flush.
                let mut state = self.state()?;
                state.healthy()?;
                let previous_bytes = state.stats.wal_bytes;
                let batch_count = valid.len() as u64;
                let last_seq = valid.last().unwrap().2;
                let mut results = Vec::with_capacity(valid.len());
                for (item, batch, seq, totals) in valid {
                    state.apply(batch, totals);
                    results.push((item, seq));
                }
                state.stats.sequence = last_seq;
                state.stats.wal_bytes = previous_bytes + wal.bytes - before;
                let io = &mut state.stats.io;
                io.wal_batches = io.wal_batches.saturating_add(batch_count);
                io.write_prepare_total_ns = io.write_prepare_total_ns.saturating_add(prepare_ns);
                io.wal_prepare_total_ns = io.wal_prepare_total_ns.saturating_add(timing.prepare_ns);
                io.wal_sync_total_ns = io.wal_sync_total_ns.saturating_add(timing.sync_ns);
                io.wal_sync_max_ns = io.wal_sync_max_ns.max(timing.sync_ns);
                io.wal_finish_total_ns = io.wal_finish_total_ns.saturating_add(timing.finish_ns);
                if state.dirty_since.is_none() {
                    state.dirty_since = Some(Instant::now());
                }
                self.shared.wake.notify_all();
                drop(state);
                drop(wal);
                for (item, seq) in results {
                    item.complete(Ok(seq));
                }
            } else {
                drop(wal);
            }
            // Check whether our own item was completed in this round.
            let mut status = own.status.lock().map_err(|_| Error::Poisoned)?;
            if let CommitStatus::Done(result) =
                std::mem::replace(&mut *status, CommitStatus::Waiting)
            {
                return result;
            }
            // Otherwise `own` was behind a backpressure boundary; loop and lead again.
        }
    }

    fn fail_queued(&self, error: &Error) {
        let mut queue = self
            .shared
            .commit_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while let Some(item) = queue.waiting.pop_front() {
            let err = match error {
                Error::Poisoned => Error::Poisoned,
                other => Error::Io(std::io::Error::other(other.to_string())),
            };
            item.complete(Err(err));
        }
    }
    /// Schedule a background checkpoint and return the accepted watermark it
    /// must cover. Newer writes may continue while the worker publishes it.
    pub fn request_flush(&self) -> Result<u64> {
        let mut state = self.state()?;
        state.healthy()?;
        let target = state.stats.sequence;
        state.requested = state.requested.max(target);
        self.shared.wake.notify_all();
        Ok(target)
    }
    /// Wait until a background checkpoint covers all batches accepted before
    /// this call. Later batches remain visible in the overlay and durable WAL.
    pub fn flush(&self) -> Result<u64> {
        let target = self.request_flush()?;
        let mut state = self.state()?;
        loop {
            state.healthy()?;
            if state.stats.checkpoint_sequence >= target {
                return Ok(state.stats.checkpoint_sequence);
            }
            state = self.shared.wake.wait(state).map_err(|_| Error::Poisoned)?;
        }
    }
    /// The state of the store and what it has done.
    pub fn statistics(&self) -> Result<MemtableStatistics> {
        let state = self.state()?;
        let mut stats = state.stats.clone();
        let base = state.base.clone();
        drop(state);
        stats.io.native_publication = base.reader.publication_statistics();
        Ok(stats)
    }
    /// Write a last checkpoint and close the store.
    pub fn close(mut self) -> Result<()> {
        let result = self.flush();
        self.stop_worker();
        result.map(|_| ())
    }
    fn stop_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            state.stop = true;
            self.shared.wake.notify_all();
            drop(state);
            let _ = worker.join();
        }
    }
}
impl Drop for MemtableStore {
    fn drop(&mut self) {
        self.stop_worker();
    }
}
impl Shared {
    fn poison(&self, error: String) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.stats.failure.is_none() {
            state.stats.failure = Some(error);
        }
        self.wake.notify_all();
    }
    #[cfg(test)]
    fn fail(&self, point: Fault) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Poisoned)?;
        if state.fault == Some(point) {
            state.fault = None;
            return Err(
                std::io::Error::other(format!("injected memtable failure: {point:?}")).into(),
            );
        }
        Ok(())
    }
    #[cfg(test)]
    fn stage(&self, stage: Stage) {
        if let Some(hook) = self.hook.lock().unwrap().as_ref() {
            hook(stage);
        }
    }
}
impl State {
    fn memory_flush_threshold(&self) -> usize {
        // Reserve an eighth for active writes, without flushing coalescing hot
        // sets at half capacity. Admission still charges the entire incoming
        // batch against active + immutable memory before any allocation.
        self.options.max_memory_bytes - self.options.max_memory_bytes / 8
    }
    fn new(base: Arc<Base>, stats: MemtableStatistics, options: MemtableOptions) -> Self {
        Self {
            #[cfg(test)]
            fault: None,
            base,
            pending: Table::new(),
            frozen: None,
            stats,
            dirty_since: None,
            requested: 0,
            stop: false,
            options,
        }
    }
    fn healthy(&self) -> Result<()> {
        if self.stats.failure.is_some() {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }
    fn totals(&self) -> Totals {
        Totals {
            entries: self.stats.live_entries,
            logical_bytes: self.stats.logical_bytes,
        }
    }
    /// The length of a value as far as it is known without reading the file.
    fn length(&self, key: &[u8]) -> Option<Option<u64>> {
        match self.lookup(key) {
            Some(value) => Some(value.as_ref().map(|value| value.len() as u64)),
            None => self.base.is_empty().then_some(None),
        }
    }
    fn lookup(&self, key: &[u8]) -> Option<&Option<Arc<[u8]>>> {
        self.pending
            .get(key)
            .or_else(|| self.frozen.as_ref().and_then(|f| f.table.get(key)))
    }
    fn batch_totals(&self, batch: &Table) -> Result<Totals> {
        let limits = &self.options.limits;
        let mut totals = self.totals();
        for (key, value) in batch {
            let old = match self.length(key) {
                Some(length) => length,
                None => self.base.length(key, limits)?,
            };
            totals.replace(old, value.as_ref().map(|value| value.len() as u64))?;
        }
        totals.check(limits)?;
        Ok(totals)
    }
    fn apply(&mut self, batch: Table, totals: Totals) {
        for (key, value) in batch {
            let new_charge = charge(&key, value.as_deref());
            if let Some((old_key, old_value)) = self.pending.remove_entry(key.as_ref()) {
                self.stats.pending_memory_bytes -= charge(&old_key, old_value.as_deref());
                self.stats.active_memory_bytes -= charge(&old_key, old_value.as_deref());
            }
            self.pending.insert(key, value);
            self.stats.pending_memory_bytes += new_charge;
            self.stats.active_memory_bytes += new_charge;
        }
        self.stats.pending_entries = self.pending.len() + self.stats.immutable_entries;
        self.stats.live_entries = totals.entries;
        self.stats.logical_bytes = totals.logical_bytes;
    }
}
impl CommitItem {
    fn complete(&self, result: Result<u64>) {
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *status = CommitStatus::Done(result);
        self.done.notify_one();
    }
}

impl Wal {
    fn verify_path(&self) -> Result<()> {
        // Promotion can rename the active inode while an append is syncing.
        // Both names were durably installed before the first successor ack.
        verify_file_path(&self.file, &self.primary)
            .or_else(|_| verify_file_path(&self.file, &next_wal_path(&self.primary)))
            // Rename can occur between the first two probes. No second
            // generation can hand off while this writer holds the WAL gate.
            .or_else(|_| verify_file_path(&self.file, &self.primary))
    }
    fn append_group(&mut self, batches: &[(u64, &Table)], shared: &Shared) -> Result<WalTiming> {
        let prepare_start = Instant::now();
        // Native path identity is checked through the immutable descriptor,
        // independent of the checkpoint writer's mutex.
        let base = {
            shared
                .state
                .lock()
                .map_err(|_| Error::Poisoned)?
                .base
                .clone()
        };
        verify_file_path(&base.reader.file, &shared.path)?;
        self.verify_path()?;
        if self.file.metadata()?.len() != self.bytes {
            return Err(corrupt("memtable WAL length changed"));
        }
        self.file.seek(SeekFrom::Start(self.bytes))?;
        let mut added_bytes = 0u64;
        for &(sequence, batch) in batches {
            let payload_len: usize = batch
                .iter()
                .map(|(k, v)| 13 + k.len() + v.as_ref().map_or(0, |v| v.len()))
                .sum();
            let mut header = [0u8; 64];
            header[..8].copy_from_slice(RECORD_MAGIC);
            header[8..16].copy_from_slice(&sequence.to_le_bytes());
            header[16..24].copy_from_slice(&(payload_len as u64).to_le_bytes());
            header[24..28].copy_from_slice(&(batch.len() as u32).to_le_bytes());
            let check = digest("sac.memtable.wal.record-header.v1", &header[..32]);
            header[32..].copy_from_slice(&check);
            #[cfg(test)]
            if let Err(error) = shared.fail(Fault::WalHeader) {
                // Preserve the injected header-only crash boundary. Production
                // gathers the header with payload slices in the first file write.
                self.file.write_all(&header)?;
                return Err(error);
            }
            wal_io::write_record(&mut self.file, &header, batch)?;
            added_bytes += RECORD_OVERHEAD + payload_len as u64;
        }
        #[cfg(test)]
        shared.fail(Fault::WalSync)?;
        let prepare_ns = elapsed_ns(prepare_start);
        let sync_start = Instant::now();
        durable(&self.file)?;
        let sync_ns = elapsed_ns(sync_start);
        let finish_start = Instant::now();
        #[cfg(test)]
        if let Some(hook) = shared.synced.lock().unwrap().as_ref() {
            hook();
        }
        #[cfg(test)]
        shared.fail(Fault::WalSynced)?;
        self.verify_path()?;
        verify_file_path(&base.reader.file, &shared.path)?;
        self.bytes += added_bytes;
        Ok(WalTiming {
            prepare_ns,
            sync_ns,
            finish_ns: elapsed_ns(finish_start),
        })
    }
}

fn private_wal(path: &Path) -> Result<FileLock> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    FileLock::data(options.open(path)?)
}
fn next_wal_path(primary: &Path) -> PathBuf {
    let mut name = primary.as_os_str().to_os_string();
    name.push(".next");
    PathBuf::from(name)
}
fn worker(shared: &Arc<Shared>) {
    let mut prepared = None;
    loop {
        let mut state = match shared.state.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        loop {
            if state.stop {
                return;
            }
            if state.stats.failure.is_none() && !state.pending.is_empty() {
                if prepared.is_none() {
                    // Install the next empty segment during the dirty interval,
                    // overlapping its barriers with foreground WAL writes.
                    let sequence = state.stats.checkpoint_sequence;
                    drop(state);
                    match prepare_wal(shared, sequence) {
                        Ok(wal) => prepared = Some(wal),
                        Err(error) => shared.poison(error.to_string()),
                    }
                    #[cfg(test)]
                    shared.stage(Stage::Prepared);
                    state = match shared.state.lock() {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    continue;
                }
                let remaining = state
                    .options
                    .flush_interval
                    .saturating_sub(state.dirty_since.unwrap().elapsed());
                if state.requested > state.stats.checkpoint_sequence
                    || remaining.is_zero()
                    || state.stats.active_memory_bytes >= state.memory_flush_threshold()
                {
                    break;
                }
                state = match shared.wake.wait_timeout(state, remaining) {
                    Ok((s, _)) => s,
                    Err(_) => return,
                };
            } else {
                state = match shared.wake.wait(state) {
                    Ok(s) => s,
                    Err(_) => return,
                };
            }
        }
        drop(state);
        if let Err(error) = checkpoint_job(shared, prepared.take().unwrap()) {
            shared.poison(error.to_string());
        }
    }
}
fn prepare_wal(shared: &Shared, base_sequence: u64) -> Result<PreparedWal> {
    let prepare_start = Instant::now();
    let (primary, id) = {
        let wal = shared.wal.lock().map_err(|_| Error::Poisoned)?;
        (wal.primary.clone(), wal.id)
    };
    let next = next_wal_path(&primary);
    if next.try_exists()? {
        return Err(corrupt("unexpected secondary WAL"));
    }
    // Prepare and durably install the empty successor while writers continue
    // appending to the primary. No acknowledged bytes depend on a temporary name.
    let (file, temp) = tempfile::Builder::new()
        .prefix(".sac-memtable-wal-")
        .tempfile_in(primary.parent().unwrap())?
        .into_parts();
    let mut file = FileLock::data(file)?;
    file.write_all(&wal_header(id, base_sequence))?;
    let sync_start = Instant::now();
    durable(&file)?;
    let sync_ns = elapsed_ns(sync_start);
    temp.persist_noclobber(&next).map_err(|error| error.error)?;
    let directory_start = Instant::now();
    sync_parent(&next)?;
    let directory_ns = elapsed_ns(directory_start);
    let mut state = shared.state.lock().map_err(|_| Error::Poisoned)?;
    let io = &mut state.stats.io;
    io.successor_prepare_total_ns = io
        .successor_prepare_total_ns
        .saturating_add(elapsed_ns(prepare_start));
    io.successor_sync_total_ns = io.successor_sync_total_ns.saturating_add(sync_ns);
    io.successor_directory_sync_total_ns = io
        .successor_directory_sync_total_ns
        .saturating_add(directory_ns);
    drop(state);
    Ok(PreparedWal {
        file,
        primary,
        next,
    })
}
fn checkpoint_job(shared: &Shared, prepared: PreparedWal) -> Result<()> {
    let _maintenance = shared.maintenance.lock().map_err(|_| Error::Poisoned)?;
    let PreparedWal {
        file,
        primary,
        next,
    } = prepared;
    let successor = file.try_clone()?;
    let handoff_start = Instant::now();
    let (frozen, old_file, old_bytes) = {
        let mut wal = shared.wal.lock().map_err(|_| Error::Poisoned)?;
        verify_file_path(&wal.file, &primary)?;
        let mut state = shared.state.lock().map_err(|_| Error::Poisoned)?;
        state.healthy()?;
        state.stats.io.handoff_wait_total_ns = state
            .stats
            .io
            .handoff_wait_total_ns
            .saturating_add(elapsed_ns(handoff_start));
        let frozen = Arc::new(Frozen {
            table: std::mem::take(&mut state.pending),
            sequence: state.stats.sequence,
            memory: state.stats.active_memory_bytes,
            totals: state.totals(),
        });
        state.frozen = Some(frozen.clone());
        state.dirty_since = None;
        state.stats.immutable_entries = frozen.table.len();
        state.stats.immutable_memory_bytes = frozen.memory;
        state.stats.active_memory_bytes = 0;
        state.stats.flush_in_progress = true;
        let old_file = std::mem::replace(&mut wal.file, file);
        let old_bytes = std::mem::replace(&mut wal.bytes, HEADER);
        (frozen, old_file, old_bytes)
    };
    #[cfg(test)]
    shared.stage(Stage::Frozen);
    let (base, timing, file_bytes) = {
        let mut checkpoint = shared.checkpoint.lock().map_err(|_| Error::Poisoned)?;
        let (base, timing) = checkpoint.publish(&frozen.table, frozen.sequence, frozen.totals)?;
        (base, timing, checkpoint.store.file_len())
    };
    {
        let mut state = shared.state.lock().map_err(|_| Error::Poisoned)?;
        let io = &mut state.stats.io;
        io.checkpoint_materialize_total_ns = io
            .checkpoint_materialize_total_ns
            .saturating_add(timing.materialize_ns);
        io.checkpoint_publish_total_ns = io
            .checkpoint_publish_total_ns
            .saturating_add(timing.publish_ns);
        io.checkpoint_pin_total_ns = io.checkpoint_pin_total_ns.saturating_add(timing.pin_ns);
    }
    #[cfg(test)]
    shared.stage(Stage::Published);
    #[cfg(test)]
    shared.fail(Fault::Published)?;
    let retire_start = Instant::now();
    // The writer accepts either installed name for this same inode, so even
    // rename and directory sync require neither the WAL gate nor state lock.
    verify_file_path(&old_file, &primary)?;
    verify_file_path(&successor, &next)?;
    std::fs::rename(&next, &primary)?;
    #[cfg(test)]
    shared.stage(Stage::Renamed);
    #[cfg(test)]
    shared.fail(Fault::WalRenamed)?;
    sync_parent(&primary)?;
    drop(old_file);
    let sequence = frozen.sequence;
    let memory = frozen.memory;
    let (retired, old_base) = {
        let mut state = shared.state.lock().map_err(|_| Error::Poisoned)?;
        let old_base = std::mem::replace(&mut state.base, base);
        state.stats.file_bytes = file_bytes;
        (state.frozen.take(), old_base)
    };
    // Deallocating a large tree and retiring the old reader's lease can take
    // time. Keep their budget charged, but do both outside the foreground lock.
    drop(frozen);
    drop(retired);
    drop(old_base);
    drop(successor);
    let mut state = shared.state.lock().map_err(|_| Error::Poisoned)?;
    state.stats.pending_memory_bytes -= memory;
    state.stats.pending_entries = state.pending.len();
    state.stats.immutable_entries = 0;
    state.stats.immutable_memory_bytes = 0;
    state.stats.flush_in_progress = false;
    state.stats.wal_bytes -= old_bytes - HEADER;
    state.stats.checkpoint_sequence = sequence;
    state.stats.checkpoints += 1;
    state.stats.io.checkpoint_retire_total_ns = state
        .stats
        .io
        .checkpoint_retire_total_ns
        .saturating_add(elapsed_ns(retire_start));
    shared.wake.notify_all();
    Ok(())
}

impl Checkpoint {
    fn publish(
        &mut self,
        table: &Table,
        sequence: u64,
        totals: Totals,
    ) -> Result<(Arc<Base>, CheckpointTiming)> {
        let materialize_start = Instant::now();
        self.store.verify_current_path()?;
        let mut builder = ArchiveBuilder::from_directory(
            &mut self.store,
            self.directory,
            self.options.limits.clone(),
        );
        // Reserve half the resource workspace for authenticated pages, recursion
        // and page encoding. Value buffers stay in the overlay.
        let maximum = self.options.limits.max_memory_bytes / 2;
        let mut names = Vec::with_capacity(table.len().min(CHECKPOINT_BATCH));
        let mut memory = 0usize;
        for (key, value) in table {
            let name = file_name(key);
            let value = value.as_deref();
            let weight = name
                .len()
                .saturating_mul(4)
                .saturating_add(value.map_or(128, |value| value.len().saturating_mul(4) + 2048));
            if names.len() == CHECKPOINT_BATCH || memory.saturating_add(weight) > maximum {
                write_files(&mut builder, &mut names)?;
                memory = 0;
            }
            names.push((name, value));
            memory += weight;
        }
        write_files(&mut builder, &mut names)?;
        let directory = builder.finish_directory()?;
        let snapshot = checkpoint_snapshot(&mut self.store, directory, self.id, sequence, totals)?;
        let materialize_ns = elapsed_ns(materialize_start);
        let publish_start = Instant::now();
        self.store.publish(snapshot)?;
        let publish_ns = elapsed_ns(publish_start);
        self.directory = directory;
        let pin_start = Instant::now();
        let base = Base::new(self.store.pin()?, snapshot, directory);
        Ok((
            base,
            CheckpointTiming {
                materialize_ns,
                publish_ns,
                pin_ns: elapsed_ns(pin_start),
            },
        ))
    }
    fn replay_checkpoint(&mut self, state: &mut State) -> Result<()> {
        if state.pending.is_empty() {
            return Ok(());
        }
        (state.base, _) = self.publish(&state.pending, state.stats.sequence, state.totals())?;
        state.pending.clear();
        state.stats.pending_entries = 0;
        state.stats.pending_memory_bytes = 0;
        state.stats.active_memory_bytes = 0;
        state.stats.checkpoint_sequence = state.stats.sequence;
        state.stats.checkpoints += 1;
        Ok(())
    }
}

/// Changes that a checkpoint writes together. Each directory page that they
/// touch is written once for all of them, deletions included.
const CHECKPOINT_BATCH: usize = 512;
fn write_files(
    builder: &mut ArchiveBuilder<'_, NativeStore>,
    names: &mut Vec<(Vec<u8>, Option<&[u8]>)>,
) -> Result<()> {
    let edits: Vec<_> = names
        .iter()
        .map(|(name, value)| (name.as_slice(), *value))
        .collect();
    builder.edit_root_files_batch(&edits)?;
    names.clear();
    Ok(())
}

fn charge(key: &[u8], value: Option<&[u8]>) -> usize {
    ENTRY_OVERHEAD + key.len() + value.map_or(0, |v| v.len())
}
fn check_key(key: &[u8]) -> Result<()> {
    if key.len() > MAX_KEY {
        Err(Error::Limit("memtable key bytes"))
    } else {
        Ok(())
    }
}
fn empty_directory_hash() -> crate::v1::ObjectHash {
    static HASH: std::sync::OnceLock<crate::v1::ObjectHash> = std::sync::OnceLock::new();
    *HASH.get_or_init(|| {
        crate::v1::CanonicalObject {
            kind: 3,
            version: 1,
            bytes: vec![0x80],
            children: Vec::new(),
        }
        .hash()
    })
}
/// The name of the file that holds the value of a key. Names have the same order
/// as their keys.
fn file_name(key: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = Vec::with_capacity(1 + key.len() * 2);
    name.push(b'k');
    for &b in key {
        name.push(HEX[(b >> 4) as usize]);
        name.push(HEX[(b & 0x0f) as usize]);
    }
    name
}
fn file_key(name: &[u8]) -> Result<Vec<u8>> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(corrupt("memtable key encoding")),
    };
    let (pairs, rest) = name
        .strip_prefix(b"k")
        .ok_or_else(|| corrupt("memtable key encoding"))?
        .as_chunks::<2>();
    if !rest.is_empty() {
        return Err(corrupt("memtable key encoding"));
    }
    pairs
        .iter()
        .map(|[high, low]| Ok(digit(*high)? << 4 | digit(*low)?))
        .collect()
}
fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".wal");
    PathBuf::from(name)
}
fn digest(domain: &str, bytes: &[u8]) -> [u8; 32] {
    blake3::derive_key(domain, bytes)
}
fn wal_header(id: [u8; 16], sequence: u64) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..8].copy_from_slice(WAL_MAGIC);
    bytes[8..24].copy_from_slice(&id);
    bytes[24..32].copy_from_slice(&sequence.to_le_bytes());
    let check = digest("sac.memtable.wal.header.v1", &bytes[..32]);
    bytes[32..].copy_from_slice(&check);
    bytes
}
fn checkpoint_snapshot(
    store: &mut NativeStore,
    directory: ObjectRef,
    id: [u8; 16],
    sequence: u64,
    totals: Totals,
) -> Result<ObjectRef> {
    use cbor::Value;
    let payload = cbor::encode(&Value::Array(vec![
        Value::Bytes(id.to_vec()),
        Value::Uint(sequence),
        Value::Uint(totals.entries),
        Value::Uint(totals.logical_bytes),
    ]));
    let root = store.put(
        8,
        1,
        &cbor::encode(&Value::Array(vec![
            Value::Text(PROFILE.into()),
            Value::Text("root".into()),
            Value::Uint(1),
            Value::Bytes(payload),
        ])),
        &[directory],
    )?;
    resources::snapshot(
        store,
        directory,
        vec![Profile {
            id: PROFILE.into(),
            version: 1,
            root,
        }],
        Vec::new(),
    )
}

/// What the checkpoint of a store declares.
struct Admission {
    directory: ObjectRef,
    id: [u8; 16],
    sequence: u64,
    totals: Totals,
    legacy: bool,
}

/// The identity, the sequence and, except in checkpoints of earlier builds, the
/// totals that the root of a checkpoint records.
fn checkpoint_payload(payload: &[u8]) -> Result<([u8; 16], u64, Option<Totals>)> {
    use crate::v1::{cbor::Value, schema::uint};
    let Value::Array(fields) = cbor::decode(payload)? else {
        return Err(corrupt("memtable checkpoint payload"));
    };
    let (id, sequence, totals) = match fields.as_slice() {
        [id, sequence] => (id, sequence, None),
        [id, sequence, entries, logical_bytes] => (
            id,
            sequence,
            Some(Totals {
                entries: uint(entries)?,
                logical_bytes: uint(logical_bytes)?,
            }),
        ),
        _ => return Err(corrupt("memtable checkpoint payload")),
    };
    let Value::Bytes(id) = id else {
        return Err(corrupt("memtable identity"));
    };
    let id: [u8; 16] = id
        .as_slice()
        .try_into()
        .map_err(|_| corrupt("memtable identity length"))?;
    if id == [0; 16] {
        return Err(corrupt("memtable zero identity"));
    }
    Ok((id, uint(sequence)?, totals))
}

/// Authenticate the complete directory and count what it holds. Contents that
/// are not stored in it are not read.
fn count_files<S: ObjectStore + ?Sized>(
    archive: &ArchiveReader<'_, S>,
    max_value_bytes: usize,
) -> Result<Totals> {
    let mut totals = Totals::default();
    archive.visit_entries(&mut |entry| {
        if entry.kind != EntryKind::File
            || entry.path.len() != 1
            || entry.metadata != cbor::Value::Map(Vec::new())
        {
            return Err(corrupt("memtable resource shape"));
        }
        let key = file_key(&entry.path[0])?;
        if key.len() > MAX_KEY || entry.length > max_value_bytes as u64 {
            return Err(Error::Limit("memtable checkpoint entry"));
        }
        totals.replace(None, Some(entry.length))
    })?;
    Ok(totals)
}

fn admit_checkpoint(
    store: &NativeStore,
    snapshot: ObjectRef,
    options: &MemtableOptions,
) -> Result<Admission> {
    use cbor::Value;
    let object = store.get_verified_shared(snapshot)?;
    let body = cbor::decode(&object.bytes)?;
    let fields = super::super::schema::array(&body, 3)?;
    let profiles = match &fields[1] {
        Value::Array(profiles) => profiles,
        _ => return Err(corrupt("memtable profiles")),
    };
    if profiles.len() != 1 || fields[2] != Value::Array(Vec::new()) {
        return Err(Error::Unsupported(
            "memtable needs its dedicated profile".into(),
        ));
    }
    let profile = super::super::schema::array(&profiles[0], 3)?;
    let legacy = profile[0] == Value::Text(LEGACY_PROFILE.into());
    if (!legacy && profile[0] != Value::Text(PROFILE.into())) || profile[1] != Value::Uint(1) {
        return Err(Error::Unsupported("memtable profile".into()));
    }
    let index = super::super::schema::uint(&profile[2])? as usize;
    let root = store.get_verified_shared(
        *object
            .children
            .get(index)
            .ok_or_else(|| corrupt("memtable profile index"))?,
    )?;
    let body = cbor::decode(&root.bytes)?;
    let fields = super::super::schema::array(&body, 4)?;
    if root.kind != 8
        || root.version != 1
        || root.children.len() != 1
        || fields[0] != profile[0]
        || fields[1] != Value::Text("root".into())
        || fields[2] != Value::Uint(1)
    {
        return Err(corrupt("memtable profile root"));
    }
    let Value::Bytes(payload) = &fields[3] else {
        return Err(corrupt("memtable checkpoint payload"));
    };
    let (id, sequence, recorded) = checkpoint_payload(payload)?;
    let archive = ArchiveReader::open(store, snapshot, options.limits.clone())?;
    let directory = archive.directory_root();
    if root.children[0].hash != directory.hash {
        return Err(corrupt("memtable profile directory binding"));
    }
    store.validate_reference(root.children[0])?;
    // Totals make opening independent of the number of keys. Each later lookup
    // authenticates its route and checks the bounds of every page on it.
    let totals = match recorded {
        Some(totals) => {
            totals.check(&options.limits)?;
            totals
        }
        None => count_files(&archive, options.max_value_bytes)?,
    };
    Ok(Admission {
        directory,
        id,
        sequence,
        totals,
        legacy,
    })
}

struct Record {
    sequence: u64,
    end: u64,
    payload: Vec<u8>,
    charge: usize,
}
struct Log {
    file: FileLock,
    path: PathBuf,
    length: u64,
    end: u64,
}
fn validate_logs(
    primary: &Path,
    id: [u8; 16],
    checkpoint: u64,
    legacy: bool,
    options: &MemtableOptions,
) -> Result<Vec<Log>> {
    let mut logs = Vec::new();
    let mut previous: Option<u64> = None;
    let mut retained = HEADER;
    for path in [primary.to_path_buf(), next_wal_path(primary)] {
        if path != primary && !path.try_exists()? {
            break;
        }
        if path != primary && legacy {
            return Err(corrupt("secondary WAL on legacy store"));
        }
        let mut file = FileLock::data(OpenOptions::new().read(true).write(true).open(&path)?)?;
        verify_file_path(&file, &path)?;
        let mut header = [0; HEADER as usize];
        file.read_exact(&mut header)?;
        if &header[..8] != WAL_MAGIC
            || header[8..24] != id
            || digest("sac.memtable.wal.header.v1", &header[..32]) != header[32..]
        {
            return Err(corrupt("memtable WAL header"));
        }
        let base = u64::from_le_bytes(header[24..32].try_into().unwrap());
        if base > checkpoint {
            return Err(corrupt("memtable WAL is ahead of SAC checkpoint"));
        }
        let length = file.metadata()?.len();
        retained = retained
            .checked_add(length.saturating_sub(HEADER))
            .ok_or(Error::Limit("memtable WAL bytes"))?;
        if retained > options.max_wal_bytes {
            return Err(Error::Limit("memtable WAL bytes"));
        }
        let mut offset = HEADER;
        while let Some(record) = read_record(&mut file, offset, length, options)? {
            if let Some(previous) = previous {
                if previous.checked_add(1) != Some(record.sequence) {
                    return Err(corrupt("memtable WAL sequence"));
                }
            } else if record.sequence <= base
                || (record.sequence != base + 1
                    && (legacy || record.sequence > checkpoint.saturating_add(1)))
            {
                return Err(corrupt("memtable WAL initial sequence"));
            }
            if logs.last().is_some_and(|log: &Log| log.end != log.length) {
                return Err(corrupt("incomplete WAL before successor records"));
            }
            previous = Some(record.sequence);
            offset = record.end;
        }
        logs.push(Log {
            file,
            path,
            length,
            end: offset,
        });
    }
    Ok(logs)
}

impl Record {
    fn decode(&self) -> Result<Table> {
        let mut batch = Table::new();
        walk_payload(&self.payload, |key, value| {
            batch.insert(key.into(), value.map(Into::into));
            Ok(())
        })?;
        Ok(batch)
    }
}
fn walk_payload<'a>(
    mut payload: &'a [u8],
    mut visit: impl FnMut(&'a [u8], Option<&'a [u8]>) -> Result<()>,
) -> Result<usize> {
    let mut count = 0;
    let mut previous: Option<&[u8]> = None;
    while !payload.is_empty() {
        if payload.len() < 13 || payload[0] > 1 {
            return Err(corrupt("memtable WAL mutation"));
        }
        let key_len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
        let value_len = usize::try_from(u64::from_le_bytes(payload[5..13].try_into().unwrap()))
            .map_err(|_| Error::Limit("memtable WAL value"))?;
        let end = 13usize
            .checked_add(key_len)
            .and_then(|n| n.checked_add(value_len))
            .ok_or(Error::Limit("memtable WAL mutation bytes"))?;
        if end > payload.len()
            || key_len > MAX_KEY
            || value_len > MAX_VALUE
            || (payload[0] == 0 && value_len != 0)
        {
            return Err(corrupt("memtable WAL mutation lengths"));
        }
        let key = &payload[13..13 + key_len];
        if previous.is_some_and(|p| p >= key) {
            return Err(corrupt("memtable WAL key order"));
        }
        visit(
            key,
            (payload[0] == 1).then_some(&payload[13 + key_len..end]),
        )?;
        previous = Some(key);
        payload = &payload[end..];
        count += 1;
        if count > MAX_BATCH {
            return Err(Error::Limit("memtable WAL batch entries"));
        }
    }
    Ok(count)
}
fn read_record(
    file: &mut File,
    offset: u64,
    length: u64,
    options: &MemtableOptions,
) -> Result<Option<Record>> {
    if length.saturating_sub(offset) < HEADER {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0; 64];
    file.read_exact(&mut header)?;
    if &header[..8] != RECORD_MAGIC
        || header[28..32] != [0; 4]
        || digest("sac.memtable.wal.record-header.v1", &header[..32]) != header[32..]
    {
        return Err(corrupt("memtable WAL record header"));
    }
    let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let bytes = u64::from_le_bytes(header[16..24].try_into().unwrap());
    let count = u32::from_le_bytes(header[24..28].try_into().unwrap()) as usize;
    if bytes > options.max_memory_bytes as u64
        || bytes > options.max_wal_bytes
        || count == 0
        || count > MAX_BATCH
    {
        return Err(Error::Limit("memtable WAL record"));
    }
    let end = offset
        .checked_add(RECORD_OVERHEAD)
        .and_then(|n| n.checked_add(bytes))
        .ok_or(Error::Limit("memtable WAL offset"))?;
    if end > length {
        return Ok(None);
    }
    let mut payload =
        vec![0; usize::try_from(bytes).map_err(|_| Error::Limit("memtable WAL payload"))?];
    file.read_exact(&mut payload)?;
    let mut check = [0; 32];
    file.read_exact(&mut check)?;
    let mut hash = blake3::Hasher::new_derive_key("sac.memtable.wal.record.v1");
    hash.update(&header[..32]);
    hash.update(&payload);
    if hash.finalize().as_bytes() != &check {
        return Err(corrupt("memtable WAL checksum"));
    }
    let mut charge_bytes = 0usize;
    let actual = walk_payload(&payload, |key, value| {
        if value.is_some_and(|v| v.len() > options.max_value_bytes) {
            return Err(Error::Limit("memtable WAL value bytes"));
        }
        charge_bytes = charge_bytes
            .checked_add(charge(key, value))
            .ok_or(Error::Limit("memtable recovery memory"))?;
        if charge_bytes > options.max_memory_bytes {
            return Err(Error::Limit("memtable recovery memory"));
        }
        Ok(())
    })?;
    if actual != count {
        return Err(corrupt("memtable WAL mutation count"));
    }
    Ok(Some(Record {
        sequence,
        end,
        payload,
        charge: charge_bytes,
    }))
}

fn validate_memtable_profile<S: ObjectStore + ?Sized>(
    store: &S,
    snapshot: &crate::v1::profiles::SnapshotProfiles,
    root: &crate::v1::profiles::ProfileRoot,
    limits: &Limits,
) -> Result<()> {
    if root.children().len() != 1 || root.children()[0].hash != snapshot.directory().hash {
        return Err(corrupt("memtable profile directory binding"));
    }
    let (_, _, recorded) = checkpoint_payload(root.payload())?;
    let archive = ArchiveReader::open(store, snapshot.snapshot(), limits.clone())?;
    let counted = count_files(&archive, MAX_VALUE)?;
    if recorded.is_some_and(|recorded| recorded != counted) {
        return Err(corrupt("memtable recorded totals"));
    }
    Ok(())
}

/// Semantic validator for `sac.memtable.v2` checkpoints.
pub struct MemtableValidator;

impl<S: ObjectStore + ?Sized> crate::v1::profiles::ProfileValidator<S> for MemtableValidator {
    fn id(&self) -> &str {
        PROFILE
    }
    fn version(&self) -> u32 {
        1
    }
    fn validate(
        &self,
        store: &S,
        snapshot: &crate::v1::profiles::SnapshotProfiles,
        root: &crate::v1::profiles::ProfileRoot,
        limits: &Limits,
    ) -> Result<()> {
        validate_memtable_profile(store, snapshot, root, limits)
    }
}

/// Semantic validator for legacy `sac.memtable.v1` checkpoints.
pub struct MemtableV1Validator;

impl<S: ObjectStore + ?Sized> crate::v1::profiles::ProfileValidator<S> for MemtableV1Validator {
    fn id(&self) -> &str {
        LEGACY_PROFILE
    }
    fn version(&self) -> u32 {
        1
    }
    fn validate(
        &self,
        store: &S,
        snapshot: &crate::v1::profiles::SnapshotProfiles,
        root: &crate::v1::profiles::ProfileRoot,
        limits: &Limits,
    ) -> Result<()> {
        validate_memtable_profile(store, snapshot, root, limits)
    }
}

#[cfg(test)]
mod tests;
