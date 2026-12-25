//! Canonical native SAC1 storage. Published objects are immutable; only the
//! fenced alternate slot changes in place. Disposable indexes confer no authority.
use super::*;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
#[cfg(unix)]
mod earlier;
mod fresh;
pub(crate) mod graph;
#[cfg(unix)]
mod journal;
#[cfg(unix)]
mod leases;
mod lock;
#[cfg(unix)]
mod maintenance;
mod memtable;
mod parallel;
#[cfg(unix)]
mod platform;
mod spill;
mod temporary;
mod validation;
#[cfg(windows)]
mod windows;
use fresh::FreshAppends;
use lock::FileLock;
#[cfg(unix)]
pub use maintenance::{OnlineReclamation, ReclamationOptions, ReclamationStatistics};
pub use memtable::{
    MemtableIoStatistics, MemtableOptions, MemtableRange, MemtableSnapshot, MemtableStatistics,
    MemtableStore, MemtableV1Validator, MemtableValidator, Mutation,
};
pub use spill::ClosureCopy;
use spill::{DiskRefs, DiskStack};
pub use temporary::TemporaryIoStatistics;
include!("native/cache.rs");
include!("native/metrics.rs");

type RecoveryCheck<'a> = dyn Fn(&NativeStore) -> Result<()> + 'a;

/// A SAC file on disk that one process writes. Publications are durable: after
/// a crash, the file holds the last one that completed.
pub struct NativeStore {
    #[cfg(unix)]
    free_frames: Option<maintenance::FreeFrames>,
    #[cfg(unix)]
    reader_lease: Option<leases::Lease>,
    // The locks of `file`, from their first use. Pins share them.
    #[cfg(unix)]
    domain: std::sync::OnceLock<Arc<leases::Domain>>,
    reused_unpublished: bool,
    file: Mutex<File>,
    append_buffer: Mutex<AppendBuffer>,
    staging_destination_checked: Mutex<bool>,
    path: PathBuf,
    reader: Reader,
    end: u64,
    writable: bool,
    poisoned: bool,
    pending: Option<tempfile::TempPath>,
    // The right to create the file under its name, or on Windows to replace it.
    // A store that opened an existing file needs only its lock. The
    // data-file lock additionally excludes writers through hard-link aliases.
    // It is shared with work that can outlive this store, and ends before the
    // fence, so a writer that gets the fence does not find the file locked.
    data_lock: Option<Arc<WriterLock>>,
    fence: Option<Fence>,
    recent: DiskRefs,
    cache: Arc<CacheLock>,
    // This writer's most recent payload appends; see `FreshAppends`.
    fresh: FreshAppends,
    file_identity: u64,
    generation: Arc<FileGeneration>,
    io: Arc<PhysicalCounters>,
    publication_fault: Option<PublicationFault>,
    compression_level: i32,
    encoder: wire::FrameEncoder,
    authentication: AuthenticationFrames,
    rewrite_edges: Vec<ObjectRef>,
    compaction_active: Arc<std::sync::atomic::AtomicBool>,
    compaction_target: bool,
    recovery_preserved: Option<PathBuf>,
    last_compaction_statistics: Option<CompactionStatistics>,
    last_compaction_attempt_statistics: Option<CompactionStatistics>,
    compaction_cleanup: Mutex<Option<PendingCompactionCleanup>>,
    max_file_bytes: u64,
    temporary_extent: Option<temporary::Reservation>,
    staging_temporary_budget: Option<temporary::Budget>,
    control_roots: Vec<ObjectRef>,
    encode_threads: usize,
    // The directory that holds the destination, for the check before each
    // write. None for a read-only store and on a host without `fstatat`.
    #[cfg_attr(not(unix), allow(dead_code))]
    directory: Option<File>,
    // The device and inode of `file`, which do not change while it is open.
    // Empty until the first check and after `file` is replaced.
    #[cfg_attr(not(unix), allow(dead_code))]
    node: std::sync::OnceLock<(u64, u64)>,
}
/// How a writer's object reads were served ([`NativeStore::writer_read_statistics`]):
/// by its copies of recent payload appends, by the shared decoded cache, or
/// by reading and authenticating the file. Counts accumulate from open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriterReadStatistics {
    /// Reads that a copy of a recent object answered.
    pub copy_hits: u64,
    /// Reads that the shared cache answered.
    pub cache_hits: u64,
    /// Reads that went to the file.
    pub file_reads: u64,
    /// Payload appends copied, copies the budget evicted, and appends not
    /// copied (over 64 KiB or the whole budget).
    pub copies_kept: u64,
    /// Copies that made room for newer ones.
    pub copies_evicted: u64,
    /// Objects that were too large to copy.
    pub copies_skipped: u64,
    /// Resident bytes the copies are charged now.
    pub copy_bytes: u64,
}
// Coalesce small immutable frames before positional I/O. Reads that miss the
// authenticated object cache drain this buffer only when they need buffered
// bytes; publication drains it before its trailer and durability barrier.
// No unflushed bytes confer durable authority, and a failed drain poisons
// subsequent writes. One MiB amortizes exact sparse growth as well as writes.
const APPEND_BUFFER_BYTES: usize = 1024 * 1024;
const DEFAULT_APPEND_INDEX_MEMORY_BYTES: usize = 8 * 1024 * 1024;
struct AppendObject<'a> {
    kind: u16,
    version: u16,
    bytes: Cow<'a, [u8]>,
    children: Cow<'a, [ObjectRef]>,
}
impl From<CanonicalObject> for AppendObject<'_> {
    fn from(object: CanonicalObject) -> Self {
        Self {
            kind: object.kind,
            version: object.version,
            bytes: Cow::Owned(object.bytes),
            children: Cow::Owned(object.children),
        }
    }
}
#[derive(Default)]
struct AppendBuffer {
    offset: u64,
    bytes: Vec<u8>,
    failed: bool,
    extent: AppendExtent,
}
#[derive(Default)]
struct AppendExtent {
    #[cfg(target_os = "macos")]
    end: u64,
}
fn flush_append(file: &Mutex<File>, buffer: &Mutex<AppendBuffer>) -> Result<()> {
    let mut guard = buffer.lock().unwrap();
    let buffer = &mut *guard;
    if buffer.failed {
        return Err(Error::Poisoned);
    }
    if !buffer.bytes.is_empty() {
        if let Err(error) = append_at(
            &mut file.lock().unwrap(),
            &buffer.bytes,
            buffer.offset,
            &mut buffer.extent,
        ) {
            buffer.failed = true;
            return Err(error);
        }
        buffer.bytes.clear();
    }
    Ok(())
}
fn append_frame(
    file: &Mutex<File>,
    buffer: &Mutex<AppendBuffer>,
    offset: u64,
    frame: &[u8],
) -> Result<()> {
    let mut guard = buffer.lock().unwrap();
    let buffer = &mut *guard;
    if buffer.failed {
        return Err(Error::Poisoned);
    }
    if !buffer.bytes.is_empty()
        && buffer.offset.checked_add(buffer.bytes.len() as u64) != Some(offset)
    {
        return Err(corrupt("noncontiguous append buffer"));
    }
    let mut offset = offset;
    let mut remaining = frame;
    if !buffer.bytes.is_empty() {
        let copied = remaining
            .len()
            .min(APPEND_BUFFER_BYTES - buffer.bytes.len());
        buffer.bytes.extend_from_slice(&remaining[..copied]);
        remaining = &remaining[copied..];
        offset += copied as u64;
        if buffer.bytes.len() == APPEND_BUFFER_BYTES {
            if let Err(error) = append_at(
                &mut file.lock().unwrap(),
                &buffer.bytes,
                buffer.offset,
                &mut buffer.extent,
            ) {
                buffer.failed = true;
                return Err(error);
            }
            buffer.bytes.clear();
        }
    }
    // Pack complete buffer-sized writes across frame boundaries. Large frames
    // still write directly, in one call for their full-sized prefix; only their
    // final short tail occupies the existing buffer. Publication and reads can
    // flush that tail normally, including a partially persisted frame.
    let direct = remaining.len() / APPEND_BUFFER_BYTES * APPEND_BUFFER_BYTES;
    if direct != 0 {
        if let Err(error) = append_at(
            &mut file.lock().unwrap(),
            &remaining[..direct],
            offset,
            &mut buffer.extent,
        ) {
            buffer.failed = true;
            return Err(error);
        }
        remaining = &remaining[direct..];
        offset += direct as u64;
    }
    if !remaining.is_empty() {
        if buffer.bytes.is_empty() {
            if buffer.bytes.capacity() < APPEND_BUFFER_BYTES {
                buffer.bytes.reserve_exact(APPEND_BUFFER_BYTES);
            }
            buffer.offset = offset;
        }
        buffer.bytes.extend_from_slice(remaining);
    }
    Ok(())
}
/// The open directory of a writable destination.
fn destination_directory(path: &Path) -> Result<Option<File>> {
    #[cfg(unix)]
    {
        Ok(Some(File::open(
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}
fn options(writable: bool) -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true).write(writable);
    o
}
/// Where the lock file of a destination lies.
#[cfg(any(unix, windows))]
fn fence_path(parent: &Path, name: &std::ffi::OsStr) -> PathBuf {
    #[cfg(unix)]
    {
        parent.join(format!(
            ".sac1-publication-{}.lock",
            blake3::hash(name.as_encoded_bytes()).to_hex()
        ))
    }
    #[cfg(windows)]
    windows::fence_path(parent, name)
}
/// The right to publish under a name that has no file yet, which could be locked
/// itself. The lock file exists only for this time.
struct Fence {
    lock: Option<FileLock>,
    path: PathBuf,
}
impl Fence {
    /// The system locks a file, not a name. Someone can open the lock file just
    /// before its owner removes it, and get the lock on it afterwards. Whoever
    /// has a lock therefore checks that the file still has the name.
    #[cfg(any(unix, windows))]
    fn take(path: PathBuf, open: impl Fn() -> Result<File>) -> Result<Self> {
        for _ in 0..1024 {
            let lock = FileLock::exclusive(open()?)?;
            let fence = Self {
                lock: Some(lock),
                path: path.clone(),
            };
            if fence.has_name()? {
                return Ok(fence);
            }
        }
        Err(Error::Busy)
    }
    fn has_name(&self) -> std::io::Result<bool> {
        let Some(lock) = &self.lock else {
            return Ok(false);
        };
        match std::fs::symlink_metadata(&self.path) {
            Ok(named) if named.is_file() => (),
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        }
        match same_file::Handle::from_path(&self.path) {
            Ok(named) => Ok(named == same_file::Handle::from_file(lock.try_clone()?)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}
impl Drop for Fence {
    fn drop(&mut self) {
        // The directory can have been replaced, and then the name is not ours.
        // Nobody writes to a lock file, so one with content is something else.
        let is_ours = |lock: &FileLock| {
            lock.is_owned()
                && lock
                    .metadata()
                    .is_ok_and(|row| row.is_file() && row.len() == 0)
        };
        if !self.lock.as_ref().is_some_and(is_ours) || !self.has_name().unwrap_or(false) {
            return;
        }
        // Windows does not remove an open file, and neither one that another
        // writer has opened meanwhile.
        if cfg!(windows) {
            self.lock = None;
        }
        // A file that stays is used again.
        let _ = std::fs::remove_file(&self.path);
    }
}
/// The same path, except that nobody can lead it elsewhere through a link.
#[cfg(unix)]
fn destination(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| corrupt("destination filename"))?;
    Ok(std::fs::canonicalize(parent_directory(path))?.join(name))
}
/// Open an existing file for its only writer. The lock on the file is enough:
/// whoever replaces the file has locked the new one already.
#[cfg(unix)]
fn open_locked(path: &Path) -> Result<(File, Arc<leases::Domain>, WriterLock)> {
    for _ in 0..64 {
        let file = options(true).open(path)?;
        let domain = leases::Domain::enter(&file)?;
        let lock = domain.writer()?;
        // The previous writer can have replaced the file just before it closed.
        if names_file(&file, path)? {
            return Ok((file, domain, lock));
        }
    }
    Err(Error::Busy)
}
fn publication_fence(path: &Path) -> Result<(PathBuf, Fence)> {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(Error::Unsupported(
            "native writable host requires namespace durability".into(),
        ))
    }
    #[cfg(any(unix, windows))]
    {
        let parent = std::fs::canonicalize(parent_directory(path))?;
        let name = path
            .file_name()
            .ok_or_else(|| corrupt("destination filename"))?;
        let lock_file = fence_path(&parent, name);
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(unix)]
        let fence = Fence::take(lock_file.clone(), || {
            Ok(OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                // Nobody can lead this to a file elsewhere.
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as _)
                .open(&lock_file)?)
        })?;
        #[cfg(windows)]
        let fence = {
            windows::directory_for_sync(&parent)?;
            Fence::take(lock_file, || windows::open_fence(&parent, name))?
        };
        Ok((parent.join(name), fence))
    }
}
/// Excludes other writers of a file, also of one with another name.
#[cfg(unix)]
type WriterLock = leases::Writer;
#[cfg(not(unix))]
type WriterLock = FileLock;

impl NativeStore {
    /// Create an unpublished live container. The incarnation binds its physical
    /// locators and must be fresh whenever a file is replaced.
    pub fn create_live(path: impl AsRef<Path>, incarnation: [u8; 16]) -> Result<Self> {
        Self::create_policy(path.as_ref(), wire::Preamble::live(incarnation)?)
    }
    /// Create a live file with the incarnation of a [`Header`].
    /// [`Self::create_live`] takes it directly.
    pub fn create(path: impl AsRef<Path>, header: Header) -> Result<Self> {
        Self::create_policy(path.as_ref(), header.preamble()?)
    }
    /// Create a sealed archive, which ends with its first publication. The
    /// header has no effect.
    pub fn create_sealed(path: impl AsRef<Path>, _header: Header) -> Result<Self> {
        Self::create_policy(path.as_ref(), wire::Preamble::sealed())
    }
    fn create_policy(path: &Path, preamble: wire::Preamble) -> Result<Self> {
        let (path, fence) = publication_fence(path)?;
        if path.try_exists()? {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        let directory = destination_directory(&path)?;
        let temporary = tempfile::Builder::new()
            .prefix(".sac1-create-")
            .tempfile_in(path.parent().unwrap())?;
        let (mut file, pending) = temporary.into_parts();
        #[cfg(unix)]
        platform::random_reads(&file);
        #[cfg(unix)]
        let domain = leases::Domain::enter(&file)?;
        #[cfg(unix)]
        let data_lock = Arc::new(domain.writer()?);
        #[cfg(not(unix))]
        let data_lock = Arc::new(FileLock::data(file.try_clone()?)?);
        let first = preamble.first_record_offset();
        let mut bootstrap = vec![0; first as usize];
        bootstrap[..128].copy_from_slice(&preamble.encode());
        file.write_all(&bootstrap)?;
        Ok(Self {
            #[cfg(unix)]
            free_frames: None,
            #[cfg(unix)]
            reader_lease: None,
            #[cfg(unix)]
            domain: domain.into(),
            reused_unpublished: false,
            file: Mutex::new(file),
            append_buffer: Mutex::new(AppendBuffer::default()),
            staging_destination_checked: Mutex::new(false),
            path,
            reader: Reader::from_parts(preamble, None, first, Vec::new()),
            end: first,
            writable: true,
            poisoned: false,
            pending: Some(pending),
            data_lock: Some(data_lock),
            fence: Some(fence),
            recent: DiskRefs::new()?,
            cache: new_cache(),
            fresh: FreshAppends::default(),
            file_identity: next_file_identity(),
            generation: Arc::new(FileGeneration::default()),
            io: Arc::new(PhysicalCounters::default()),
            publication_fault: None,
            compression_level: 1,
            encoder: wire::FrameEncoder::default(),
            authentication: AuthenticationFrames::default(),
            rewrite_edges: Vec::new(),
            compaction_target: false,
            recovery_preserved: None,
            last_compaction_statistics: None,
            last_compaction_attempt_statistics: None,
            compaction_cleanup: Mutex::new(None),
            max_file_bytes: u64::MAX,
            temporary_extent: None,
            staging_temporary_budget: None,
            control_roots: Vec::new(),
            encode_threads: 1,
            directory,
            node: std::sync::OnceLock::new(),
            compaction_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }
    /// Open a file. One process at a time can open a live file for writing.
    pub fn open(path: impl AsRef<Path>, writable: bool) -> Result<Self> {
        let path = path.as_ref();
        after_maintenance(
            || Self::open_with_recovery_check(path, writable, None),
            || Ok(Some(options(true).open(path)?)),
        )
    }
    /// Open for writing, recovering a damaged publication slot or an
    /// uncommitted suffix once `check` accepts the store that the intact slot
    /// selects. A publication only the damaged slot held is not selected; the
    /// damaged original is kept as this store's recovery input (see
    /// [`Self::preserved_recovery_input`]).
    pub fn open_recovering(
        path: impl AsRef<Path>,
        check: &dyn Fn(&NativeStore) -> Result<()>,
    ) -> Result<Self> {
        Self::open_with_recovery_check(path.as_ref(), true, Some(check))
    }
    // A WAL-owning consumer may explicitly opt into recovery of a torn slot
    // after validating its durable recovery input. Ordinary NativeStore opens
    // retain their fail-closed RecoveryRequired contract.
    fn open_with_recovery_check(
        path: &Path,
        writable: bool,
        recovery_check: Option<&RecoveryCheck<'_>>,
    ) -> Result<Self> {
        #[cfg(unix)]
        let (path, fence, mut file, domain, data_lock) = if writable {
            let path = destination(path)?;
            let (file, domain, lock) = open_locked(&path)?;
            (path, None, file, domain.into(), Some(Arc::new(lock)))
        } else {
            let file = options(false).open(path)?;
            let domain = std::sync::OnceLock::new();
            (path.to_path_buf(), None, file, domain, None)
        };
        #[cfg(unix)]
        platform::random_reads(&file);
        #[cfg(not(unix))]
        let (path, fence, file, data_lock) = if writable {
            let (path, fence) = publication_fence(path)?;
            let file = options(true).open(&path)?;
            let lock = FileLock::data(file.try_clone()?)?;
            verify_file_path(&file, &path)?;
            (path, Some(fence), file, Some(Arc::new(lock)))
        } else {
            let file = options(false).open(path)?;
            (path.to_path_buf(), None, file, None)
        };
        let directory = if writable {
            destination_directory(&path)?
        } else {
            None
        };
        #[cfg(unix)]
        if let Some(domain) = domain.get().filter(|_| writable) {
            earlier::check_journal(&file)?;
            maintenance::recover(&mut file, domain)?;
        }
        #[cfg(unix)]
        let admission = admission(&file, &domain)?;
        let io = Arc::new(PhysicalCounters::default());
        let reader = admit_file(&file, &io)?;
        if writable && reader.header.policy != wire::LocatorPolicy::Live {
            return Err(Error::Unsupported("sealed files are immutable".into()));
        }
        if writable && !reader.recovery_diagnostics.is_empty() && recovery_check.is_none() {
            return Err(Error::RecoveryRequired);
        }
        let end = reader.committed_end();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut has_suffix = file.metadata()?.len() != end;
        #[cfg(unix)]
        if writable && has_suffix && journal::discard_unused(&mut file, end)? {
            has_suffix = file.metadata()?.len() != end;
        }
        let mut store = Self {
            #[cfg(unix)]
            free_frames: None,
            #[cfg(unix)]
            reader_lease: None,
            #[cfg(unix)]
            domain,
            reused_unpublished: false,
            file: Mutex::new(file),
            append_buffer: Mutex::new(AppendBuffer::default()),
            staging_destination_checked: Mutex::new(false),
            path,
            reader,
            end,
            writable,
            poisoned: false,
            pending: None,
            data_lock,
            fence,
            recent: DiskRefs::new()?,
            cache: new_cache(),
            fresh: FreshAppends::default(),
            file_identity: next_file_identity(),
            generation: Arc::new(FileGeneration::default()),
            io,
            publication_fault: None,
            compression_level: 1,
            encoder: wire::FrameEncoder::default(),
            authentication: AuthenticationFrames::default(),
            rewrite_edges: Vec::new(),
            compaction_target: false,
            recovery_preserved: None,
            last_compaction_statistics: None,
            last_compaction_attempt_statistics: None,
            compaction_cleanup: Mutex::new(None),
            max_file_bytes: u64::MAX,
            temporary_extent: None,
            staging_temporary_budget: None,
            control_roots: Vec::new(),
            encode_threads: 1,
            directory,
            node: std::sync::OnceLock::new(),
            compaction_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        #[cfg(unix)]
        {
            if !writable && store.reader.header.policy == wire::LocatorPolicy::Live {
                store.reader_lease =
                    Some(leases::Lease::register(&store.domain()?, &store.reader)?);
            }
            drop(admission);
        }
        // A complete cached slot is not evidence of durability. Stabilize both
        // ordered phases before granting a writer a durable no-op baseline.
        if writable && (has_suffix || !store.reader.recovery_diagnostics.is_empty()) {
            if let Some(check) = recovery_check {
                check(&store)?;
            }
            let mut job = store.begin_compaction()?;
            job.budget.preserve_recovery_input = true;
            job.budget.max_pause = Duration::from_secs(3600);
            job.budget.max_elapsed = Duration::from_secs(3600);
            job.copy()?;
            store.finish_compaction(job)?;
        }
        if writable {
            // Admission checked the selected slot's checksum, parity and
            // trailer under the exclusive writer fence. Its bytes are already
            // present, including after a failed slot sync. Flush them in place:
            // rewriting an identical bootstrap page forces copy-on-write on
            // large cloned files and introduces a fresh torn-write opportunity.
            store.barrier(false)?;
            store.barrier(true)?;
            verify_file_path(store.file.get_mut().unwrap(), &store.path)?;
        }
        Ok(store)
    }
    /// Fail if the path no longer names the file that this store has open.
    pub fn verify_current_path(&self) -> Result<()> {
        if self.pending.is_some() {
            if self.path.try_exists()? {
                return Err(corrupt("destination appeared during private creation"));
            }
            Ok(())
        } else {
            verify_file_path(&self.file.lock().unwrap(), &self.path)
        }
    }
    /// Refresh an open read-only follower in place when an external writer has
    /// published a newer slot generation or atomically replaced the file.
    ///
    /// On the common same-inode append path, this checks only the two 4 KiB
    /// slot headers on the open descriptor, re-admits the newest trailer when
    /// the generation advances, refreshes the reader lease, and preserves the
    /// decoded object cache warm without reopening the file.
    ///
    /// Returns `Ok(true)` if the store advanced to a newer publication or
    /// replaced inode, and `Ok(false)` if it is writable or already current.
    pub fn refresh_read_only(&mut self) -> Result<bool> {
        if self.writable || self.pending.is_some() {
            return Ok(false);
        }
        let same_inode = verify_file_path(self.file.get_mut().unwrap(), &self.path).is_ok();
        if same_inode {
            if self.reader.header.policy != wire::LocatorPolicy::Live {
                return Ok(false);
            }
            let file = self.file.get_mut().unwrap();
            let source = FileSource { file, io: &self.io };
            if self.reader.live_slot_unchanged(&source)? {
                return Ok(false);
            }
            #[cfg(unix)]
            let admission = admission(file, &self.domain)?;
            let new_reader = admit_file(file, &self.io)?;
            if new_reader.header != self.reader.header {
                return Err(corrupt("live preamble changed during in-place refresh"));
            }
            if new_reader.publication == self.reader.publication {
                #[cfg(unix)]
                drop(admission);
                return Ok(false);
            }
            self.end = new_reader.committed_end();
            self.reader = new_reader;
            #[cfg(unix)]
            {
                if let Some(lease) = &mut self.reader_lease {
                    lease.refresh(&self.reader)?;
                } else {
                    self.reader_lease =
                        Some(leases::Lease::register(&self.domain()?, &self.reader)?);
                }
                drop(admission);
            }
            return Ok(true);
        }

        // The path was atomically replaced (e.g. external compaction). Re-open
        // the new descriptor and advance file identity while keeping the cache
        // lock and configured budget intact for any still-pinned readers.
        let new_file = options(false).open(&self.path)?;
        #[cfg(unix)]
        platform::random_reads(&new_file);
        #[cfg(unix)]
        let new_domain = std::sync::OnceLock::new();
        #[cfg(unix)]
        let admission = admission(&new_file, &new_domain)?;
        let new_reader = admit_file(&new_file, &self.io)?;
        self.end = new_reader.committed_end();
        self.reader = new_reader;
        self.file = Mutex::new(new_file);
        self.file_identity = next_file_identity();
        self.generation = Arc::new(FileGeneration::default());
        self.node = std::sync::OnceLock::new();
        #[cfg(unix)]
        {
            self.domain = new_domain;
            self.reader_lease = if self.reader.header.policy == wire::LocatorPolicy::Live {
                Some(leases::Lease::register(&self.domain()?, &self.reader)?)
            } else {
                None
            };
            drop(admission);
        }
        Ok(true)
    }
    /// Let resource builders hash and compress up to `threads` byte objects
    /// at the same time. The store still appends the frames one at a time, in
    /// the order of the puts, so the file has the same bytes as with one
    /// thread. The default is one thread. Each encoder thread holds one object
    /// and its frame, in addition to the caller's operation memory limit.
    pub fn set_encode_threads(&mut self, threads: usize) {
        self.encode_threads = threads.clamp(1, 64);
    }
    /// Select compression for future appends. The default is Zstandard level 1;
    /// zero writes raw frames and negative levels select Zstandard's fast modes.
    /// Raw writes avoid compression work for latency-sensitive live updates,
    /// at the cost of larger frames. Object identities and publication barriers
    /// are unchanged. Existing objects may still be reused by deduplication.
    pub fn set_compression_level(&mut self, level: i32) {
        self.compression_level = level;
    }
    /// Check the destination at the beginning of a staged publication.
    /// Immutable object appends stay private to this open descriptor; checking
    /// every object adds no publication authority. Publication checks the
    /// complete path again before its commit write and after durability.
    fn begin_staging(&self) -> Result<()> {
        let mut checked = self
            .staging_destination_checked
            .lock()
            .map_err(|_| Error::Poisoned)?;
        if !*checked {
            self.verify_destination_entry()?;
            *checked = true;
        }
        Ok(())
    }
    /// The destination name in the directory this writer opened must still
    /// name its file. Publication and maintenance additionally examine the
    /// complete path, including ancestor directories.
    fn verify_destination_entry(&self) -> Result<()> {
        #[cfg(unix)]
        if let (Some(directory), Some(name)) = (&self.directory, self.path.file_name()) {
            use std::os::unix::fs::MetadataExt;
            let named = rustix::fs::statat(directory, name, rustix::fs::AtFlags::empty());
            if self.pending.is_some() {
                return match named {
                    Err(rustix::io::Errno::NOENT) => Ok(()),
                    Err(error) => Err(std::io::Error::from(error).into()),
                    Ok(_) => Err(corrupt("destination appeared during private creation")),
                };
            }
            let named = named.map_err(std::io::Error::from)?;
            let retained = match self.node.get() {
                Some(node) => *node,
                None => {
                    let metadata = self.file.lock().unwrap().metadata()?;
                    *self.node.get_or_init(|| (metadata.dev(), metadata.ino()))
                }
            };
            // The same integer conversions as `MetadataExt`.
            return if (named.st_dev as u64, named.st_ino as u64) == retained {
                Ok(())
            } else {
                Err(corrupt(
                    "stale publication: destination names a different incarnation",
                ))
            };
        }
        self.verify_current_path()
    }
    /// The damaged file that an explicit recovery put aside.
    pub fn preserved_recovery_input(&self) -> Option<&Path> {
        self.recovery_preserved.as_deref()
    }
    /// Most recent fence attempt, including a rejected private candidate.
    pub fn last_compaction_attempt_statistics(&self) -> Option<&CompactionStatistics> {
        self.last_compaction_attempt_statistics.as_ref()
    }
    /// The latest attempt to finish a compaction, also if it failed.
    pub fn last_compaction_statistics(&self) -> Option<&CompactionStatistics> {
        self.last_compaction_statistics.as_ref()
    }
    /// Recovery links awaiting bounded background namespace garbage collection.
    /// A failed cleanup preserves its path and prevents another candidate.
    pub fn compaction_cleanup_statistics(&self) -> CompactionCleanupStatistics {
        let mut pending = self.compaction_cleanup.lock().unwrap();
        if let Some(cleanup) = pending.as_mut()
            && cleanup.task.as_ref().is_some_and(|task| task.is_finished())
        {
            match cleanup.task.take().unwrap().join() {
                Ok(Ok(())) => {
                    *pending = None;
                }
                Ok(Err(error)) => cleanup.error = Some(error.to_string()),
                Err(_) => cleanup.error = Some("cleanup worker panicked".into()),
            }
        }
        pending
            .as_ref()
            .map_or_else(CompactionCleanupStatistics::default, |cleanup| {
                CompactionCleanupStatistics {
                    retained_inode_bytes: cleanup.bytes,
                    recovery_path: Some(cleanup.path.clone()),
                    error: cleanup.error.clone(),
                }
            })
    }
    /// Open the published flat live map (or import a plain flat resource snapshot).
    /// Retain the returned editor across updates; opening fully authenticates the view.
    pub fn live_map(&mut self) -> Result<super::resources::LiveMap> {
        if self.root().is_some() {
            let snapshot = self
                .reader()
                .snapshot()
                .ok_or_else(|| Error::Corrupt("published snapshot missing".into()))?;
            super::resources::LiveMap::open(self, snapshot)
        } else {
            super::resources::LiveMap::new(self)
        }
    }
    /// The current publication.
    pub fn root(&self) -> Option<Publication> {
        self.reader.publication
    }
    /// The structure of the file at the current publication.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }
    /// Length of the file, with objects that are not published yet.
    pub fn file_len(&self) -> u64 {
        self.end
    }
    /// Memory for decoded objects. Readers of this store share it.
    pub fn set_decoded_cache_budget(&self, bytes: usize) {
        self.cache.lock().unwrap().set_budget(bytes);
    }
    /// Keep decoded copies of up to `bytes` of the payload objects this writer
    /// appended most recently, for a writer that reads its new objects back.
    /// Such a read then needs no shared cache, file I/O, decompression or hash
    /// check. Payloads over 64 KiB are not copied. Zero, the default, keeps
    /// none; the budget evicts the oldest copies, and a new file, a reused
    /// frame and [`Self::discard_disposable_caches`] clear them.
    pub fn set_appended_payload_budget(&mut self, bytes: usize) {
        self.fresh.set_budget(bytes);
    }
    /// How this writer's reads were served, and its appended-payload copies.
    pub fn writer_read_statistics(&self) -> WriterReadStatistics {
        self.fresh.statistics()
    }
    /// Bound the resident append-ID index independently of decoded objects.
    /// The default is 8 MiB. Lowering this budget spills an oversized table;
    /// lookups and deduplication remain exact after the spill. A failed spill
    /// preserves the current table and its prior memory limit.
    pub fn set_append_index_memory_budget(&mut self, bytes: usize) -> Result<()> {
        self.recent.0.set_resident_memory_budget(bytes)
    }
    /// Conservative resident allocation charge for the append-ID index.
    pub fn append_index_memory_bytes(&self) -> usize {
        self.recent.0.resident_memory_bytes()
    }
    /// Release optional decoded/authentication entries and the disposable
    /// append-ID table. No published bytes are read or rewritten, and a later
    /// put may append a duplicate rather than scan historical frames.
    pub fn discard_disposable_caches(&mut self) {
        self.cache.lock().unwrap().clear();
        self.fresh.clear();
        self.authentication = AuthenticationFrames::default();
        self.rewrite_edges = Vec::new();
        let budget = self.recent.0.budget.clone();
        let resident = self.recent.0.resident_limit();
        self.recent = DiskRefs::with_budget(resident, budget);
    }
    /// What the cache of decoded objects holds.
    pub fn cache_usage(&self) -> CacheUsage {
        self.cache.lock().unwrap().usage()
    }
    /// File reads so far.
    pub fn physical_statistics(&self) -> PhysicalReadStatistics {
        self.io.snapshot()
    }
    /// Publications and their flushes so far.
    pub fn publication_statistics(&self) -> PublicationStatistics {
        *self.io.publications.lock().unwrap()
    }
    /// Bytes that were written after the current publication.
    pub fn unpublished_append_bytes(&self) -> u64 {
        self.end.saturating_sub(self.reader.committed_end())
    }
    /// Make the next publication fail at one point, for tests of an
    /// application's recovery.
    pub fn inject_publication_fault_once(&mut self, fault: PublicationFault) {
        self.publication_fault = Some(fault);
    }
    /// Select bounded immutable roots to co-locate with the next publication.
    /// Publication rewrites only physical locators and preserves every ID.
    pub fn set_control_roots(&mut self, roots: &[ObjectRef]) -> Result<()> {
        if roots.len() > 128 {
            return Err(Error::Limit("control root count"));
        }
        self.control_roots = roots.to_vec();
        Ok(())
    }
    /// Longest file that writes may produce.
    pub fn set_file_byte_limit(&mut self, max_bytes: u64) -> Result<()> {
        if self.end > max_bytes {
            return Err(Error::Limit("native file bytes"));
        }
        self.max_file_bytes = max_bytes;
        Ok(())
    }
    /// Temporary disk space in use.
    pub fn temporary_bytes(&self) -> Result<u64> {
        Ok(self.recent.0.budget.used())
    }
    /// Temporary disk space and its reads and writes.
    pub fn temporary_statistics(&self) -> TemporaryIoStatistics {
        self.recent.0.budget.statistics()
    }
    /// Temporary disk space that this store may use.
    pub fn set_temporary_disk_budget(&mut self, max_bytes: u64) -> Result<()> {
        self.recent.0.budget.set_limit(max_bytes)
    }
    /// Bound an unpublished staging container's file, disposable index, and
    /// sealing workspace together. Successful publication releases these
    /// temporary reservations because the installed archive becomes durable
    /// output. The limit cannot be configured on an already published store.
    pub fn set_total_temporary_disk_budget(&mut self, max_bytes: u64) -> Result<()> {
        if self.root().is_some() || self.compaction_target {
            return Err(Error::Unsupported(
                "total temporary quota requires unpublished staging".into(),
            ));
        }
        if let Some(budget) = &self.staging_temporary_budget {
            return budget.set_limit(max_bytes);
        }
        let budget = temporary::Budget::new(max_bytes);
        let extent = budget.reserve(self.end)?;
        self.recent.0.budget.attach_aggregate(budget.clone())?;
        self.temporary_extent = Some(extent);
        self.staging_temporary_budget = Some(budget);
        Ok(())
    }
    /// Current and peak staging extent plus scratch reservations. Historical
    /// peaks remain available after successful publication releases them.
    pub fn total_temporary_statistics(&self) -> TemporaryIoStatistics {
        self.staging_temporary_budget.as_ref().map_or_else(
            TemporaryIoStatistics::default,
            temporary::Budget::statistics,
        )
    }
    /// Where this writer stored an object, if it remembers.
    pub fn appended_reference(&self, hash: ObjectHash) -> Result<Option<ObjectRef>> {
        self.recent.get(hash)
    }
    /// Check every stored object that the publication reaches, within the
    /// default limits.
    pub fn validate(&self) -> Result<ValidationReport> {
        self.validate_with_limits(&resources::Limits::default())
    }
    /// Check every stored object that the publication reaches. Core
    /// relationships need `ArchiveReader::verify_commit` as well.
    pub fn validate_with_limits(&self, limits: &resources::Limits) -> Result<ValidationReport> {
        flush_append(&self.file, &self.append_buffer)?;
        #[cfg(unix)]
        let _gate = if self.reader.header.policy == wire::LocatorPolicy::Live {
            Some(self.domain()?.gate(false)?)
        } else {
            None
        };
        let _cache = ValidationCacheGuard::new(self.cache.clone(), limits)?;
        let file = self.file.lock().unwrap().try_clone()?;
        validate_physical_closure(&file, &self.reader, &self.io, limits)
    }
    #[cfg(unix)]
    fn domain(&self) -> Result<Arc<leases::Domain>> {
        if let Some(domain) = self.domain.get() {
            return Ok(domain.clone());
        }
        let entered = leases::Domain::enter(&self.file.lock().unwrap())?;
        Ok(self.domain.get_or_init(|| entered).clone())
    }
    /// The domain that readers of this store register in, if they have to.
    #[cfg(unix)]
    fn live_domain(&self) -> Result<Option<Arc<leases::Domain>>> {
        (self.reader.header.policy == wire::LocatorPolicy::Live)
            .then(|| self.domain())
            .transpose()
    }
    /// A reader that keeps the current publication, whatever is written later.
    pub fn pin(&self) -> Result<NativeReader> {
        flush_append(&self.file, &self.append_buffer)?;
        let file = if let Some(pending) = &self.pending {
            options(false).open(pending)?
        } else {
            options(false).open(&self.path)?
        };
        if same_file::Handle::from_file(file.try_clone()?)?
            != same_file::Handle::from_file(self.file.lock().unwrap().try_clone()?)?
        {
            return Err(corrupt("path changed while pinning"));
        }
        NativeReader::from_pinned(
            #[cfg(unix)]
            self.live_domain()?,
            file,
            self.reader.clone(),
            self.cache.clone(),
            self.file_identity,
            self.generation.clone(),
            self.io.clone(),
        )
    }
    /// Publish a snapshot, and pin it in the same step.
    pub fn publish_pinned(&mut self, snapshot: ObjectRef) -> Result<(Publication, NativeReader)> {
        let mut pin = self.pin()?;
        let p = self.publish(snapshot)?;
        pin.reader = self.reader.clone();
        #[cfg(unix)]
        if let Some(lease) = &mut pin.lease {
            lease.refresh(&pin.reader)?;
        }
        Ok((p, pin))
    }
    /// Publish a commit, and pin it in the same step.
    pub fn publish_commit_pinned(
        &mut self,
        commit: ObjectRef,
    ) -> Result<(Publication, NativeReader)> {
        let mut pin = self.pin()?;
        let p = self.publish_commit(commit)?;
        pin.reader = self.reader.clone();
        #[cfg(unix)]
        if let Some(lease) = &mut pin.lease {
            lease.refresh(&pin.reader)?;
        }
        Ok((p, pin))
    }
    /// Publish a snapshot durably. After a failure, open the store again.
    pub fn publish(&mut self, snapshot: ObjectRef) -> Result<Publication> {
        let result = self.publish_snapshot_inner(snapshot);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn publish_snapshot_inner(&mut self, snapshot: ObjectRef) -> Result<Publication> {
        let object = self.get(snapshot)?;
        if object.kind != 2 || object.version != 1 {
            return Err(corrupt("publication requires kind-2 snapshot"));
        }
        validate_core_edges(&object, |child| self.get_verified_shared(child))?;
        let commit = self.put(
            1,
            1,
            &cbor::encode(&cbor::Value::Array(vec![
                cbor::Value::Uint(0),
                cbor::Value::Null,
                cbor::Value::Null,
            ])),
            &[snapshot],
        )?;
        self.publish_commit(commit)
    }
    /// Publish a commit that is stored already, durably.
    pub fn publish_commit(&mut self, commit: ObjectRef) -> Result<Publication> {
        let result = self.publish_commit_inner(commit);
        if result.is_ok() {
            self.reused_unpublished = false;
            *self
                .staging_destination_checked
                .get_mut()
                .map_err(|_| Error::Poisoned)? = false;
        }
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn publish_commit_inner(&mut self, commit: ObjectRef) -> Result<Publication> {
        #[cfg(unix)]
        {
            self.free_frames = None;
        }
        self.check_writable()?;
        self.verify_current_path()?;
        // Validate the selected control graph before staging, writes or barriers.
        let selected = self.get_verified_shared(commit)?;
        if selected.kind != 1 {
            return Err(corrupt("publication requires kind-1 commit"));
        }
        validate_core_edges(&selected, |child| self.get_verified_shared(child))?;
        let selected_body = cbor::decode(&selected.bytes)?;
        let fields = schema::array(&selected_body, 3)?;
        let snapshot = selected.children[schema::uint(&fields[0])? as usize];
        let selected_snapshot = self.get_verified_shared(snapshot)?;
        validate_core_edges(&selected_snapshot, |child| self.get_verified_shared(child))?;
        let commit = if self.reader.header.policy == wire::LocatorPolicy::Sealed {
            self.pack_sealed_staging(commit)?
        } else {
            commit
        };
        let mut object = self.get(commit)?;
        if object.kind != 1 || object.version != 1 {
            return Err(corrupt("publication requires kind-1 commit"));
        }
        validate_core_object(&object)?;
        if self.root().is_some_and(|p| p.root.hash == commit.hash) {
            return Ok(self.root().unwrap());
        }
        let cbor::Value::Array(fields) = cbor::decode(&object.bytes)? else {
            return Err(corrupt("commit body"));
        };
        let Some(cbor::Value::Uint(index)) = fields.first() else {
            return Err(corrupt("commit snapshot index"));
        };
        let snapshot_index = usize::try_from(*index).map_err(|_| Error::Limit("snapshot index"))?;
        let mut snapshot = self.get(
            *object
                .children
                .get(snapshot_index)
                .ok_or_else(|| corrupt("snapshot child index"))?,
        )?;
        if snapshot.kind != 2 || snapshot.version != 1 {
            return Err(corrupt("snapshot child kind"));
        }
        validate_core_object(&snapshot)?;
        if self.reader.header.policy == wire::LocatorPolicy::Sealed
            && fields.get(2) != Some(&cbor::Value::Null)
        {
            return Err(corrupt("sealed commit has local authority"));
        }
        if object.canonical_len() > 16 * 1024 || snapshot.canonical_len() > 16 * 1024 {
            return Err(Error::Limit("control root bytes"));
        }
        let control_begin = self.end;
        let mut pending = BTreeMap::new();
        for reference in self.control_roots.clone() {
            let value = self.get(reference)?;
            if matches!(value.kind, 1 | 2) {
                continue;
            }
            if value.canonical_len() > 16384 {
                return Err(Error::Limit("control root canonical bytes"));
            }
            pending.entry(reference.hash).or_insert(value);
        }
        let mut remapped = BTreeMap::<ObjectHash, ObjectRef>::new();
        while !pending.is_empty() {
            let ready = pending
                .iter()
                .find(|(_, value)| {
                    value
                        .children
                        .iter()
                        .all(|child| !pending.contains_key(&child.hash))
                })
                .map(|(hash, _)| *hash)
                .ok_or_else(|| corrupt("control root dependency cycle"))?;
            let mut value = pending.remove(&ready).unwrap();
            for child in &mut value.children {
                if let Some(replacement) = remapped.get(&child.hash) {
                    *child = *replacement;
                }
            }
            let reference = self.append_object(value)?;
            remapped.insert(ready, reference);
            if self.end - control_begin > 65536 - 160 {
                return Err(Error::Limit("control region bytes"));
            }
        }
        for child in &mut snapshot.children {
            if let Some(replacement) = remapped.get(&child.hash) {
                *child = *replacement;
            }
        }
        for child in &mut object.children {
            if let Some(replacement) = remapped.get(&child.hash) {
                *child = *replacement;
            }
        }
        let generation = self
            .root()
            .map_or(Some(1), |p| p.generation.checked_add(1))
            .ok_or(Error::Limit("publication generation"))?;
        let in_control = commit
            .address
            .offset
            .checked_add(commit.address.length as u64)
            == Some(self.end)
            && object.children[snapshot_index].address.offset
                >= self.end.saturating_sub(65536 - 160);
        let commit = if in_control {
            commit
        } else {
            let snapshot = self.append_object(snapshot)?;
            object.children[snapshot_index] = snapshot;
            self.append_object(object)?
        };
        let trailer_offset = self.end;
        let committed_end = self
            .end
            .checked_add(160)
            .ok_or(Error::Limit("publication extent"))?;
        if committed_end > self.max_file_bytes {
            return Err(Error::Limit("native file bytes"));
        }
        if !self.control_roots.is_empty() && committed_end - control_begin > 65536 {
            return Err(Error::Limit("control region bytes"));
        }
        let trailer = wire::Trailer {
            preamble_digest: self.reader.header.digest(),
            generation,
            committed_end,
            commit,
        };
        // Objects may have been staged for many functions since the initial
        // destination check. A replacement/removal cannot acquire this commit.
        self.verify_current_path()?;
        self.reserve_temporary_extent(committed_end)?;
        flush_append(&self.file, &self.append_buffer)?;
        append_at(
            self.file.get_mut().unwrap(),
            &trailer.encode(),
            trailer_offset,
            &mut self.append_buffer.get_mut().unwrap().extent,
        )
        .inspect_err(|_| self.poisoned = true)?;
        self.end = committed_end;
        self.io.publications.lock().unwrap().appended_bytes += 160;
        self.poisoned = true;
        {
            let mut m = self.io.publications.lock().unwrap();
            m.attempts += 1;
            if self.compaction_target {
                m.compaction_attempts += 1;
            }
        }
        let fault = self.publication_fault.take();
        if fault == Some(PublicationFault::ChunksBarrier) {
            return Err(injected_failure());
        }
        self.barrier(false)?;
        if self.reader.header.policy == wire::LocatorPolicy::Live {
            let slot = wire::Slot {
                preamble_digest: self.reader.header.digest(),
                generation,
                trailer_offset,
                trailer_digest: trailer.digest(),
            }
            .encode();
            if let Some(PublicationFault::SlotWrite { bytes }) = fault {
                self.write_publication_slot(&slot[..bytes.min(slot.len())], generation)?;
                return Err(injected_failure());
            }
            self.write_publication_slot(&slot, generation)?;
            if fault == Some(PublicationFault::SlotSync) {
                return Err(injected_failure());
            }
            self.barrier(true)?;
        }
        if let Some(pending) = &self.pending {
            publish_link(pending, &self.path)?;
            verify_file_path(self.file.get_mut().unwrap(), &self.path)?;
            self.pending.take();
        }
        self.verify_current_path()?;
        let publication = Publication {
            generation,
            root: commit,
            committed_end,
        };
        self.reader = Reader::from_parts(
            self.reader.header,
            Some(publication),
            trailer_offset,
            Vec::new(),
        );
        self.reader.admit_control(&FileSource {
            file: self.file.get_mut().unwrap(),
            io: &self.io,
        })?;
        self.generation
            .unpublished
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.poisoned = false;
        {
            let mut m = self.io.publications.lock().unwrap();
            m.completed += 1;
            if self.compaction_target {
                m.compaction_completed += 1;
            }
        }
        if self.staging_temporary_budget.is_some() {
            self.temporary_extent = None;
            self.recent.0.budget.detach_aggregate();
        }
        Ok(publication)
    }
    fn pack_sealed_staging(&mut self, commit: ObjectRef) -> Result<ObjectRef> {
        flush_append(&self.file, &self.append_buffer)?;
        if self.staging_temporary_budget.is_none() {
            self.set_total_temporary_disk_budget(temporary::MAX_DISK)?;
        }
        let aggregate = self.staging_temporary_budget.as_ref().unwrap().clone();
        // Declared before the source reader, so its inode stays charged until
        // that reader closes on every success/error path, including unlink.
        let _source_extent;
        let object = self.get(commit)?;
        let cbor::Value::Array(fields) = cbor::decode(&object.bytes)? else {
            return Err(corrupt("commit body"));
        };
        let Some(cbor::Value::Uint(snapshot_index)) = fields.first() else {
            return Err(corrupt("snapshot index"));
        };
        let snapshot_index =
            usize::try_from(*snapshot_index).map_err(|_| Error::Limit("snapshot index"))?;
        if fields.get(2) != Some(&cbor::Value::Null) {
            return Err(corrupt("sealed local authority"));
        }
        let source_file = options(false).open(
            self.pending
                .as_ref()
                .ok_or_else(|| corrupt("sealed staging ownership"))?,
        )?;
        let source = NativeReader::from_pinned(
            #[cfg(unix)]
            None,
            source_file,
            Reader::from_parts(self.reader.header, None, self.end, Vec::new()),
            self.cache.clone(),
            self.file_identity,
            self.generation.clone(),
            self.io.clone(),
        )?;
        let temporary = tempfile::Builder::new()
            .prefix(".sac1-seal-")
            .tempfile_in(self.path.parent().unwrap())?;
        let (mut file, pending) = temporary.into_parts();
        let replacement_extent = aggregate.reserve(128)?;
        #[cfg(unix)]
        platform::random_reads(&file);
        file.write_all(&self.reader.header.encode())?;
        #[cfg(unix)]
        let data_lock = {
            let domain = leases::Domain::enter(&file)?;
            let lock = Arc::new(domain.writer()?);
            self.domain = domain.into();
            lock
        };
        #[cfg(not(unix))]
        let data_lock = Arc::new(FileLock::data(file.try_clone()?)?);
        _source_extent = self.temporary_extent.replace(replacement_extent);
        self.file = Mutex::new(file);
        self.data_lock = Some(data_lock);
        self.append_buffer.get_mut().unwrap().extent = AppendExtent::default();
        self.node = std::sync::OnceLock::new();
        self.pending = Some(pending);
        self.end = 128;
        let index_budget = self.recent.0.budget.clone();
        let resident = self.recent.0.resident_limit();
        self.recent = DiskRefs::with_budget(resident, index_budget);
        self.file_identity = next_file_identity();
        self.fresh.clear();
        self.generation = Arc::new(FileGeneration::default());
        // Defer requested bootstrap roots and their ancestors until all other
        // dependencies have been emitted. This produces one physical copy per
        // canonical ID while retaining child-before-parent order and locality.
        let mut controls = self
            .control_roots
            .iter()
            .map(|r| r.hash)
            .collect::<BTreeSet<_>>();
        controls.insert(commit.hash);
        controls.insert(object.children[snapshot_index].hash);
        validate_closure_tracked(&source, Some(commit), &|| false, Some(aggregate.clone()))?;
        let workspace = temporary::Budget::child(temporary::MAX_DISK, aggregate);
        let mut copied =
            DiskRefs::with_budget(temporary::GraphTable::RESIDENT_ENTRIES, workspace.clone());
        let mut planned = temporary::GraphTable::with_budget(
            temporary::GraphTable::RESIDENT_ENTRIES,
            workspace.clone(),
        );
        let mut pending_controls = BTreeMap::<ObjectHash, CanonicalObject>::new();
        let mut stack = DiskStack::with_budget(256, workspace)?;
        stack.push(commit, false)?;
        while let Some((reference, expanded)) = stack.pop()? {
            if copied.get(reference.hash)?.is_some()
                || pending_controls.contains_key(&reference.hash)
            {
                continue;
            }
            let mut value = source.get(reference)?;
            if expanded {
                let mut deferred = controls.contains(&reference.hash);
                for child in &value.children {
                    if copied.get(child.hash)?.is_none() {
                        deferred = true;
                    }
                }
                if deferred {
                    if value.canonical_len() > 16384 {
                        return Err(Error::Limit("sealed control root bytes"));
                    }
                    pending_controls.insert(reference.hash, value);
                    if pending_controls.len() > 130 {
                        return Err(Error::Limit("sealed control root count"));
                    }
                } else {
                    for child in &mut value.children {
                        *child = copied
                            .get(child.hash)?
                            .ok_or_else(|| corrupt("sealed copy missing dependency"))?;
                    }
                    let saved =
                        self.put(value.kind, value.version, &value.bytes, &value.children)?;
                    if saved.hash != reference.hash {
                        return Err(corrupt("sealed copy identity"));
                    }
                    copied.insert_cancellable(saved, &|| false)?;
                }
            } else {
                if planned.get(&reference.hash.0)?.is_some() {
                    continue;
                }
                planned.insert_cancellable(&reference.hash.0, &[], &|| false)?;
                stack.push(reference, true)?;
                for child in value.children.iter().rev() {
                    stack.push(*child, false)?;
                }
            }
        }
        let control_begin = self.end;
        while !pending_controls.is_empty() {
            let ready = pending_controls
                .iter()
                .find(|(_, value)| {
                    value
                        .children
                        .iter()
                        .all(|child| !pending_controls.contains_key(&child.hash))
                })
                .map(|(hash, _)| *hash)
                .ok_or_else(|| corrupt("sealed control dependency cycle"))?;
            let mut value = pending_controls.remove(&ready).unwrap();
            for child in &mut value.children {
                *child = copied
                    .get(child.hash)?
                    .ok_or_else(|| corrupt("sealed control missing dependency"))?;
            }
            let saved = self.put(value.kind, value.version, &value.bytes, &value.children)?;
            if saved.hash != ready {
                return Err(corrupt("sealed control copy identity"));
            }
            copied.insert_cancellable(saved, &|| false)?;
            if self.end - control_begin + 160 > 65536 {
                return Err(Error::Limit("sealed control region bytes"));
            }
        }
        for root in &self.control_roots {
            if copied.get(root.hash)?.is_none() {
                return Err(corrupt("sealed control root is not retained"));
            }
        }
        self.control_roots.clear();
        copied
            .get(commit.hash)?
            .ok_or_else(|| corrupt("sealed commit copy missing"))
    }

    fn check_writable(&self) -> Result<()> {
        if !self.writable
            || self.reader.header.policy == wire::LocatorPolicy::Sealed && self.root().is_some()
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        if self.poisoned || self.append_buffer.lock().unwrap().failed {
            return Err(Error::Poisoned);
        }
        Ok(())
    }
    fn write_publication_slot(&mut self, bytes: &[u8], generation: u64) -> Result<()> {
        let mut metrics = self.io.publications.lock().unwrap();
        metrics.slot_writes += 1;
        metrics.slot_write_bytes += bytes.len() as u64;
        drop(metrics);
        write_at(self.file.get_mut().unwrap(), bytes, slot_offset(generation))
    }
    fn barrier(&self, slot: bool) -> Result<()> {
        flush_append(&self.file, &self.append_buffer)?;
        let start = Instant::now();
        let result = durable(&self.file.lock().unwrap());
        let ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let mut m = self.io.publications.lock().unwrap();
        if slot {
            m.slot_syncs += 1;
            if self.compaction_target {
                m.compaction_slot_sync_total_ns =
                    m.compaction_slot_sync_total_ns.saturating_add(ns);
            }
            m.slot_sync_last_ns = ns;
            m.slot_sync_total_ns = m.slot_sync_total_ns.saturating_add(ns);
            m.slot_sync_max_ns = m.slot_sync_max_ns.max(ns);
        } else {
            m.chunk_barriers += 1;
            if self.compaction_target {
                m.compaction_chunk_barrier_total_ns =
                    m.compaction_chunk_barrier_total_ns.saturating_add(ns);
            }
            m.chunk_barrier_last_ns = ns;
            m.chunk_barrier_total_ns = m.chunk_barrier_total_ns.saturating_add(ns);
            m.chunk_barrier_max_ns = m.chunk_barrier_max_ns.max(ns);
        }
        result
    }
    fn reserve_temporary_extent(&mut self, next: u64) -> Result<()> {
        if let Some(reservation) = &mut self.temporary_extent {
            reservation.grow_to(next)?;
        }
        Ok(())
    }
    fn append_object(&mut self, object: CanonicalObject) -> Result<ObjectRef> {
        let hash = self.encoder.prepare_hash(
            object.kind,
            object.version,
            &object.bytes,
            &object.children,
            self.compression_level,
        );
        self.append_encoded(object.into(), hash, None, StoredPayload::Encode, true)
    }
    /// `prepared` is the frame of `object` at this store's compression level.
    /// `stored` carries an authenticated or pre-encoded payload choice.
    fn append_encoded(
        &mut self,
        object: AppendObject<'_>,
        hash: ObjectHash,
        prepared: Option<Vec<u8>>,
        stored: StoredPayload<'_>,
        retain_payload: bool,
    ) -> Result<ObjectRef> {
        let AppendObject {
            kind,
            version,
            bytes,
            children,
        } = object;
        let frame: &[u8] = match (&prepared, stored) {
            (Some(frame), _) => frame,
            (None, StoredPayload::Compressed(compressed)) => self
                .encoder
                .encode_stored(kind, version, &bytes, &children, hash, compressed)?,
            (None, StoredPayload::Raw) => self
                .encoder
                .encode_parts(kind, version, &bytes, &children, 0, hash)?,
            (None, StoredPayload::Encode) => self.encoder.encode_parts(
                kind,
                version,
                &bytes,
                &children,
                self.compression_level,
                hash,
            )?,
        };
        #[cfg(unix)]
        if kind == 7
            && let Some(free) = &mut self.free_frames
            && let Some(domain) = self.domain.get()
            && let Some(gate) = maintenance::reuse_gate(domain)?
            && let Some(offset) = free.take(frame.len() as u32)?
        {
            let reference = ObjectRef {
                hash,
                address: ChunkAddress {
                    offset,
                    length: frame.len() as u32,
                },
            };
            maintenance::reuse(self.file.get_mut().unwrap(), &gate, offset, frame)
                .inspect_err(|_| self.poisoned = true)?;
            self.reused_unpublished = true;
            self.file_identity = next_file_identity();
            self.cache.lock().unwrap().clear();
            self.fresh.clear();
            self.recent.insert_cancellable(reference, &|| false)?;
            return Ok(reference);
        }
        let structural = matches!(kind, 1..=4 | 6 | 8 | 9);
        // A copy of a large payload keeps its Zstandard bytes (`FreshAppends`).
        let compressed_copy = (retain_payload
            && !structural
            && frame[4] == 1
            && self
                .fresh
                .keeps_compressed(8 + children.len() * 32 + bytes.len(), bytes.len()))
        .then(|| {
            let stored = u32::from_le_bytes(frame[8..12].try_into().unwrap()) as usize;
            frame[wire::FRAME..wire::FRAME + stored].to_vec()
        });
        let reference = ObjectRef {
            hash,
            address: ChunkAddress {
                offset: self.end,
                length: u32::try_from(frame.len()).map_err(|_| Error::Limit("frame span"))?,
            },
        };
        let next = self
            .end
            .checked_add(frame.len() as u64)
            .ok_or(Error::Limit("file extent"))?;
        if next > self.max_file_bytes {
            return Err(Error::Limit("native file bytes"));
        }
        if let Some(reservation) = &mut self.temporary_extent {
            reservation.grow_to(next)?;
        }
        append_frame(&self.file, &self.append_buffer, self.end, frame)
            .inspect_err(|_| self.poisoned = true)?;
        self.end = next;
        self.io.publications.lock().unwrap().appended_bytes += frame.len() as u64;
        self.generation.unpublished.store(
            self.unpublished_append_bytes(),
            std::sync::atomic::Ordering::Relaxed,
        );
        self.recent
            .insert_cancellable(reference, &|| false)
            .inspect_err(|_| self.poisoned = true)?;
        // Directory pages and expensive generic fanouts can carry exact edges
        // across staged rewrites. The policy depends on physical cost, never a
        // product's kind IDs. Byte objects and cheap fanouts need no index row.
        let costly_fanout = children.len() >= 8
            && children
                .iter()
                .map(|child| u64::from(child.address.length))
                .sum::<u64>()
                > u64::from(reference.address.length) * 2;
        if !children.is_empty() && (matches!(kind, 3 | 4) || costly_fanout) {
            self.recent
                .record_rewrite_layout(reference, &children)
                .inspect_err(|_| self.poisoned = true)?;
        }
        let mut cache = self.cache.lock().unwrap();
        // Payload leaves feed parents through authenticated references. Extent
        // leaves, byte leaves and opaque objects need no decoded copy in the
        // shared cache until read. Retain mutable tree pages and publication
        // controls there for read-after-write locality without displacing
        // them with leaf payloads. A writer that reads its payloads back
        // keeps them apart (`set_appended_payload_budget`).
        if retain_payload && structural {
            let decoded = cache.admit_append(
                self.file_identity,
                reference,
                AppendObject {
                    kind,
                    version,
                    bytes,
                    children,
                },
            );
            if !decoded {
                cache.verify(self.file_identity, reference, (kind, version));
            }
            return Ok(reference);
        }
        cache.verify(self.file_identity, reference, (kind, version));
        drop(cache);
        if retain_payload && self.fresh.budget() != 0 {
            self.fresh.admit(
                self.file_identity,
                reference,
                CanonicalObject {
                    kind,
                    version,
                    bytes: bytes.into_owned(),
                    children: children.into_owned(),
                },
                compressed_copy,
            );
        }
        Ok(reference)
    }
    /// This writer's copy of its payload append at `reference`, if kept.
    fn fresh_object(&self, reference: ObjectRef) -> Option<&Arc<CanonicalObject>> {
        self.fresh.get(self.file_identity, reference)
    }
    /// Where this store holds an object of `source`, if it can tell without
    /// reading the object.
    pub fn rehint(&self, source: &NativeReader, reference: ObjectRef) -> Result<Option<ObjectRef>> {
        rehint_to(self, self.file_identity, self.end, source, reference)
    }
}
// A clean writer can abandon the append frames it owns when its last handle
// goes away. Readers only pin a published extent. An uncertain publication,
// externally changed extent or replaced inode must enter normal recovery.
impl Drop for NativeStore {
    fn drop(&mut self) {
        let committed = self.reader.committed_end();
        if !self.writable
            || self.poisoned
            || self.pending.is_some()
            || self.reader.header.policy != wire::LocatorPolicy::Live
            || self.end <= committed
            || self.reused_unpublished
            || self.root().is_none()
        {
            return;
        }
        let (Ok(buffer), Ok(file)) = (self.append_buffer.get_mut(), self.file.get_mut()) else {
            return;
        };
        let persisted_end = if buffer.bytes.is_empty() {
            self.end
        } else {
            buffer.offset
        };
        if !buffer.failed
            && persisted_end > committed
            && file
                .metadata()
                .is_ok_and(|metadata| metadata.len() == persisted_end)
            && verify_file_path(file, &self.path).is_ok()
        {
            // Failure leaves the last published slot authoritative on reopen.
            let _ = file.set_len(committed);
        }
    }
}

impl ObjectStore for NativeStore {
    fn get_verified_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.get_shared(r)
    }
    fn cached_object_type(&self, reference: ObjectRef) -> Result<Option<(u16, u16)>> {
        let scope = self.physical_read_scope().unwrap();
        wire::validate_address(reference.address, scope.first, scope.end)?;
        if let Some(object) = self.fresh_object(reference) {
            return Ok(Some((object.kind, object.version)));
        }
        Ok(self.cache.verified_type(self.file_identity, reference))
    }
    fn object_type(&self, reference: ObjectRef) -> Result<(u16, u16)> {
        if let Some(object_type) = self.cached_object_type(reference)? {
            return Ok(object_type);
        }
        let object = self.get_shared(reference)?;
        let object_type = (object.kind, object.version);
        self.cache
            .lock()
            .unwrap()
            .verify(self.file_identity, reference, object_type);
        Ok(object_type)
    }
    fn validate_reference(&self, reference: ObjectRef) -> Result<()> {
        let scope = self.physical_read_scope().unwrap();
        wire::validate_address(reference.address, scope.first, scope.end)?;
        if self.fresh_object(reference).is_some()
            || self
                .cache
                .verified_type(self.file_identity, reference)
                .is_some()
        {
            return Ok(());
        }
        let object = self.get_shared(reference)?;
        self.cache.lock().unwrap().verify(
            self.file_identity,
            reference,
            (object.kind, object.version),
        );
        Ok(())
    }
    fn physical_identity(&self) -> Option<u64> {
        Some(self.file_identity)
    }
    fn physical_read_scope(&self) -> Option<PhysicalReadScope> {
        Some(PhysicalReadScope {
            identity: self.file_identity,
            first: self.reader.first_record_offset(),
            end: if self.end == self.reader.committed_end() {
                self.reader.trailer_offset()
            } else {
                self.end
            },
        })
    }
    fn rehint_native(
        &self,
        source: &NativeReader,
        reference: ObjectRef,
    ) -> Result<Option<ObjectRef>> {
        self.rehint(source, reference)
    }
    fn get(&self, r: ObjectRef) -> Result<CanonicalObject> {
        self.get_shared(r).map(Arc::unwrap_or_clone)
    }
    fn get_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.shared_keeping(r, false).map(|read| read.0)
    }
    fn verified_object(&self, reference: ObjectRef) -> Result<VerifiedObject> {
        let (object, compressed) = self.shared_keeping(reference, true)?;
        Ok(VerifiedObject {
            hash: reference.hash,
            object,
            compressed,
            prepared: None,
        })
    }
    fn visit_verified_encoded(
        &self,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(VerifiedObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        let end = self.physical_read_scope().unwrap().end;
        let first = self.reader.first_record_offset();
        wire::validate_address(reference.address, first, end)?;
        if let Some((object, compressed)) = self.fresh.get_encoded(self.file_identity, reference) {
            self.fresh.note_copy_hit();
            let encoded = compressed.as_deref().map(|bytes| super::EncodedPayload {
                codec: 1,
                bytes: bytes.as_slice(),
            });
            return visitor(VerifiedObjectView {
                hash: reference.hash,
                object: ObjectView::from(object.as_ref()),
                encoded,
            });
        }
        let disk_end = self.readable_frame_end(reference, end)?;
        let length = reference.address.length as usize;
        let mut read = self.cache.lock().unwrap().take_borrowed();
        let result = (|| {
            read.frame.resize(length, 0);
            {
                let file = self.file.lock().unwrap();
                counted_read_at(
                    &file,
                    &mut read.frame,
                    reference.address.offset,
                    &self.io,
                    ReadClass::Object,
                )?;
            }
            let frame = read
                .decoder
                .decode(reference, &read.frame, first, disk_end)?;
            read.children.clear();
            read.children
                .extend((0..frame.child_count()).map(|index| frame.child(index).unwrap()));
            let enc_len = u32::from_le_bytes(read.frame[8..12].try_into().unwrap()) as usize;
            visitor(VerifiedObjectView {
                hash: reference.hash,
                object: ObjectView {
                    kind: frame.kind,
                    version: frame.version,
                    bytes: frame.body,
                    children: &read.children,
                },
                encoded: Some(super::EncodedPayload {
                    codec: read.frame[4],
                    bytes: &read.frame[wire::FRAME..wire::FRAME + enc_len],
                }),
            })
        })();
        self.cache.lock().unwrap().return_borrowed(read);
        result
    }
    fn put(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.put_checked_edges(
            kind,
            version,
            bytes,
            children,
            None,
            (0, 0),
            None,
            StoredPayload::Encode,
            true,
        )
    }
    fn prepare_width(&self) -> usize {
        self.encode_threads
    }
    fn prepare(
        &self,
        kind: u16,
        version: u16,
        bodies: &[&[u8]],
    ) -> Result<Option<Vec<PreparedObject>>> {
        let threads = self.encode_threads.min(bodies.len());
        if threads < 2 {
            return Ok(None);
        }
        self.check_writable()?;
        let level = self.compression_level;
        let recent = &self.recent;
        let next = std::sync::atomic::AtomicUsize::new(0);
        let encode = || -> Result<Vec<(usize, PreparedObject)>> {
            let mut encoder = wire::FrameEncoder::default();
            let mut encoded = Vec::new();
            loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(body) = bodies.get(index) else {
                    return Ok(encoded);
                };
                check_input(body, &[])?;
                let hash = encoder.prepare_hash(kind, version, body, &[], level);
                let object = CanonicalObject {
                    kind,
                    version,
                    bytes: body.to_vec(),
                    children: Vec::new(),
                };
                // A duplicate in the writer's append index will normally be
                // reused by put_prepared. It still checks the destination
                // there, and can encode if the index or writer changed.
                let frame = if recent.get(hash)?.is_some() {
                    None
                } else {
                    Some(encoder.encode_hashed(&object, level, hash)?.to_vec())
                };
                encoded.push((
                    index,
                    PreparedObject {
                        object,
                        hash,
                        frame,
                        level,
                    },
                ));
            }
        };
        let groups = std::thread::scope(|scope| {
            let workers: Vec<_> = (1..threads).map(|_| scope.spawn(encode)).collect();
            let mut groups = vec![encode()];
            for worker in workers {
                groups.push(
                    worker
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                );
            }
            groups
        });
        let mut prepared: Vec<Option<PreparedObject>> = bodies.iter().map(|_| None).collect();
        for group in groups {
            for (index, object) in group? {
                prepared[index] = Some(object);
            }
        }
        prepared
            .into_iter()
            .map(|object| object.ok_or_else(|| corrupt("prepared object missing")))
            .collect::<Result<Vec<_>>>()
            .map(Some)
    }
    fn put_prepared(&mut self, prepared: PreparedObject) -> Result<ObjectRef> {
        let PreparedObject {
            object,
            hash,
            frame,
            level,
        } = prepared;
        if level != self.compression_level || !object.children.is_empty() {
            return self.put(object.kind, object.version, &object.bytes, &object.children);
        }
        // The checks of `put` for an object that has no children.
        self.check_writable()?;
        self.begin_staging()?;
        if let Some(reference) = self
            .root()
            .map(|p| p.root)
            .filter(|r| r.hash == hash)
            .or_else(|| self.reader.snapshot().filter(|r| r.hash == hash))
        {
            self.admit_duplicate(reference)?;
            return Ok(reference);
        }
        if let Some(reference) = self.recent.get(hash)? {
            self.admit_duplicate(reference)?;
            return Ok(reference);
        }
        if let Some(reference) =
            self.reuse_read_leaf(object.kind, object.version, object.bytes.len(), hash)
        {
            return Ok(reference);
        }
        self.append_encoded(object.into(), hash, frame, StoredPayload::Encode, true)
    }
    fn prepare_verified(&self, objects: &mut [VerifiedObject]) -> Result<()> {
        let level = self.compression_level;
        if level == 0 || self.encode_threads < 2 || objects.len() < 2 {
            return Ok(());
        }
        if self.check_writable().is_err() {
            return Ok(());
        }
        let root_hash = self.root().map(|p| p.root.hash);
        let snapshot_hash = self.reader.snapshot().map(|r| r.hash);
        let mut work = Vec::new();
        for (index, source) in objects.iter().enumerate() {
            if source.compressed.is_some()
                || matches!(
                    source.prepared,
                    Some(
                        PreparedVerified::Compressed { level: l, .. }
                            | PreparedVerified::Raw { level: l }
                    ) if l == level
                )
            {
                continue;
            }
            let object = source.object();
            if matches!(object.kind, 1 | 2) {
                continue;
            }
            if check_input(&object.bytes, &object.children).is_err() {
                continue;
            }
            let hash = source.hash();
            if root_hash == Some(hash)
                || snapshot_hash == Some(hash)
                || self.recent.get(hash)?.is_some()
            {
                continue;
            }
            work.push(index);
        }
        let threads = self.encode_threads.min(work.len());
        if threads < 2 {
            return Ok(());
        }
        let objects_ref: &[VerifiedObject] = objects;
        let work_ref: &[usize] = &work;
        let next = std::sync::atomic::AtomicUsize::new(0);
        let encode = || -> Vec<(usize, PreparedVerified)> {
            let mut encoder = wire::FrameEncoder::default();
            let mut encoded = Vec::new();
            loop {
                let slot = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&index) = work_ref.get(slot) else {
                    return encoded;
                };
                let object = objects_ref[index].object();
                match encoder.compress_canonical_parts(
                    object.kind,
                    object.version,
                    &object.bytes,
                    &object.children,
                    level,
                ) {
                    Ok(Some(bytes)) => {
                        encoded.push((index, PreparedVerified::Compressed { level, bytes }));
                    }
                    Ok(None) => {
                        encoded.push((index, PreparedVerified::Raw { level }));
                    }
                    Err(_) => {
                        // Leave `prepared` unset so sequential `put_verified`
                        // reports the exact error in caller order.
                    }
                }
            }
        };
        let groups = std::thread::scope(|scope| {
            let workers: Vec<_> = (1..threads).map(|_| scope.spawn(encode)).collect();
            let mut groups = vec![encode()];
            for worker in workers {
                groups.push(
                    worker
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                );
            }
            groups
        });
        for group in groups {
            for (index, prepared) in group {
                objects[index].prepared = Some(prepared);
            }
        }
        Ok(())
    }
    fn put_unretained(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.put_checked_edges(
            kind,
            version,
            bytes,
            children,
            None,
            (0, 0),
            None,
            StoredPayload::Encode,
            false,
        )
    }
    fn put_verified(
        &mut self,
        source: &VerifiedObject,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        source.validate_children(children)?;
        let object = source.object();
        let stored = if let Some(compressed) = source.compressed.as_ref() {
            StoredPayload::Compressed(compressed.as_slice())
        } else {
            match source.prepared.as_ref() {
                Some(PreparedVerified::Compressed { level, bytes })
                    if *level == self.compression_level =>
                {
                    StoredPayload::Compressed(bytes.as_slice())
                }
                Some(PreparedVerified::Raw { level }) if *level == self.compression_level => {
                    StoredPayload::Raw
                }
                _ => StoredPayload::Encode,
            }
        };
        self.put_checked_edges(
            object.kind,
            object.version,
            &object.bytes,
            children,
            None,
            (0, 0),
            Some(source.hash()),
            stored,
            true,
        )
    }
    fn put_verified_view(
        &mut self,
        source: &VerifiedObjectView<'_>,
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        source.validate_children(children)?;
        let object = source.object();
        self.put_checked_edges(
            object.kind,
            object.version,
            object.bytes,
            children,
            None,
            (0, 0),
            Some(source.hash()),
            StoredPayload::Encode,
            true,
        )
    }
    fn rewrite_source(&self, parent: ObjectRef) -> Result<Option<RewriteSource>> {
        self.check_writable()?;
        self.begin_staging()?;
        let committed_end = self.reader.committed_end();
        let readable_end = self.physical_read_scope().unwrap().end;
        wire::validate_address(
            parent.address,
            self.reader.first_record_offset(),
            readable_end,
        )?;
        let parent_end = parent.address.offset + u64::from(parent.address.length);
        let staged_layout = if parent_end > self.reader.trailer_offset() {
            // A canonical hash authenticates child IDs, not their physical
            // locators. Only exact append provenance can authorize a staged
            // source; losing this disposable entry falls back to strict put.
            if parent.address.offset < committed_end
                || self.recent.get(parent.hash)? != Some(parent)
            {
                return Ok(None);
            }
            let Some((layout, child_bytes)) = self.recent.rewrite_layout(parent)? else {
                return Ok(None);
            };
            // A source fetch plus fresh layout authentication must cost less
            // than checking its edges normally. Tiny/shared extents retain the
            // ordinary strict path without even fetching the prior parent.
            if child_bytes <= u64::from(parent.address.length) * 2 {
                return Ok(None);
            }
            Some(layout)
        } else {
            None
        };
        let object = self.get_verified_shared(parent)?;
        if staged_layout.is_some_and(|layout| layout != spill::rewrite_layout(&object.children)) {
            return Err(corrupt("staged rewrite source layout changed"));
        }
        Ok(Some(RewriteSource {
            parent,
            object,
            identity: self.file_identity,
            committed_end,
            readable_end,
            staged_layout,
        }))
    }
    fn rewrite(
        &mut self,
        source: &RewriteSource,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
    ) -> Result<ObjectRef> {
        self.check_writable()?;
        self.begin_staging()?;
        let current_end = self.physical_read_scope().unwrap().end;
        if source.identity != self.file_identity
            || source.committed_end > self.reader.committed_end()
            || source.readable_end > current_end
        {
            return Err(corrupt(
                "rewrite source is not the current writer incarnation",
            ));
        }
        wire::validate_address(
            source.parent.address,
            self.reader.first_record_offset(),
            source.readable_end,
        )?;
        // Most persistent-tree page rewrites preserve nearly all child edges in
        // identical prefix/suffix positions. Match those in O(N) without sorting
        // the full child list; sort only the narrow remaining middle slice.
        let old_children = source.object.children.as_slice();
        let common_prefix = children
            .iter()
            .zip(old_children.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let max_suffix = (children.len() - common_prefix).min(old_children.len() - common_prefix);
        let common_suffix = children[children.len() - max_suffix..]
            .iter()
            .rev()
            .zip(old_children[old_children.len() - max_suffix..].iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let dirty_new_end = children.len() - common_suffix;
        let dirty_old_end = old_children.len() - common_suffix;
        self.rewrite_edges.clear();
        if common_prefix < dirty_new_end && common_prefix < dirty_old_end {
            self.rewrite_edges
                .extend_from_slice(&old_children[common_prefix..dirty_old_end]);
            self.rewrite_edges.sort_unstable();
        }
        let is_inherited = |index: usize, child: &ObjectRef, edges: &[ObjectRef]| -> bool {
            index < common_prefix
                || index >= dirty_new_end
                || (!edges.is_empty() && edges.binary_search(child).is_ok())
        };
        if source.staged_layout.is_some() {
            // Cached children need no waiver. Select the strict path before
            // any parent re-read when its remaining exact inherited edges do
            // not repay the bounded source/layout authentication work.
            let mut cache = self.cache.lock().unwrap();
            let unverified_bytes: u64 = children
                .iter()
                .enumerate()
                .filter(|(index, child)| {
                    is_inherited(*index, child, &self.rewrite_edges)
                        && !cache.admits_child(self.file_identity, **child)
                })
                .map(|(_, child)| u64::from(child.address.length))
                .sum();
            drop(cache);
            if unverified_bytes <= u64::from(source.parent.address.length) * 2 {
                return self.put_checked_edges(
                    kind,
                    version,
                    bytes,
                    children,
                    None,
                    (0, 0),
                    None,
                    StoredPayload::Encode,
                    true,
                );
            }
            // Reauthenticate this one parent occurrence without inserting any
            // child/layout status into a shared cache. This also detects a
            // changed locator table after the opaque capability was issued.
            flush_append(&self.file, &self.append_buffer)?;
            let actual = self.authentication.get(
                self.file.get_mut().unwrap(),
                &self.io,
                self.reader.first_record_offset(),
                source.readable_end,
                source.parent,
            );
            let same_layout = actual.map(|actual| {
                actual.child_count() == source.object.children.len()
                    && source
                        .object
                        .children
                        .iter()
                        .enumerate()
                        .all(|(index, child)| actual.child(index) == Some(*child))
            });
            self.authentication.trim();
            if !same_layout? {
                return Err(corrupt("staged rewrite source layout changed"));
            }
        }
        self.put_checked_edges(
            kind,
            version,
            bytes,
            children,
            Some(source),
            (common_prefix, common_suffix),
            None,
            StoredPayload::Encode,
            true,
        )
    }
}

enum StoredPayload<'a> {
    Encode,
    Compressed(&'a [u8]),
    Raw,
}

impl NativeStore {
    // A cold writer has no append-ID index for earlier publications. A pin
    // that authenticated a large byte leaf can donate its location. Recheck
    // the physical frame before adoption; a cache hit alone cannot publish it.
    fn reuse_read_leaf(
        &mut self,
        kind: u16,
        version: u16,
        bytes: usize,
        hash: ObjectHash,
    ) -> Option<ObjectRef> {
        #[cfg(unix)]
        let has_free_frames = self.free_frames.is_some();
        #[cfg(not(unix))]
        let has_free_frames = false;
        if kind != 7
            || version != 1
            || bytes < 64 * 1024
            || has_free_frames
            || self.reused_unpublished
        {
            return None;
        }
        let reference = self
            .cache
            .lock()
            .unwrap()
            .leaf_location(self.file_identity, hash)?;
        wire::validate_address(
            reference.address,
            self.reader.first_record_offset(),
            self.reader.trailer_offset(),
        )
        .ok()?;
        self.authenticate_child(reference).ok()?;
        Some(reference)
    }

    fn admit_duplicate(&mut self, reference: ObjectRef) -> Result<()> {
        let scope = self.physical_read_scope().unwrap();
        wire::validate_address(reference.address, scope.first, scope.end)?;
        // The writer's exact append provenance authenticates this occurrence
        // even after decoded/type cache eviction, just as it does for children.
        if self.recent.get(reference.hash)? == Some(reference) {
            return Ok(());
        }
        if self
            .cache
            .lock()
            .unwrap()
            .admits_child(scope.identity, reference)
        {
            return Ok(());
        }
        self.authenticate_child(reference)
    }

    /// Authenticate a reference for a put without materializing an owned
    /// object. Repeated checks only need the exact occurrence and its type.
    fn authenticate_child(&mut self, child: ObjectRef) -> Result<()> {
        let scope = self.physical_read_scope().unwrap();
        let end = self.readable_frame_end(child, scope.end)?;
        let result = self
            .authentication
            .get(
                self.file.get_mut().unwrap(),
                &self.io,
                scope.first,
                end,
                child,
            )
            .map(|view| (view.kind, view.version));
        self.authentication.trim();
        let object_type = result?;
        self.cache
            .lock()
            .unwrap()
            .verify(scope.identity, child, object_type);
        Ok(())
    }

    fn readable_frame_end(&self, reference: ObjectRef, end: u64) -> Result<u64> {
        wire::validate_address(reference.address, self.reader.first_record_offset(), end)?;
        let pending = self.append_buffer.lock().unwrap();
        if pending.failed {
            return Err(Error::Poisoned);
        }
        if !pending.bytes.is_empty() {
            if reference.address.offset + u64::from(reference.address.length) <= pending.offset {
                // Read-ahead for an inherited frame stops before the pending
                // suffix, so the caller can keep the appends coalesced.
                return Ok(end.min(pending.offset));
            }
            drop(pending);
            flush_append(&self.file, &self.append_buffer)?;
        }
        Ok(end)
    }

    fn shared_keeping(&self, r: ObjectRef, keep: bool) -> Result<ObjectRead> {
        let end = self.physical_read_scope().unwrap().end;
        wire::validate_address(r.address, self.reader.first_record_offset(), end)?;
        // A caller keeping the frame copies its compressed bytes onward. A copy
        // has them for a large object; a smaller one is encoded again, as after
        // a decoded cache hit.
        if let Some((object, compressed)) = self.fresh.get_encoded(self.file_identity, r) {
            self.fresh.note_copy_hit();
            return Ok((object, compressed.filter(|_| keep)));
        }
        if let Some(object) = self.cache.get(self.file_identity, r) {
            self.fresh.note_cache_hit();
            return Ok((object, None));
        }
        self.fresh.note_file_read();
        let disk_end = self.readable_frame_end(r, end)?;
        read_object_keeping(
            &self.file.lock().unwrap(),
            self.reader.header.first_record_offset(),
            disk_end,
            &self.cache,
            self.file_identity,
            &self.io,
            r,
            keep,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn put_checked_edges(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[ObjectRef],
        source: Option<&RewriteSource>,
        rewrite_unchanged: (usize, usize),
        authenticated_hash: Option<ObjectHash>,
        stored: StoredPayload<'_>,
        retain_payload: bool,
    ) -> Result<ObjectRef> {
        self.check_writable()?;
        self.begin_staging()?;
        check_input(bytes, children).inspect_err(|error| {
            eprintln!(
                "canonical physical size rejected: kind={kind} version={version} payload_bytes={} children={}: {error}",
                bytes.len(),
                children.len(),
            );
        })?;
        if !children.is_empty() {
            let cache = Arc::clone(&self.cache);
            let mut cached = None;
            // Remember a bounded set of exact occurrences within this put.
            // Repeated edges otherwise read/decompress the same child again
            // when the optional cache is disabled or too small. Store indices
            // into the caller's slice; collisions only repeat authentication.
            let mut checked = [usize::MAX; 16];
            for (index, child) in children.iter().enumerate() {
                let slot = ((child.address.offset >> 3) ^ (child.address.offset >> 11)) as usize
                    & (checked.len() - 1);
                if children.get(checked[slot]) == Some(child) {
                    continue;
                }
                // Every failure below returns immediately, so a later edge
                // can reuse this slot only after this edge was admitted.
                checked[slot] = index;
                wire::validate_address(child.address, self.reader.first_record_offset(), self.end)?;
                // Inherited exact edges never enter the authentication cache.
                if source.is_some()
                    && (index < rewrite_unchanged.0
                        || index >= children.len() - rewrite_unchanged.1
                        || (!self.rewrite_edges.is_empty()
                            && self.rewrite_edges.binary_search(child).is_ok()))
                {
                    continue;
                }
                // The append index has only the frames that this writer wrote
                // since it last discarded the index, each under the hash that
                // authenticated its object. An entry equal to the complete
                // reference is that authentication without its cache entry: a
                // different offset or length is not equal and is read.
                let in_suffix = child.address.offset >= self.reader.committed_end();
                if (in_suffix && self.recent.get(child.hash)? == Some(*child))
                    || cached
                        .get_or_insert_with(|| cache.lock().unwrap())
                        .admits_child(self.file_identity, *child)
                    || (!in_suffix && self.recent.get(child.hash)? == Some(*child))
                {
                    continue;
                }
                // Authentication reads the file and then updates this cache.
                // Release the batch guard before that miss path takes either
                // lock; cached siblings can share one subsequent acquisition.
                drop(cached.take());
                self.authenticate_child(*child)?;
            }
        }
        // The prior occurrence is a bounded exact no-op candidate even when
        // disposable ID lookup was discarded. Compare full physical edges:
        // canonical ID equality alone cannot establish unchanged locators.
        if let Some(source) = source
            && kind == source.object.kind
            && version == source.object.version
            && bytes == source.object.bytes
            && children == source.object.children
        {
            return Ok(source.parent);
        }
        let hash = authenticated_hash.unwrap_or_else(|| {
            self.encoder.prepare_hash_rewritten(
                kind,
                version,
                bytes,
                children,
                self.compression_level,
                source.is_some(),
            )
        });
        if let Some(reference) = self
            .root()
            .map(|p| p.root)
            .filter(|r| r.hash == hash)
            .or_else(|| self.reader.snapshot().filter(|r| r.hash == hash))
        {
            self.admit_duplicate(reference)?;
            return Ok(reference);
        }
        if let Some(reference) = self.recent.get(hash)? {
            self.admit_duplicate(reference)?;
            return Ok(reference);
        }
        if children.is_empty()
            && let Some(reference) = self.reuse_read_leaf(kind, version, bytes.len(), hash)
        {
            return Ok(reference);
        }
        // Zstandard bytes that a source authenticated as this object (or that
        // `prepare_verified` encoded at this store's compression level) are
        // what this store's encoder makes from the same canonical bytes.
        // Store them again unless this store would keep the object raw.
        let stored = match stored {
            StoredPayload::Compressed(bytes_zst)
                if self.compression_level != 0
                    && !matches!(kind, 1 | 2)
                    && bytes_zst.len() < 8 + 32 * children.len() + bytes.len() =>
            {
                StoredPayload::Compressed(bytes_zst)
            }
            StoredPayload::Compressed(_) => StoredPayload::Encode,
            StoredPayload::Raw if self.compression_level == 0 || matches!(kind, 1 | 2) => {
                StoredPayload::Encode
            }
            StoredPayload::Raw => StoredPayload::Raw,
            StoredPayload::Encode => StoredPayload::Encode,
        };
        self.append_encoded(
            AppendObject {
                kind,
                version,
                bytes: Cow::Borrowed(bytes),
                children: Cow::Borrowed(children),
            },
            hash,
            None,
            stored,
            retain_payload,
        )
    }
}

/// Open a file, after completing a change in place that a crash has interrupted.
/// The change was decided and is durable, so this alters nothing that a reader
/// could see. If it is impossible, for example because the file is read-only,
/// the result is that of `open`.
fn after_maintenance<T>(
    open: impl Fn() -> Result<T>,
    writable: impl Fn() -> Result<Option<File>>,
) -> Result<T> {
    let result = open();
    #[cfg(unix)]
    if matches!(result, Err(Error::RecoveryRequired))
        && complete_maintenance(writable()).unwrap_or(false)
    {
        return open();
    }
    let _ = writable;
    result
}
#[cfg(unix)]
fn complete_maintenance(file: Result<Option<File>>) -> Result<bool> {
    let Some(mut file) = file? else {
        return Ok(false);
    };
    if !maintenance::is_interrupted(&file)? {
        return Ok(false);
    }
    let domain = leases::Domain::enter(&file)?;
    let _writer = domain.writer()?;
    maintenance::recover(&mut file, &domain)
}
#[cfg(unix)]
fn is_live(file: &File) -> Result<bool> {
    let mut header = [0; wire::PREAMBLE_SIZE];
    read_at(file, &mut header, 0)?;
    Ok(header[8] == 1)
}
/// Keep same-file maintenance out while a live file is admitted.
#[cfg(unix)]
fn admission(
    file: &File,
    domain: &std::sync::OnceLock<Arc<leases::Domain>>,
) -> Result<Option<leases::Gate>> {
    if !is_live(file)? {
        return Ok(None);
    }
    if domain.get().is_none() {
        let _ = domain.set(leases::Domain::enter(file)?);
    }
    let domain = domain.get().unwrap();
    let gate = domain.gate(false)?;
    if maintenance::is_interrupted(file)? {
        return Err(Error::RecoveryRequired);
    }
    earlier::check_journal(file)?;
    Ok(Some(gate))
}
impl NativeReader {
    /// `domain` is where a reader of a live file registers.
    fn from_pinned(
        #[cfg(unix)] domain: Option<Arc<leases::Domain>>,
        file: File,
        reader: Reader,
        cache: Arc<CacheLock>,
        file_identity: u64,
        generation: Arc<FileGeneration>,
        io: Arc<PhysicalCounters>,
    ) -> Result<Self> {
        #[cfg(unix)]
        platform::random_reads(&file);
        #[cfg(unix)]
        let lease = match (reader.header.policy, domain) {
            (wire::LocatorPolicy::Live, Some(domain)) => {
                Some(leases::Lease::register(&domain, &reader)?)
            }
            (wire::LocatorPolicy::Live, None) => {
                return Err(corrupt("live reader without a reader domain"));
            }
            _ => None,
        };
        let metadata_charge = std::mem::size_of::<Self>()
            + reader
                .recovery_diagnostics
                .iter()
                .map(|s| s.capacity() + std::mem::size_of::<String>())
                .sum::<usize>();
        {
            let mut c = cache.lock().unwrap();
            if c.budget > 0 && c.pinned_metadata.saturating_add(metadata_charge) > c.budget {
                return Err(Error::Limit("pinned reader memory"));
            }
            c.pinned_metadata += metadata_charge;
            let budget = c.budget;
            c.set_budget(budget);
        }
        Ok(Self {
            #[cfg(unix)]
            lease,
            file,
            reader,
            cache,
            file_identity,
            generation,
            metadata_charge,
            io,
        })
    }
    /// Pin the current publication of an open file. On Unix, a reader of a live
    /// file opens it once more, because it registers with a lock that no other
    /// copy of the descriptor may own.
    pub fn open_file(file: File) -> Result<Self> {
        #[cfg(unix)]
        if is_live(&file)? {
            return after_maintenance(
                || Self::open_own(leases::own_description(file.try_clone()?)?),
                || leases::reopen(&file, true),
            );
        }
        Self::open_own(file)
    }
    fn open_own(file: File) -> Result<Self> {
        #[cfg(unix)]
        platform::random_reads(&file);
        #[cfg(unix)]
        let domain = std::sync::OnceLock::new();
        #[cfg(unix)]
        let _gate = admission(&file, &domain)?;
        let io = Arc::new(PhysicalCounters::default());
        let reader = admit_file(&file, &io)?;
        Self::from_pinned(
            #[cfg(unix)]
            domain.into_inner(),
            file,
            reader,
            new_cache(),
            next_file_identity(),
            Arc::new(FileGeneration::default()),
            io,
        )
    }
    /// Pin the current publication of a file. Later publications do not affect
    /// this reader, and maintenance keeps what it needs.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        after_maintenance(
            || Self::open_own(options(false).open(path)?),
            || Ok(Some(options(true).open(path)?)),
        )
    }
    /// Whether two pins refer to the same open file, including independently
    /// opened descriptors and hard links. A byte-for-byte file copy is distinct.
    pub fn shares_backing_file(&self, other: &Self) -> Result<bool> {
        if self.file_identity == other.file_identity {
            return Ok(true);
        }
        Ok(same_file::Handle::from_file(self.file.try_clone()?)?
            == same_file::Handle::from_file(other.file.try_clone()?)?)
    }
    /// The structure of the file at the pinned publication.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }
    /// The pinned publication.
    pub fn root(&self) -> Option<Publication> {
        self.reader.publication
    }
    /// File reads so far. Handles from one store share the count.
    pub fn physical_statistics(&self) -> PhysicalReadStatistics {
        self.io.snapshot()
    }
    /// Publications of the store that this reader comes from.
    pub fn publication_statistics(&self) -> PublicationStatistics {
        *self.io.publications.lock().unwrap()
    }
    /// Memory for decoded objects.
    pub fn set_decoded_cache_budget(&self, bytes: usize) {
        self.cache.lock().unwrap().set_budget(bytes);
    }
    /// Release shared optional payload and authentication caches, preserving
    /// reader control metadata and the configured resident budget.
    pub fn clear_decoded_cache(&self) {
        self.cache.lock().unwrap().clear();
    }
    /// What the cache of decoded objects holds.
    pub fn cache_usage(&self) -> CacheUsage {
        self.cache.lock().unwrap().usage()
    }
    /// Memory that decoded objects use now.
    pub fn decoded_cache_bytes(&self) -> usize {
        self.cache.lock().unwrap().bytes
    }
    /// Bytes that the store has written after its publication.
    pub fn unpublished_append_bytes(&self) -> u64 {
        self.generation
            .unpublished
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Check every stored object that the publication reaches, within the
    /// default limits.
    pub fn validate(&self) -> Result<ValidationReport> {
        self.validate_with_limits(&resources::Limits::default())
    }
    /// Check every stored object that the publication reaches. Core
    /// relationships need `ArchiveReader::verify_commit` as well.
    pub fn validate_with_limits(&self, limits: &resources::Limits) -> Result<ValidationReport> {
        #[cfg(unix)]
        let _gate = self
            .lease
            .as_ref()
            .map(|lease| lease.domain().gate(false))
            .transpose()?;
        let _cache = ValidationCacheGuard::new(self.cache.clone(), limits)?;
        validate_physical_closure(&self.file, &self.reader, &self.io, limits)
    }
}
impl Drop for NativeReader {
    fn drop(&mut self) {
        let mut c = self.cache.lock().unwrap();
        c.pinned_metadata = c.pinned_metadata.saturating_sub(self.metadata_charge);
    }
}
impl NativeReader {
    fn visit_verified_parts(
        &self,
        reference: ObjectRef,
        keep_encoding: bool,
        visitor: &mut dyn FnMut(VerifiedObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        let first = self.reader.first_record_offset();
        let end = self.reader.trailer_offset();
        wire::validate_address(reference.address, first, end)?;
        let (mut read, cached, track_encoding) = if keep_encoding {
            let mut cache = self.cache.lock().unwrap();
            cache.track_encoding = true;
            let cached = cache.encoded_object(self.file_identity, reference);
            (cache.take_borrowed(), cached, true)
        } else {
            match self.cache.get_or(self.file_identity, reference, |cache| {
                (cache.take_borrowed(), cache.track_encoding)
            }) {
                Ok(object) => {
                    return visitor(VerifiedObjectView {
                        hash: reference.hash,
                        object: object.as_ref().into(),
                        encoded: None,
                    });
                }
                Err((read, tracking)) => (read, None, tracking),
            }
        };
        let result = (|| {
            read.frame.resize(reference.address.length as usize, 0);
            let resident = self.cache.lock().unwrap().read_window(
                self.file_identity,
                reference.address.offset,
                &mut read.frame,
            );
            if !resident {
                counted_read_at(
                    &self.file,
                    &mut read.frame,
                    reference.address.offset,
                    &self.io,
                    ReadClass::Object,
                )?;
            }
            // A digest retained with authenticated canonical parts binds all
            // frame bytes, including codec, padding and original child locators.
            // Check newly read bytes before granting the encoded capability;
            // a decoded-cache hit by itself cannot authenticate those bytes.
            if let Some((object, expected)) = &cached {
                let proof = ObjectHash(*blake3::hash(&read.frame).as_bytes());
                if proof != *expected {
                    return Err(corrupt("source frame changed during encoded visit"));
                }
                return visitor(VerifiedObjectView {
                    hash: reference.hash,
                    object: object.as_ref().into(),
                    encoded: Some(super::EncodedPayload {
                        codec: read.frame[4],
                        bytes: &read.frame[56..56
                            + u32::from_le_bytes(read.frame[8..12].try_into().unwrap()) as usize],
                    }),
                });
            }
            let returning_workspace = read.retained_bytes();
            let frame = read.decoder.decode(reference, &read.frame, first, end)?;
            read.children.clear();
            read.children
                .extend((0..frame.child_count()).map(|index| frame.child(index).unwrap()));
            let parts = AppendObject {
                kind: frame.kind,
                version: frame.version,
                bytes: Cow::Borrowed(frame.body),
                children: Cow::Borrowed(&read.children),
            };
            // Compute a proof only if an authenticated decoded entry can
            // retain it. One-pass encoded leaves have no entry to certify;
            // their ordinary decode already authenticated these exact bytes.
            let proof =
                || track_encoding.then(|| ObjectHash(*blake3::hash(&read.frame).as_bytes()));
            // Encoded reads only refresh proofs on existing entries. Their
            // borrowed payloads never force another owned cache allocation.
            // Ordinary role/read visits retain bounded cache admission.
            if keep_encoding {
                self.cache.lock().unwrap().certify_parts(
                    self.file_identity,
                    reference,
                    &parts,
                    proof,
                );
            } else {
                self.cache.lock().unwrap().admit_parts(
                    self.file_identity,
                    reference,
                    parts,
                    returning_workspace,
                    proof,
                );
            }
            visitor(VerifiedObjectView {
                hash: reference.hash,
                object: ObjectView {
                    kind: frame.kind,
                    version: frame.version,
                    bytes: frame.body,
                    children: &read.children,
                },
                encoded: keep_encoding.then(|| super::EncodedPayload {
                    codec: read.frame[4],
                    bytes: &read.frame[56..56
                        + u32::from_le_bytes(read.frame[8..12].try_into().unwrap()) as usize],
                }),
            })
        })();
        self.cache.lock().unwrap().return_borrowed(read);
        result
    }
}
impl ObjectStore for NativeReader {
    fn get_verified_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        self.get_shared(r)
    }
    fn visit_verified(
        &self,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(ObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        self.visit_verified_parts(reference, false, &mut |verified| visitor(verified.object()))
    }
    fn visit_verified_encoded(
        &self,
        reference: ObjectRef,
        visitor: &mut dyn FnMut(VerifiedObjectView<'_>) -> Result<()>,
    ) -> Result<()> {
        self.visit_verified_parts(reference, true, visitor)
    }
    fn cached_object_type(&self, reference: ObjectRef) -> Result<Option<(u16, u16)>> {
        let scope = self.physical_read_scope().unwrap();
        wire::validate_address(reference.address, scope.first, scope.end)?;
        Ok(self.cache.verified_type(self.file_identity, reference))
    }
    fn object_type(&self, reference: ObjectRef) -> Result<(u16, u16)> {
        if let Some(object_type) = self.cached_object_type(reference)? {
            return Ok(object_type);
        }
        let object = self.get_shared(reference)?;
        let object_type = (object.kind, object.version);
        self.cache
            .lock()
            .unwrap()
            .verify(self.file_identity, reference, object_type);
        Ok(object_type)
    }
    fn validate_reference(&self, reference: ObjectRef) -> Result<()> {
        wire::validate_address(
            reference.address,
            self.reader.first_record_offset(),
            self.reader.trailer_offset(),
        )?;
        if self
            .cache
            .verified_type(self.file_identity, reference)
            .is_some()
        {
            return Ok(());
        }
        let object = self.get_shared(reference)?;
        self.cache.lock().unwrap().verify(
            self.file_identity,
            reference,
            (object.kind, object.version),
        );
        Ok(())
    }
    fn physical_identity(&self) -> Option<u64> {
        Some(self.file_identity)
    }
    fn physical_read_scope(&self) -> Option<PhysicalReadScope> {
        Some(PhysicalReadScope {
            identity: self.file_identity,
            first: self.reader.first_record_offset(),
            end: self.reader.trailer_offset(),
        })
    }
    fn rehint_native(
        &self,
        source: &NativeReader,
        reference: ObjectRef,
    ) -> Result<Option<ObjectRef>> {
        rehint_to(
            self,
            self.file_identity,
            self.reader.trailer_offset(),
            source,
            reference,
        )
    }
    fn get(&self, r: ObjectRef) -> Result<CanonicalObject> {
        self.get_shared(r).map(Arc::unwrap_or_clone)
    }
    fn get_shared(&self, r: ObjectRef) -> Result<Arc<CanonicalObject>> {
        read_object(
            &self.file,
            self.reader.first_record_offset(),
            self.reader.trailer_offset(),
            &self.cache,
            self.file_identity,
            &self.io,
            r,
        )
    }
    fn verified_object(&self, reference: ObjectRef) -> Result<VerifiedObject> {
        let (object, compressed) = read_object_keeping(
            &self.file,
            self.reader.first_record_offset(),
            self.reader.trailer_offset(),
            &self.cache,
            self.file_identity,
            &self.io,
            reference,
            true,
        )?;
        if object.kind == 7
            && object.version == 1
            && object.bytes.len() >= 64 * 1024
            && object.children.is_empty()
        {
            self.cache
                .lock()
                .unwrap()
                .remember_leaf(self.file_identity, reference);
        }
        Ok(VerifiedObject {
            hash: reference.hash,
            object,
            compressed,
            prepared: None,
        })
    }
    fn put(&mut self, _: u16, _: u16, _: &[u8], _: &[ObjectRef]) -> Result<ObjectRef> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
    }
}
fn rehint_to(
    target: &impl ObjectStore,
    target_identity: u64,
    target_end: u64,
    source: &NativeReader,
    mut reference: ObjectRef,
) -> Result<Option<ObjectRef>> {
    source.validate_reference(reference)?;
    let mut identity = source.file_identity;
    let mut generation = source.generation.clone();
    loop {
        if identity == target_identity {
            if reference
                .address
                .offset
                .checked_add(reference.address.length as u64)
                .is_none_or(|end| end > target_end)
            {
                return Ok(None);
            }
            target.validate_reference(reference)?;
            return Ok(Some(reference));
        }
        let Some(next) = generation.next.lock().unwrap().clone() else {
            return Ok(None);
        };
        let Some(rewritten) = next.copied.lock().unwrap().rehint(reference)? else {
            return Ok(None);
        };
        reference = rewritten;
        identity = next.target_identity;
        generation = next.target.clone();
    }
}
/// An object, with the Zstandard bytes of its frame when the same read
/// authenticated a compressed frame.
type ObjectRead = (Arc<CanonicalObject>, Option<Arc<Vec<u8>>>);
fn read_object(
    file: &File,
    first: u64,
    end: u64,
    cache: &CacheLock,
    identity: u64,
    io: &PhysicalCounters,
    r: ObjectRef,
) -> Result<Arc<CanonicalObject>> {
    read_object_keeping(file, first, end, cache, identity, io, r, false).map(|read| read.0)
}
/// The object, and with `keep` the Zstandard bytes of its frame when this
/// call read and authenticated a compressed frame. A cache hit has no frame.
#[allow(clippy::too_many_arguments)]
fn read_object_keeping(
    file: &File,
    first: u64,
    end: u64,
    cache: &CacheLock,
    identity: u64,
    io: &PhysicalCounters,
    r: ObjectRef,
    keep: bool,
) -> Result<ObjectRead> {
    wire::validate_address(r.address, first, end)?;
    let length = r.address.length as usize;
    let recycled = match cache.get_or(identity, r, |cache| cache.take_read_buffer(length)) {
        Ok(object) => return Ok((object, None)),
        Err(recycled) => recycled,
    };
    let mut frame = recycled.unwrap_or_default();
    frame.resize(length, 0);
    // Small metadata frames are densely interleaved. Fetch their neighboring
    // immutable bytes once instead of issuing one cold positional I/O per node.
    // The window shares the decoded budget and never crosses this reader's
    // admitted extent. Every extracted frame still authenticates independently.
    // Recent publications cluster their directory and map paths at the tail.
    // Read those metadata pages in bounded 8/16 KiB windows to avoid a serial
    // cold I/O for every node. Older sparse points retain the 1 KiB policy.
    // Aligned windows can be reused while an appender advances its end.
    // A normal append can exceed 128 KiB before rereading the prior directory.
    // Keep both publications in the coalesced band while staging that append.
    let recent_metadata = length <= 8192 && end - r.address.offset <= 256 * 1024;
    let window_size = if !recent_metadata {
        1024
    } else if length <= 4096 {
        8 * 1024
    } else {
        16 * 1024
    };
    let mask = window_size - 1;
    let window_start = (r.address.offset & !mask).max(first);
    let window_end = (r.address.offset + length as u64)
        .checked_add(mask)
        .map(|end| end & !mask)
        .unwrap_or(end)
        .min(end);
    let window_length = (window_end - window_start) as usize;
    // A larger cached window may also contain a later request for a larger
    // frame. Cached bytes still confer no authority before frame validation.
    // Each step of a read that needs the cache takes the exclusive lock once.
    let (use_window, resident, window_buffer) = {
        let mut governing = cache.lock().unwrap();
        let use_window =
            (recent_metadata || length <= 1024) && governing.can_read_window(window_length);
        let hit = governing.read_window(identity, r.address.offset, &mut frame);
        let buffer = if use_window && !hit {
            governing.take_window_buffer(window_length)
        } else {
            None
        };
        (use_window, hit.then(|| governing.take_decoder()), buffer)
    };
    let mut decoder = match resident {
        Some(decoder) => decoder,
        None if use_window => {
            let mut bytes = window_buffer.unwrap_or_default();
            bytes.resize(window_length, 0);
            counted_read_at(file, &mut bytes, window_start, io, ReadClass::Object)?;
            let at = (r.address.offset - window_start) as usize;
            frame.copy_from_slice(&bytes[at..at + length]);
            let mut governing = cache.lock().unwrap();
            governing.insert_window(identity, window_start, bytes);
            governing.take_decoder()
        }
        None => {
            counted_read_at(file, &mut frame, r.address.offset, io, ReadClass::Object)?;
            cache.lock().unwrap().take_decoder()
        }
    };
    // The decoder checks these bytes; they are used only after it succeeds.
    let compressed = (keep && frame.get(4) == Some(&1))
        .then(|| {
            let stored = u32::from_le_bytes(frame.get(8..12)?.try_into().ok()?) as usize;
            frame
                .get(wire::FRAME..wire::FRAME.checked_add(stored)?)
                .map(|bytes| Arc::new(bytes.to_vec()))
        })
        .flatten();
    let proof = cache
        .lock()
        .unwrap()
        .track_encoding
        .then(|| ObjectHash(*blake3::hash(&frame).as_bytes()));
    let decoded = decoder.decode_owned(r, frame, first, end);
    let mut cache = cache.lock().unwrap();
    cache.return_decoder(decoder);
    let object = Arc::new(decoded?);
    cache.verify(identity, r, (object.kind, object.version));
    cache.insert_shared(identity, r, &object, proof);
    Ok((object, compressed))
}

struct FileSource<'a> {
    file: &'a File,
    io: &'a PhysicalCounters,
}
impl ReadAt for FileSource<'_> {
    fn len(&self) -> Result<u64> {
        Ok(self.file.metadata()?.len())
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        counted_read_at(self.file, bytes, offset, self.io, ReadClass::Bootstrap)
    }
}
fn admit_file(file: &File, io: &PhysicalCounters) -> Result<Reader> {
    // Bounded retries keep concurrent two-slot sampling from diagnosing a torn
    // pair as stable corruption. Writable admission is already fenced.
    let mut last = None;
    for _ in 0..4 {
        match Reader::open_at(&FileSource { file, io }) {
            Ok(reader) => return Ok(reader),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap())
}
fn read_trailer(
    file: &File,
    preamble: &wire::Preamble,
    offset: u64,
    io: &PhysicalCounters,
) -> Result<wire::Trailer> {
    let mut bytes = [0; 160];
    counted_read_at(file, &mut bytes, offset, io, ReadClass::Metadata)?;
    wire::Trailer::decode(&bytes, preamble, offset, file.metadata()?.len())
}
fn slot_offset(generation: u64) -> u64 {
    4096 + (generation % 2) * 4096
}
pub(crate) fn durable(file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        rustix::fs::fcntl_fullfsync(file).map_err(std::io::Error::from)?;
    }
    #[cfg(not(target_os = "macos"))]
    file.sync_all()?;
    Ok(())
}
fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let directory = File::open(parent_directory(path))?;
        directory.sync_all()?;
        #[cfg(target_os = "macos")]
        rustix::fs::fcntl_fullfsync(&directory).map_err(std::io::Error::from)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        windows::directory_for_sync(parent_directory(path))?.sync_all()?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(Error::Unsupported(
            "namespace durability unavailable".into(),
        ))
    }
}
/// Move a file or directory to a name that does not exist yet.
#[cfg(windows)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> Result<()> {
    Ok(windows::rename_new(from, to)?)
}
pub(crate) fn publish_link(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(windows)]
    let directory = windows::directory_for_sync(parent_directory(destination))?;
    std::fs::hard_link(source, destination)?;
    #[cfg(windows)]
    {
        directory.sync_all()?;
        Ok(())
    }
    #[cfg(not(windows))]
    sync_parent(destination)
}
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    #[cfg(any(unix, windows))]
    {
        let mut bytes = [0u8; N];
        #[cfg(unix)]
        {
            let mut random = File::open("/dev/urandom")?;
            random.read_exact(&mut bytes)?;
        }
        #[cfg(windows)]
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        Ok(bytes)
    }
    #[cfg(not(any(unix, windows)))]
    Err(Error::Unsupported(
        "native host lacks a cryptographic randomness source".into(),
    ))
}

pub(crate) fn new_incarnation() -> Result<[u8; 16]> {
    loop {
        let incarnation = random_bytes::<16>()?;
        if incarnation != [0; 16] {
            return Ok(incarnation);
        }
    }
}
fn verify_file_path(file: &File, path: &Path) -> Result<()> {
    if !names_file(file, path)? {
        return Err(corrupt(
            "stale publication: destination names a different incarnation",
        ));
    }
    Ok(())
}
fn names_file(file: &File, path: &Path) -> Result<bool> {
    // Check the namespace on every operation. On Unix, same-file identity is
    // exactly (device, inode), so fstat/stat avoid duplicating the retained
    // descriptor and opening/closing the pathname for each object rewrite.
    // Metadata follows symlinks, just as the previous pathname open did.
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        let retained = file.metadata()?;
        let named = std::fs::metadata(path)?;
        (retained.dev(), retained.ino()) == (named.dev(), named.ino())
    };
    #[cfg(not(unix))]
    let same =
        same_file::Handle::from_file(file.try_clone()?)? == same_file::Handle::from_path(path)?;
    Ok(same)
}
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut n = 0;
        while n < buffer.len() {
            let count = file.seek_read(&mut buffer[n..], offset + n as u64)?;
            if count == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            n += count;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buffer)?;
    }
    Ok(())
}
// macOS can speculatively allocate well beyond extending writes. Write inside
// an exact sparse extent instead. The append buffer already amortizes these
// changes over complete writes; extra sparse headroom can become physically
// allocated before publication trims it.
fn append_at(file: &mut File, buffer: &[u8], offset: u64, extent: &mut AppendExtent) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let end = offset
            .checked_add(buffer.len() as u64)
            .ok_or(Error::Limit("append extent"))?;
        if end > extent.end {
            file.set_len(end)?;
            extent.end = end;
        }
    }
    let _ = extent;
    write_at(file, buffer, offset)
}
fn write_at(file: &mut File, buffer: &[u8], offset: u64) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buffer, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0;
        while written < buffer.len() {
            match file.seek_write(&buffer[written..], offset + written as u64) {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(buffer)?;
    }
    Ok(())
}
/// A point of a publication that can be made to fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationFault {
    /// Flushing the new objects.
    ChunksBarrier,
    /// Writing the slot, after its first bytes.
    SlotWrite {
        /// Bytes that reach the file.
        bytes: usize,
    },
    /// Flushing the slot.
    SlotSync,
}
fn injected_failure() -> Error {
    std::io::Error::other("injected publication IO failure").into()
}

fn validate_closure_tracked(
    store: &impl ObjectStore,
    root: Option<ObjectRef>,
    cancelled: &impl Fn() -> bool,
    aggregate: Option<temporary::Budget>,
) -> Result<(ValidationReport, TemporaryIoStatistics)> {
    let budget = aggregate.map_or_else(
        || temporary::Budget::new(temporary::MAX_DISK),
        |aggregate| temporary::Budget::child(temporary::MAX_DISK, aggregate),
    );
    let mut seen =
        temporary::GraphTable::with_budget(temporary::GraphTable::RESIDENT_ENTRIES, budget.clone());
    let mut stack = DiskStack::with_budget(256, budget.clone())?;
    if let Some(root) = root {
        stack.push(root, false)?;
    }
    let mut report = ValidationReport::default();
    while let Some((reference, _)) = stack.pop()? {
        if cancelled() {
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        let key = spill::encode_ref(reference);
        if seen.get(&key)?.is_some() {
            continue;
        }
        seen.insert_cancellable(&key, &[], cancelled)?;
        let object = store.get_verified_shared(reference)?;
        validate_core_edges(&object, |child| {
            if cancelled() {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            store.get_verified_shared(child)
        })?;
        report.objects += 1;
        if report.objects > 1_000_000_000 {
            return Err(Error::Limit("validation frame visits"));
        }
        report.decoded_bytes = report
            .decoded_bytes
            .checked_add(object.canonical_len() as u64)
            .ok_or(Error::Limit("validation decoded bytes"))?;
        for child in &object.children {
            if child
                .address
                .offset
                .checked_add(u64::from(child.address.length))
                .is_none_or(|end| end > reference.address.offset)
            {
                return Err(corrupt("closure child locator is not backward"));
            }
            stack.push(*child, false)?;
        }
    }
    Ok((report, budget.statistics()))
}
struct ValidationCacheGuard {
    cache: Arc<CacheLock>,
    old: usize,
}
impl ValidationCacheGuard {
    fn new(cache: Arc<CacheLock>, limits: &resources::Limits) -> Result<Self> {
        if limits.max_memory_bytes < 48 * 1024 * 1024 {
            return Err(Error::Limit("native validation memory"));
        }
        let old = cache.lock().unwrap().budget;
        cache.lock().unwrap().set_budget(0);
        Ok(Self { cache, old })
    }
}
impl Drop for ValidationCacheGuard {
    fn drop(&mut self) {
        self.cache.lock().unwrap().set_budget(self.old);
    }
}
#[derive(Default)]
struct AuthenticationFrames {
    bytes: Vec<u8>,
    decoder: wire::FrameDecoder,
}
impl AuthenticationFrames {
    fn trim(&mut self) {
        // Bound idle scratch independently of the largest authenticated
        // object. Keep the decoder context when dropping oversized output.
        const RETAINED_BUFFER_LIMIT: usize = 256 * 1024;
        if self.bytes.capacity() > RETAINED_BUFFER_LIMIT {
            self.bytes = Vec::new();
        }
        self.decoder.trim_buffer(RETAINED_BUFFER_LIMIT);
    }

    fn get(
        &mut self,
        file: &File,
        io: &PhysicalCounters,
        first: u64,
        end: u64,
        reference: ObjectRef,
    ) -> Result<wire::FrameView<'_>> {
        wire::validate_address(reference.address, first, end)?;
        let length = reference.address.length as usize;
        if self.bytes.len() < length {
            self.bytes.resize(length, 0);
        }
        let bytes = &mut self.bytes[..length];
        counted_read_at(file, bytes, reference.address.offset, io, ReadClass::Object)?;
        self.decoder.decode(reference, bytes, first, end)
    }
}
struct ValidationFrames<'a> {
    file: &'a File,
    io: &'a PhysicalCounters,
    first: u64,
    end: u64,
    frames: AuthenticationFrames,
}

// Physical inventory visits densely interleaved headers and padding. Coalesce
// those tiny reads without retaining archive-sized state. The bytes are still
// checked independently, and speculative bytes consume the source-read quota.
#[derive(Default)]
struct ValidationWindow {
    bytes: Vec<u8>,
    start: u64,
    valid: usize,
}
impl ValidationWindow {
    const BYTES: usize = 64 * 1024;

    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        file: &File,
        io: &PhysicalCounters,
        offset: u64,
        end: u64,
        output: &mut [u8],
        charged_source: &mut u64,
        max_source: u64,
    ) -> Result<()> {
        if let Some(at) = offset
            .checked_sub(self.start)
            .and_then(|at| usize::try_from(at).ok())
            && let Some(bytes) = self
                .bytes
                .get(..self.valid)
                .and_then(|bytes| bytes.get(at..at.checked_add(output.len())?))
        {
            output.copy_from_slice(bytes);
            return Ok(());
        }
        if output.len() > Self::BYTES {
            return counted_read_at(file, output, offset, io, ReadClass::Metadata);
        }
        // The requested bytes were charged by the caller. Spend only the
        // remaining quota on read-ahead; hits retain the ordinary visit charge.
        let available = max_source.saturating_sub(*charged_source);
        let length = (end - offset)
            .min(Self::BYTES as u64)
            .min((output.len() as u64).saturating_add(available)) as usize;
        if length < output.len() {
            return Err(corrupt("physical selected end"));
        }
        *charged_source += (length - output.len()) as u64;
        self.valid = 0;
        self.bytes.resize(length, 0);
        counted_read_at(file, &mut self.bytes, offset, io, ReadClass::Metadata)?;
        self.start = offset;
        self.valid = length;
        output.copy_from_slice(&self.bytes[..output.len()]);
        Ok(())
    }
}

impl ValidationFrames<'_> {
    fn get(&mut self, reference: ObjectRef) -> Result<wire::FrameView<'_>> {
        self.frames
            .get(self.file, self.io, self.first, self.end, reference)
    }
}
fn validate_physical_closure(
    file: &File,
    reader: &Reader,
    io: &PhysicalCounters,
    limits: &resources::Limits,
) -> Result<ValidationReport> {
    let started = Instant::now();
    let budget = temporary::Budget::new(limits.max_temp_bytes);
    // Inventory keys are physical offsets; values contain span/decoded length.
    // The occurrence table below retains only the facts needed by direct roles.
    let mut inventory = temporary::ValueGraphTable::<6, 8>::with_budget(
        temporary::GraphTable::RESIDENT_ENTRIES,
        budget.clone(),
    );
    let mut offset = reader.first_record_offset();
    let end = reader.committed_end();
    let mut records = 0u64;
    let mut source_bytes = 0u64;
    let mut window = ValidationWindow::default();
    let charge = |used: &mut u64, amount: u64| -> Result<()> {
        *used = used
            .checked_add(amount)
            .ok_or(Error::Limit("validation source bytes"))?;
        if *used > limits.max_source_bytes {
            return Err(Error::Limit("validation source bytes"));
        }
        Ok(())
    };
    while offset < end {
        records += 1;
        if records > limits.max_frames {
            return Err(Error::Limit("physical records"));
        }
        if started.elapsed() > limits.max_elapsed {
            return Err(Error::Limit("validation elapsed work"));
        }
        let mut header = [0; 56];
        charge(&mut source_bytes, 56)?;
        window.read(
            file,
            io,
            offset,
            end,
            &mut header,
            &mut source_bytes,
            limits.max_source_bytes,
        )?;
        let span = if &header[..8] == b"SAC1END\0" {
            charge(&mut source_bytes, 160)?;
            let trailer = read_trailer(file, &reader.header, offset, io)?;
            if trailer.committed_end != offset + 160 {
                return Err(corrupt("physical trailer extent"));
            }
            160
        } else {
            let span = wire::frame_span(&header)? as u64;
            if offset.checked_add(span).is_none_or(|n| n > end) {
                return Err(corrupt("frame crosses selected extent"));
            }
            let decoded = u32::from_le_bytes(header[12..16].try_into().unwrap());
            let value = validation::record(span as u32, decoded);
            inventory.insert_cancellable(&offset.to_le_bytes(), &value, &|| false)?;
            let children = u16::from_le_bytes(header[6..8].try_into().unwrap()) as u64;
            let stored = u32::from_le_bytes(header[8..12].try_into().unwrap()) as u64;
            let used = 56 + stored + 12 * children;
            let pad = span - used;
            if pad > 0 {
                let mut bytes = [0; 7];
                charge(&mut source_bytes, pad)?;
                window.read(
                    file,
                    io,
                    offset + used,
                    end,
                    &mut bytes[..pad as usize],
                    &mut source_bytes,
                    limits.max_source_bytes,
                )?;
                if bytes[..pad as usize].iter().any(|b| *b != 0) {
                    return Err(corrupt("physical frame padding"));
                }
            }
            span
        };
        offset = offset
            .checked_add(span)
            .ok_or(Error::Limit("physical extent"))?;
        if offset > end {
            return Err(corrupt("record crosses selected extent"));
        }
    }
    if offset != end {
        return Err(corrupt("physical selected end"));
    }
    drop(window);
    let mut seen = temporary::ValueGraphTable::<4>::with_budget(
        temporary::GraphTable::RESIDENT_ENTRIES,
        budget.clone(),
    );
    let mut stack = validation::Pending::new(budget)?;
    if let Some(p) = reader.publication {
        stack.push(p.root, validation::Role::ANY)?;
    }
    let mut report = ValidationReport::default();
    let mut edges = 0u64;
    let mut frames = ValidationFrames {
        file,
        io,
        first: reader.first_record_offset(),
        end: reader.trailer_offset(),
        frames: AuthenticationFrames::default(),
    };
    // Only core parents need to outlive a child decode. Reuse their bounded
    // buffers instead of allocating an object for every parent and role edge.
    let mut parent = CanonicalObject {
        kind: 0,
        version: 0,
        bytes: Vec::new(),
        children: Vec::new(),
    };
    let mut roles = [validation::Role::ANY; MAX_CHILDREN];
    while let Some((r, role)) = stack.pop()? {
        if started.elapsed() > limits.max_elapsed {
            return Err(Error::Limit("validation elapsed work"));
        }
        let key = spill::encode_ref(r);
        if let Some(fact) = seen.get(&key)? {
            // Every incoming role still applies to a shared physical child.
            // The fact is from this operation's full authenticated occurrence.
            role.check(validation::Fact::decode(&fact))?;
            continue;
        }
        let record = inventory
            .get(&r.address.offset.to_le_bytes())?
            .ok_or_else(|| corrupt("reachable locator is not a top-level frame"))?;
        let decoded = validation::record_decoded(&record, r.address.length)?;
        records = records
            .checked_add(1)
            .ok_or(Error::Limit("validation frame visits"))?;
        if records > limits.max_frames {
            return Err(Error::Limit("validation frame visits"));
        }
        charge(&mut source_bytes, r.address.length as u64)?;
        let next = report
            .decoded_bytes
            .checked_add(decoded)
            .ok_or(Error::Limit("validation decoded bytes"))?;
        if next > limits.max_decoded_bytes {
            return Err(Error::Limit("validation decoded bytes"));
        }
        report.decoded_bytes = next;
        report.objects += 1;
        let frame = frames.get(r)?;
        let fact = validation::Fact::from_frame(&frame)?;
        role.check(fact)?;
        seen.insert_cancellable(&key, &fact.encode(), &|| false)?;
        let mut push = |child, role| {
            edges = edges
                .checked_add(1)
                .ok_or(Error::Limit("validation graph edges"))?;
            if edges > limits.max_edges {
                return Err(Error::Limit("validation graph edges"));
            }
            stack.push(child, role)
        };
        if matches!(frame.kind, 1..=6) {
            // Only core parents with role checks need to retain their body
            // while the same decoder authenticates a child.
            parent.kind = frame.kind;
            parent.version = frame.version;
            parent.bytes.clear();
            parent.bytes.extend_from_slice(frame.body);
            parent.children.clear();
            parent
                .children
                .extend((0..frame.child_count()).map(|index| frame.child(index).unwrap()));
            roles[..parent.children.len()].fill(validation::Role::ANY);
            schema::visit_core_roles((&parent).into(), |index, role| {
                let child = parent.children[index];
                if started.elapsed() > limits.max_elapsed {
                    return Err(Error::Limit("validation elapsed work"));
                }
                records = records
                    .checked_add(1)
                    .ok_or(Error::Limit("validation frame visits"))?;
                if records > limits.max_frames {
                    return Err(Error::Limit("validation frame visits"));
                }
                charge(&mut source_bytes, u64::from(child.address.length))?;
                let record = inventory
                    .get(&child.address.offset.to_le_bytes())?
                    .ok_or_else(|| corrupt("reachable locator is not a top-level frame"))?;
                let canonical_len = validation::record_decoded(&record, child.address.length)?;
                report.decoded_bytes = report
                    .decoded_bytes
                    .checked_add(canonical_len)
                    .ok_or(Error::Limit("validation decoded bytes"))?;
                if report.decoded_bytes > limits.max_decoded_bytes {
                    return Err(Error::Limit("validation decoded bytes"));
                }
                // Keep the ordinary logical role-visit charges even though
                // authentication is shared with the child's graph visit.
                if let Some(required) = validation::Role::from_core(role) {
                    return roles[index].merge(required);
                }
                // Profile bindings compare variable text fields. Borrow those
                // actual authenticated bytes rather than retaining payloads or
                // replacing their comparison with another content identifier.
                let fetched = frames.get(child)?;
                role.check::<false>(schema::CoreShape {
                    kind: fetched.kind,
                    version: fetched.version,
                    bytes: fetched.body,
                    child_count: fetched.child_count(),
                })?;
                roles[index]
                    .merge(validation::Role::from_core(schema::CoreRole::Kinds(8, 8)).unwrap())
            })?;
            for (index, child) in parent.children.iter().enumerate().rev() {
                push(*child, roles[index])?;
            }
        } else {
            for index in (0..frame.child_count()).rev() {
                push(frame.child(index).unwrap(), validation::Role::ANY)?;
            }
        }
    }
    Ok(report)
}

/// Bounds on one compaction.
#[derive(Clone, Debug)]
pub struct CompactionBudget {
    /// Bytes that writers may add during the copy.
    pub max_catch_up_bytes: u64,
    /// Longest time that finishing a prepared candidate may hold the writer,
    /// including device flushes. [`NativeStore::compact`] holds the writer from
    /// the start and has no such limit.
    pub max_pause: Duration,
    /// Longest time from the start of the compaction to its cutover.
    pub max_elapsed: Duration,
    /// Temporary disk space, including the new file.
    pub max_temporary_bytes: u64,
    /// Absolute ceiling for obsolete candidate bytes retained by catch-up.
    pub max_garbage_bytes: u64,
    /// Keep the original file if the compaction also repairs a damaged
    /// publication.
    pub preserve_recovery_input: bool,
}
impl Default for CompactionBudget {
    fn default() -> Self {
        Self {
            max_catch_up_bytes: 16 * 1024 * 1024,
            max_pause: Duration::from_millis(100),
            max_elapsed: Duration::from_secs(120),
            max_temporary_bytes: 64 * 1024 * 1024 * 1024,
            max_garbage_bytes: u64::MAX,
            preserve_recovery_input: false,
        }
    }
}
impl CompactionBudget {
    fn check_live_garbage(
        &self,
        garbage: u64,
        source_end: u64,
        candidate_end: u64,
        first_record: u64,
    ) -> Result<()> {
        const MAX_EXTRA_LIVE_GARBAGE_BYTES: u64 = 16 * 1024 * 1024;

        let ordinary_allowance = candidate_end.saturating_sub(first_record) / 20;
        // Keep a useful candidate when a live writer supersedes pages during
        // the copy. Before writing the replacement publication, budget at most
        // half the difference between the published and candidate extents.
        let net_savings = source_end.saturating_sub(candidate_end);
        let savings_allowance = (net_savings / 2).min(MAX_EXTRA_LIVE_GARBAGE_BYTES);
        let allowance = self
            .max_garbage_bytes
            .min(ordinary_allowance.max(savings_allowance));
        if garbage > allowance {
            return Err(Error::Limit("compaction live garbage allowance"));
        }
        Ok(())
    }
}
// The shared cancellation callback is boolean for copier/temporary APIs. Keep
// the observed cause so only their cooperative Interrupted error is reclassified;
// an unrelated OS Interrupted remains an I/O error even after a deadline elapsed.
struct CompactionFinishCancellation<'a> {
    caller: &'a dyn Fn() -> bool,
    pause_started: Instant,
    started: Instant,
    max_pause: Duration,
    max_elapsed: Duration,
    deadline_observed: std::cell::Cell<bool>,
}
impl CompactionFinishCancellation<'_> {
    fn cancelled(&self) -> bool {
        if (self.caller)() {
            return true;
        }
        let expired = self.pause_started.elapsed() > self.max_pause
            || self.started.elapsed() > self.max_elapsed;
        if expired {
            self.deadline_observed.set(true);
        }
        expired
    }
    fn interruption(&self) -> Error {
        if self.deadline_observed.get() {
            Error::Limit("compaction pause or elapsed work")
        } else {
            std::io::Error::from(std::io::ErrorKind::Interrupted).into()
        }
    }
    fn classify(&self, error: Error) -> Error {
        if self.deadline_observed.get()
            && matches!(&error, Error::Io(io) if io.kind() == std::io::ErrorKind::Interrupted)
        {
            self.interruption()
        } else {
            error
        }
    }
}
/// What a compaction did.
#[derive(Clone, Default, Debug)]
pub struct CompactionStatistics {
    /// Bytes of the initial copy.
    pub copied_bytes: u64,
    /// Bytes that were copied again because writers continued.
    pub catch_up_bytes: u64,
    /// Unused bytes in the new file.
    pub residual_garbage_bytes: u64,
    /// Time during which writers were excluded.
    pub pause_ns: u64,
    /// Time from the start.
    pub elapsed_ns: u64,
    /// Temporary files of the copy.
    pub copier_temporary: TemporaryIoStatistics,
    /// Temporary files of the validation.
    pub validation_temporary: TemporaryIoStatistics,
    /// Temporary files that track which objects stay.
    pub retention_temporary: TemporaryIoStatistics,
    /// Temporary files of the new file's index.
    pub target_index_temporary: TemporaryIoStatistics,
    /// Temporary files of the requested layout.
    pub layout_temporary: TemporaryIoStatistics,
    /// Largest temporary disk space in total.
    pub peak_aggregate_temporary_bytes: u64,
    /// Index bytes written while catching up.
    pub catch_up_index_write_bytes: u64,
    /// Slot bytes written while catching up.
    pub catch_up_slot_write_bytes: u64,
    /// All bytes written while catching up.
    pub catch_up_total_write_bytes: u64,
}
/// What remains of the file that a compaction replaced.
#[derive(Clone, Default, Debug)]
pub struct CompactionCleanupStatistics {
    /// Bytes that wait for removal.
    pub retained_inode_bytes: u64,
    /// The file that waits for removal.
    pub recovery_path: Option<PathBuf>,
    /// Why a removal failed.
    pub error: Option<String>,
}
struct PendingCompactionCleanup {
    path: PathBuf,
    bytes: u64,
    task: Option<std::thread::JoinHandle<Result<()>>>,
    error: Option<String>,
}
impl Drop for PendingCompactionCleanup {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
type CompactionProjector<'a> = dyn FnMut(
        &NativeReader,
        &mut NativeStore,
        &mut ClosureCopy,
        Option<ObjectRef>,
        &dyn Fn() -> bool,
    ) -> Result<ObjectRef>
    + 'a;

/// A compaction in progress. It copies while writers continue. Dropping it
/// leaves the original file as it is.
pub struct Compaction {
    source: NativeReader,
    source_path: PathBuf,
    recovery_backup: Option<PathBuf>,
    keep_recovery_backup: bool,
    target: NativeStore,
    copied: ClosureCopy,
    prepared: bool,
    temporary: PathBuf,
    active: Arc<std::sync::atomic::AtomicBool>,
    aggregate_temporary: temporary::Budget,
    layout_budget: temporary::Budget,
    plan_reservation: temporary::Reservation,
    bundle_reservation: temporary::Reservation,
    plan: File,
    plan_groups: u64,
    bundle_ranges: File,
    bundle_count: u64,
    ranges: CompactionRanges,
    retained: temporary::GraphTable,
    base_root: Option<ObjectRef>,
    source_base_root: Option<ObjectRef>,
    projected: bool,
    garbage: u64,
    budget: CompactionBudget,
    statistics: CompactionStatistics,
    started: Instant,
}
impl Drop for Compaction {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temporary);
        if !self.keep_recovery_backup
            && let Some(backup) = &self.recovery_backup
        {
            let _ = std::fs::remove_file(backup);
            let _ = sync_parent(backup);
        }
        self.active
            .store(false, std::sync::atomic::Ordering::Release);
    }
}
impl NativeStore {
    /// Start a compaction. Call [`Compaction::copy`], then
    /// [`Self::finish_compaction`].
    pub fn begin_compaction(&self) -> Result<Compaction> {
        self.check_writable()?;
        self.verify_current_path()?;
        if self.compaction_cleanup_statistics().retained_inode_bytes != 0 {
            return Err(Error::Busy);
        }
        if self
            .compaction_active
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(Error::Unsupported("compaction already active".into()));
        }
        let result = (|| {
            let source = self.pin()?;
            let incarnation = new_incarnation()?;
            // A candidate left by a killed process can carry a recycled
            // process ID and the same counter value. It is never ours.
            let mut attempts = 0;
            let (temporary, mut target) = loop {
                let temporary = self.path.with_extension(format!(
                    "sac1-compact-{}-{}",
                    std::process::id(),
                    next_file_identity()
                ));
                match Self::create_policy(&temporary, wire::Preamble::live(incarnation)?) {
                    Ok(target) => break (temporary, target),
                    Err(Error::Io(error))
                        if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 4096 =>
                    {
                        attempts += 1;
                    }
                    Err(error) => return Err(error),
                }
            };
            target.cache = self.cache.clone();
            target.io = self.io.clone();
            target.compression_level = self.compression_level;
            target.encode_threads = self.encode_threads;
            target.recent = DiskRefs::with_budget(
                self.recent.0.resident_limit(),
                target.recent.0.budget.clone(),
            );
            target.compaction_target = true;
            let budget = CompactionBudget::default();
            let aggregate = temporary::Budget::new(budget.max_temporary_bytes);
            target.temporary_extent = Some(aggregate.reserve(target.end)?);
            target.recent.0.budget.attach_aggregate(aggregate.clone())?;
            let copied = ClosureCopy::new()?;
            copied.attach_aggregate_budget(aggregate.clone())?;
            let retained = temporary::GraphTable::with_budget(
                temporary::GraphTable::RESIDENT_ENTRIES,
                temporary::Budget::child(temporary::MAX_DISK, aggregate.clone()),
            );
            let layout_budget = temporary::Budget::child(temporary::MAX_DISK, aggregate.clone());
            Ok(Compaction {
                source,
                source_path: self.path.clone(),
                recovery_backup: None,
                keep_recovery_backup: false,
                target,
                copied,
                prepared: false,
                temporary,
                active: self.compaction_active.clone(),
                plan_reservation: layout_budget.reserve(0)?,
                bundle_reservation: layout_budget.reserve(0)?,
                aggregate_temporary: aggregate,
                layout_budget,
                plan: tempfile::tempfile()?,
                plan_groups: 0,
                bundle_ranges: tempfile::tempfile()?,
                bundle_count: 0,
                ranges: CompactionRanges::default(),
                retained,
                base_root: None,
                source_base_root: None,
                projected: false,
                garbage: 0,
                budget,
                statistics: CompactionStatistics::default(),
                started: Instant::now(),
            })
        })();
        if result.is_err() {
            self.compaction_active
                .store(false, std::sync::atomic::Ordering::Release);
        }
        result
    }
    /// Exclude writers for a moment, copy what they added, and replace the
    /// file.
    pub fn finish_compaction(&mut self, job: Compaction) -> Result<()> {
        self.finish_compaction_pinned_cancellable(job, &|| false)
            .map(drop)
    }
    /// Like [`Self::finish_compaction`], and pin the result.
    pub fn finish_compaction_pinned(&mut self, job: Compaction) -> Result<NativeReader> {
        self.finish_compaction_pinned_cancellable(job, &|| false)
    }
    /// Like [`Self::finish_compaction_pinned`]. The original file stays if
    /// `cancelled` returns true before the replacement.
    pub fn finish_compaction_pinned_cancellable(
        &mut self,
        job: Compaction,
        cancelled: &impl Fn() -> bool,
    ) -> Result<NativeReader> {
        self.finish_compaction_with_projector(job, None, cancelled)
    }
    /// Finish a projected candidate prepared with
    /// [`Compaction::copy_projected_cancellable`]. The projector receives the
    /// latest admitted source pin and the previously published private candidate.
    /// It is skipped when the source Commit has not changed. Its writes, scratch,
    /// cancellation and strict graph checks share the ordinary cutover budgets.
    pub fn finish_compaction_projected_pinned_cancellable(
        &mut self,
        job: Compaction,
        projector: &mut impl FnMut(
            &NativeReader,
            &mut NativeStore,
            &mut ClosureCopy,
            Option<ObjectRef>,
            &dyn Fn() -> bool,
        ) -> Result<ObjectRef>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<NativeReader> {
        self.finish_compaction_with_projector(job, Some(projector), cancelled)
    }
    fn finish_compaction_with_projector(
        &mut self,
        mut job: Compaction,
        projector: Option<&mut CompactionProjector<'_>>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<NativeReader> {
        let started = Instant::now();
        let before = job.target.end;
        let index = job.target.recent.0.budget.clone();
        let copied = job.copied.temporary_budget();
        let retained = job.retained.budget.clone();
        let layout = job.layout_budget.clone();
        let index_before = index.statistics().write_bytes;
        let copied_before = copied.statistics().write_bytes;
        let retained_before = retained.statistics().write_bytes;
        let slot_before = job.target.publication_statistics().slot_write_bytes;
        let result = self.finish_compaction_inner(&mut job, projector, cancelled);
        if result.is_err() {
            job.statistics.catch_up_bytes = job.target.end.saturating_sub(before);
            job.statistics.copier_temporary = copied.statistics();
            job.statistics.target_index_temporary = index.statistics();
            job.statistics.retention_temporary = retained.statistics();
            job.statistics.layout_temporary = layout.statistics();
            job.statistics.peak_aggregate_temporary_bytes =
                job.aggregate_temporary.statistics().peak_reserved_bytes;
            job.statistics.catch_up_index_write_bytes =
                index.statistics().write_bytes - index_before + copied.statistics().write_bytes
                    - copied_before
                    + retained.statistics().write_bytes
                    - retained_before;
            job.statistics.catch_up_slot_write_bytes =
                job.target.publication_statistics().slot_write_bytes - slot_before;
            job.statistics.catch_up_total_write_bytes = job.statistics.catch_up_bytes
                + job.statistics.catch_up_index_write_bytes
                + job.statistics.catch_up_slot_write_bytes;
            job.statistics.pause_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            job.statistics.elapsed_ns =
                job.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        }
        self.last_compaction_attempt_statistics = Some(job.statistics.clone());
        result
    }
    fn finish_compaction_inner(
        &mut self,
        job: &mut Compaction,
        projector: Option<&mut CompactionProjector<'_>>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<NativeReader> {
        self.check_writable()?;
        self.verify_current_path()?;
        if !job.prepared {
            return Err(corrupt("compaction must be prepared"));
        }
        if job.projected != projector.is_some() {
            return Err(corrupt("compaction projection mode mismatch"));
        }
        if job.source.file_identity != self.file_identity {
            return Err(corrupt("compaction source identity changed"));
        }
        let start = Instant::now();
        let stop = CompactionFinishCancellation {
            caller: cancelled,
            pause_started: start,
            started: job.started,
            max_pause: job.budget.max_pause,
            max_elapsed: job.budget.max_elapsed,
            deadline_observed: std::cell::Cell::new(false),
        };
        let cancelled = || stop.cancelled();
        if cancelled() {
            return Err(stop.interruption());
        }
        let current = self
            .root()
            .ok_or_else(|| corrupt("compaction current root"))?;
        let before = job.target.end;
        let index_writes_before = job.target.temporary_statistics().write_bytes;
        let copier_writes_before = job.copied.temporary_statistics().write_bytes;
        let retention_writes_before = job.retained.budget.statistics().write_bytes;
        let slot_writes_before = job.target.publication_statistics().slot_write_bytes;
        job.target.set_file_byte_limit(
            before
                .checked_add(job.budget.max_catch_up_bytes)
                .ok_or(Error::Limit("compaction catch-up extent"))?
                .min(job.budget.max_temporary_bytes),
        )?;
        let copied = if let Some(projector) = projector {
            if job.source_base_root == Some(current.root) {
                job.base_root
                    .ok_or_else(|| corrupt("projected candidate root"))?
            } else {
                let latest = self.pin()?;
                let root = projector(
                    &latest,
                    &mut job.target,
                    &mut job.copied,
                    job.base_root,
                    &cancelled,
                )
                .map_err(|error| stop.classify(error))?;
                job.validate_projected_root(root, &cancelled)
                    .map_err(|error| stop.classify(error))?;
                root
            }
        } else {
            job.copied
                .copy_root_cancellable(self, &mut job.target, current.root, &cancelled)
                .map_err(|error| stop.classify(error))?
        };
        let mut catch_up = job.target.end - before;
        if catch_up > job.budget.max_catch_up_bytes
            || job.target.end > job.budget.max_temporary_bytes
        {
            return Err(Error::Limit("compaction catch-up bytes"));
        }
        // Adding the new root before releasing the old one preserves common
        // DAG reference counts, so unchanged subtrees never need a cutover scan.
        job.adjust_retained(copied, true, &cancelled)
            .map_err(|error| stop.classify(error))?;
        if let Some(base) = job.base_root {
            job.adjust_retained(base, false, &cancelled)
                .map_err(|error| stop.classify(error))?;
        }
        job.budget.check_live_garbage(
            job.garbage,
            current.committed_end,
            job.target.end,
            job.target.reader.first_record_offset(),
        )?;
        if cancelled() {
            return Err(stop.interruption());
        }
        if !job.projected {
            let control_roots = self
                .control_roots
                .iter()
                .map(|root| {
                    job.copied
                        .copied
                        .get(root.hash)?
                        .ok_or_else(|| corrupt("compaction control root not retained"))
                })
                .collect::<Result<Vec<_>>>()?;
            job.target.set_control_roots(&control_roots)?;
        }
        job.target.publish_commit(copied)?;
        catch_up = job.target.end - before;
        job.statistics.copier_temporary = job.copied.temporary_statistics();
        job.statistics.retention_temporary = job.retained.budget.statistics();
        job.statistics.target_index_temporary = job.target.temporary_statistics();
        job.statistics.layout_temporary = job.layout_budget.statistics();
        job.statistics.peak_aggregate_temporary_bytes =
            job.aggregate_temporary.statistics().peak_reserved_bytes;
        job.statistics.catch_up_index_write_bytes =
            job.statistics.target_index_temporary.write_bytes - index_writes_before
                + job.statistics.copier_temporary.write_bytes
                - copier_writes_before
                + job.statistics.retention_temporary.write_bytes
                - retention_writes_before;
        job.statistics.catch_up_slot_write_bytes =
            job.target.publication_statistics().slot_write_bytes - slot_writes_before;
        job.statistics.catch_up_total_write_bytes = catch_up
            + job.statistics.catch_up_index_write_bytes
            + job.statistics.catch_up_slot_write_bytes;
        if job.statistics.catch_up_total_write_bytes > job.budget.max_catch_up_bytes {
            return Err(Error::Limit("compaction catch-up physical writes"));
        }
        // A storage barrier may complete after the cooperative pause budget.
        // The candidate is still private, so retire it before visible replacement.
        if cancelled() {
            return Err(stop.interruption());
        }
        job.target.cache = self.cache.clone();
        let pinned = job.target.pin()?;
        let remap = Arc::new(ForwardRemap {
            copied: Mutex::new(std::mem::replace(&mut job.copied, ClosureCopy::new()?)),
            target_identity: job.target.file_identity,
            target: job.target.generation.clone(),
            _charge: MetadataReservation::new(
                self.cache.clone(),
                std::mem::size_of::<ForwardRemap>() + std::mem::size_of::<FileGeneration>() + 64,
            )?,
        });
        // Keep a durable name for the old recovery input across uncertain rename
        // outcomes. The inode lock and destination fence remain owned throughout.
        let backup = job
            .recovery_backup
            .clone()
            .ok_or_else(|| corrupt("compaction recovery input not prepared"))?;
        verify_file_path(&job.source.file, &backup)?;
        let retained_inode_bytes = self.file_len();
        if cancelled() {
            return Err(stop.interruption());
        }
        // From the rename attempt onward an error may leave either namespace
        // installed. Retain the durable recovery input in every such outcome.
        job.keep_recovery_backup = true;
        self.poisoned = true;
        std::fs::rename(&job.target.path, &self.path)?;
        sync_parent(&self.path)?;
        verify_file_path(job.target.file.get_mut().unwrap(), &self.path)?;
        let fence = self.fence.take();
        job.target.fence = fence;
        job.target.path = self.path.clone();
        job.target.cache = self.cache.clone();
        job.target.compaction_active = self.compaction_active.clone();
        // The caller may change append policy while the candidate is copying.
        job.target.compression_level = self.compression_level;
        job.target.encode_threads = self.encode_threads;
        *self.generation.next.lock().unwrap() = Some(remap);
        std::mem::swap(self, &mut job.target);
        self.poisoned = false;
        self.compaction_target = false;
        self.temporary_extent = None;
        self.recent.0.budget.detach_aggregate();
        self.max_file_bytes = job.target.max_file_bytes;
        if job.budget.preserve_recovery_input {
            self.recovery_preserved = Some(backup.clone());
        } else {
            let path = backup.clone();
            // The replacement is durably installed. Namespace garbage
            // collection owns exactly this unique old-inode recovery link.
            let spawned = std::thread::Builder::new()
                .name("sac1-cleanup".into())
                .spawn(move || {
                    std::fs::remove_file(&path)?;
                    sync_parent(&path)
                });
            let (task, error) = match spawned {
                Ok(task) => (Some(task), None),
                Err(error) => (None, Some(error.to_string())),
            };
            *self.compaction_cleanup.lock().unwrap() = Some(PendingCompactionCleanup {
                path: backup,
                bytes: retained_inode_bytes,
                task,
                error,
            });
            job.recovery_backup = None;
        }
        job.statistics.catch_up_bytes = catch_up;
        job.statistics.residual_garbage_bytes = job.garbage;
        job.statistics.pause_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        job.statistics.elapsed_ns = job.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last_compaction_statistics = Some(job.statistics.clone());
        Ok(pinned)
    }
    /// Compact in one call, within the default [`CompactionBudget`] except for
    /// its pause limit. To let writers continue during the copy, use
    /// [`Self::begin_compaction`] and [`Self::finish_compaction`].
    pub fn compact(&mut self) -> Result<()> {
        self.compact_within(CompactionBudget::default())
    }
    // No writer waits for the cutover: this call excludes them throughout. A
    // pause limit would only discard a complete candidate on a slow device.
    fn compact_within(&mut self, budget: CompactionBudget) -> Result<()> {
        let mut job = self.begin_compaction()?;
        job.set_budget(CompactionBudget {
            max_pause: budget.max_elapsed,
            ..budget
        })?;
        job.copy()?;
        self.finish_compaction(job)
    }
}
impl Compaction {
    /// Set the bounds. Possible before the copy only.
    pub fn set_budget(&mut self, budget: CompactionBudget) -> Result<()> {
        if self.prepared {
            return Err(corrupt("compaction already prepared"));
        }
        self.aggregate_temporary
            .set_limit(budget.max_temporary_bytes)?;
        self.target
            .set_file_byte_limit(budget.max_temporary_bytes)?;
        self.budget = budget;
        Ok(())
    }
    /// Progress so far.
    pub fn statistics(&self) -> &CompactionStatistics {
        &self.statistics
    }
    /// Temporary disk space in use.
    pub fn aggregate_temporary_bytes(&self) -> u64 {
        self.aggregate_temporary.used()
    }
    /// Length of the new file so far.
    pub fn candidate_file_bytes(&self) -> Result<u64> {
        Ok(self.target.file.lock().unwrap().metadata()?.len())
    }
    /// Place the named objects together. Possible before the copy only.
    pub fn set_layout(&mut self, layout: CompactionLayout) -> Result<()> {
        self.set_layout_iterator(layout.front, layout.bundles.into_iter().map(Ok))
    }
    /// Like [`Self::set_layout`], for more bundles than fit in memory.
    pub fn set_layout_iterator(
        &mut self,
        front: Vec<ObjectHash>,
        bundles: impl IntoIterator<Item = Result<Vec<ObjectHash>>>,
    ) -> Result<()> {
        if self.prepared {
            return Err(corrupt("compaction already prepared"));
        }
        let mut plan = tempfile::tempfile()?;
        let mut reservation = self.layout_budget.reserve(0)?;
        let mut groups = 0u64;
        for group in std::iter::once(Ok(front)).chain(bundles) {
            let group = group?;
            let span = (group.len() as u64)
                .checked_mul(32)
                .and_then(|n| n.checked_add(8))
                .ok_or(Error::Limit("compaction plan bytes"))?;
            reservation.grow_to(
                plan.stream_position()?
                    .checked_add(span)
                    .ok_or(Error::Limit("compaction plan bytes"))?,
            )?;
            plan.write_all(&(group.len() as u64).to_le_bytes())?;
            for hash in group {
                plan.write_all(&hash.0)?;
            }
            self.layout_budget.wrote(span);
            groups = groups
                .checked_add(1)
                .ok_or(Error::Limit("compaction groups"))?;
            if plan.stream_position()? > self.budget.max_temporary_bytes {
                return Err(Error::Limit("compaction plan bytes"));
            }
        }
        self.plan = plan;
        self.plan_reservation = reservation;
        self.plan_groups = groups;
        Ok(())
    }
    /// Where the objects of the front ended up.
    pub fn layout_front_ranges(&self) -> &[ReadRequest] {
        &self.ranges.front
    }
    /// Where each bundle ended up.
    pub fn layout_bundle_ranges(&self) -> impl Iterator<Item = Result<ReadRequest>> + '_ {
        (0..self.bundle_count).map(|i| {
            let mut row = [0; 12];
            read_at(&self.bundle_ranges, &mut row, i * 12)?;
            self.layout_budget.read(12);
            Ok(ReadRequest {
                offset: u64::from_le_bytes(row[..8].try_into().unwrap()),
                length: u32::from_le_bytes(row[8..].try_into().unwrap()),
            })
        })
    }
    /// Both kinds of ranges, for at most 4,096 bundles.
    pub fn layout_ranges(&self) -> Result<CompactionRanges> {
        if self.bundle_count > 4096 {
            return Err(Error::Limit("collected layout ranges"));
        }
        Ok(CompactionRanges {
            front: self.ranges.front.clone(),
            bundles: self.layout_bundle_ranges().collect::<Result<Vec<_>>>()?,
        })
    }
    /// Copy everything that the publication reaches. Writers can continue.
    pub fn copy(&mut self) -> Result<()> {
        self.copy_cancellable(|| false)
    }
    /// Like [`Self::copy`], and stops when `cancelled` returns true.
    pub fn copy_cancellable(&mut self, cancelled: impl Fn() -> bool) -> Result<()> {
        let outcome = self.copy_inner_cancellable(cancelled);
        self.statistics.copier_temporary = self.copied.temporary_statistics();
        self.statistics.retention_temporary = self.retained.budget.statistics();
        self.statistics.target_index_temporary = self.target.temporary_statistics();
        self.statistics.layout_temporary = self.layout_budget.statistics();
        self.statistics.peak_aggregate_temporary_bytes =
            self.aggregate_temporary.statistics().peak_reserved_bytes;
        outcome
    }
    /// Prepare an application-projected candidate without copying the source
    /// Commit's entire closure. The callback selects immutable component closures
    /// through the supplied bounded copier and authors a fresh Commit in target.
    /// `previous` is None initially and Some(candidate Commit) during catch-up.
    /// It must configure target control roots and poll cancellation during work.
    /// No old locality plan is applied: it may name deliberately pruned objects.
    /// Errors leave the source publication unchanged; this job should be dropped.
    pub fn copy_projected_cancellable(
        &mut self,
        projector: &mut impl FnMut(
            &NativeReader,
            &mut NativeStore,
            &mut ClosureCopy,
            Option<ObjectRef>,
            &dyn Fn() -> bool,
        ) -> Result<ObjectRef>,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        if self.prepared {
            return if self.projected {
                Ok(())
            } else {
                Err(corrupt("compaction projection mode mismatch"))
            };
        }
        self.projected = true;
        let outcome = self.copy_inner_with_projector(Some(projector), cancelled);
        self.statistics.copier_temporary = self.copied.temporary_statistics();
        self.statistics.retention_temporary = self.retained.budget.statistics();
        self.statistics.target_index_temporary = self.target.temporary_statistics();
        self.statistics.layout_temporary = self.layout_budget.statistics();
        self.statistics.peak_aggregate_temporary_bytes =
            self.aggregate_temporary.statistics().peak_reserved_bytes;
        outcome
    }
    /// Rebase an ordinary prepared candidate from a newer immutable source pin
    /// without holding the writer's cutover fence. The source must name the same
    /// admitted file incarnation and may not move backward. Copying and private
    /// publication use the preparation elapsed/temporary/garbage quotas; the
    /// final `finish_compaction` still enforces its catch-up and pause limits.
    /// A concurrent consumer should copy, refresh from its latest pin off-lock,
    /// then finish under its writer fence. Discard this job after any error.
    pub fn refresh_cancellable(
        &mut self,
        source: &NativeReader,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let outcome = self.refresh_inner(source, None, &cancelled);
        self.statistics.copier_temporary = self.copied.temporary_statistics();
        self.statistics.retention_temporary = self.retained.budget.statistics();
        self.statistics.target_index_temporary = self.target.temporary_statistics();
        self.statistics.layout_temporary = self.layout_budget.statistics();
        self.statistics.peak_aggregate_temporary_bytes =
            self.aggregate_temporary.statistics().peak_reserved_bytes;
        self.statistics.elapsed_ns = self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        outcome
    }
    /// Rebase a prepared projected candidate to a newer immutable source pin
    /// before taking the writer's cutover fence. This preparation work uses the
    /// existing elapsed, aggregate temporary and garbage quotas, not the final
    /// catch-up byte/pause allowance. The final fence still handles only its
    /// bounded last delta. Errors leave the source unchanged; discard this job.
    pub fn refresh_projected_cancellable(
        &mut self,
        source: &NativeReader,
        projector: &mut impl FnMut(
            &NativeReader,
            &mut NativeStore,
            &mut ClosureCopy,
            Option<ObjectRef>,
            &dyn Fn() -> bool,
        ) -> Result<ObjectRef>,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let outcome = self.refresh_inner(source, Some(projector), &cancelled);
        self.statistics.copier_temporary = self.copied.temporary_statistics();
        self.statistics.retention_temporary = self.retained.budget.statistics();
        self.statistics.target_index_temporary = self.target.temporary_statistics();
        self.statistics.layout_temporary = self.layout_budget.statistics();
        self.statistics.peak_aggregate_temporary_bytes =
            self.aggregate_temporary.statistics().peak_reserved_bytes;
        self.statistics.elapsed_ns = self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        outcome
    }
    fn refresh_inner(
        &mut self,
        source: &NativeReader,
        projector: Option<&mut CompactionProjector<'_>>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        if !self.prepared || self.projected != projector.is_some() {
            return Err(corrupt(
                "compaction refresh preparation or projection mode mismatch",
            ));
        }
        if source.file_identity != self.source.file_identity
            || source.reader.committed_end() < self.source.reader.committed_end()
        {
            return Err(corrupt(
                "compaction refresh source identity or extent changed",
            ));
        }
        verify_file_path(&source.file, &self.source_path)?;
        let start = self.started;
        let elapsed = self.budget.max_elapsed;
        let cancelled = || cancelled() || start.elapsed() > elapsed;
        if cancelled() {
            return Err(Error::Limit("compaction elapsed work"));
        }
        let publication = source
            .root()
            .ok_or_else(|| corrupt("empty compaction refresh source"))?;
        if self.source_base_root == Some(publication.root) {
            return Ok(());
        }
        let next_source = NativeReader::from_pinned(
            #[cfg(unix)]
            source.lease.as_ref().map(|lease| lease.domain().clone()),
            source.file.try_clone()?,
            source.reader.clone(),
            source.cache.clone(),
            source.file_identity,
            source.generation.clone(),
            source.io.clone(),
        )?;
        self.target
            .set_file_byte_limit(self.budget.max_temporary_bytes)?;
        let root = if let Some(projector) = projector {
            let root = projector(
                source,
                &mut self.target,
                &mut self.copied,
                self.base_root,
                &cancelled,
            )?;
            self.validate_projected_root(root, &cancelled)?;
            root
        } else {
            self.copied.copy_root_cancellable(
                source,
                &mut self.target,
                publication.root,
                &cancelled,
            )?
        };
        // Add before releasing the prior root: shared DAG components are not
        // rescanned and every now-obsolete physical byte remains charged.
        self.adjust_retained(root, true, &cancelled)?;
        if let Some(previous) = self.base_root {
            self.adjust_retained(previous, false, &cancelled)?;
        }
        self.budget.check_live_garbage(
            self.garbage,
            publication.committed_end,
            self.target.end,
            self.target.reader.first_record_offset(),
        )?;
        if cancelled() {
            return Err(Error::Limit("compaction elapsed work"));
        }
        verify_file_path(&source.file, &self.source_path)?;
        self.target.publish_commit(root)?;
        if cancelled() {
            return Err(Error::Limit("compaction elapsed work"));
        }
        self.source = next_source;
        self.source_base_root = Some(publication.root);
        self.base_root = Some(root);
        self.statistics.copied_bytes = self.target.end - self.target.reader.first_record_offset();
        self.statistics.residual_garbage_bytes = self.garbage;
        Ok(())
    }
    fn copy_inner_cancellable(&mut self, cancelled: impl Fn() -> bool) -> Result<()> {
        if self.projected {
            return Err(corrupt("compaction projection mode mismatch"));
        }
        self.copy_inner_with_projector(None, cancelled)
    }
    fn copy_inner_with_projector(
        &mut self,
        projector: Option<&mut CompactionProjector<'_>>,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        if self.prepared {
            return Ok(());
        }
        let start = self.started;
        let elapsed = self.budget.max_elapsed;
        let cancelled = || cancelled() || start.elapsed() > elapsed;
        let Some(publication) = self.source.root() else {
            return Err(corrupt("empty compaction source"));
        };
        // Build the optional locality plan's source lookup without an in-memory
        // object census. All physical occurrences are checked by ClosureCopy.
        if self.plan_groups > 0 && projector.is_none() {
            let mut sources = DiskRefs::with_budget(
                temporary::GraphTable::RESIDENT_ENTRIES,
                self.layout_budget.clone(),
            );
            let mut seen = temporary::GraphTable::with_budget(
                temporary::GraphTable::RESIDENT_ENTRIES,
                self.layout_budget.clone(),
            );
            let mut stack = DiskStack::with_budget(256, self.layout_budget.clone())?;
            stack.push(publication.root, false)?;
            while let Some((r, _)) = stack.pop()? {
                if cancelled() {
                    return Err(Error::Limit("compaction elapsed work"));
                }
                if seen.get(&spill::encode_ref(r))?.is_some() {
                    continue;
                }
                seen.insert_cancellable(&spill::encode_ref(r), &[], &cancelled)?;
                let object = self.source.get_shared(r)?;
                self.copied.mark_validated(r, &cancelled)?;
                sources.insert_cancellable(r, &cancelled)?;
                for child in &object.children {
                    stack.push(*child, false)?;
                }
            }
            self.plan.seek(SeekFrom::Start(0))?;
            for group in 0..self.plan_groups {
                let mut count = [0; 8];
                self.plan.read_exact(&mut count)?;
                self.layout_budget.read(8);
                let count = u64::from_le_bytes(count);
                let first = self.target.end;
                for _ in 0..count {
                    let mut hash = [0; 32];
                    self.plan.read_exact(&mut hash)?;
                    self.layout_budget.read(32);
                    let source = sources
                        .get(ObjectHash(hash))?
                        .ok_or_else(|| corrupt("layout names unreachable object"))?;
                    self.copied.copy_root_cancellable(
                        &self.source,
                        &mut self.target,
                        source,
                        &cancelled,
                    )?;
                    if self.target.end > self.budget.max_temporary_bytes {
                        return Err(Error::Limit("compaction bytes"));
                    }
                }
                let range = ReadRequest {
                    offset: first,
                    length: u32::try_from(self.target.end - first)
                        .map_err(|_| Error::Limit("layout group bytes"))?,
                };
                if group == 0 {
                    self.ranges.front.push(range);
                } else {
                    let mut row = range.offset.to_le_bytes().to_vec();
                    row.extend(range.length.to_le_bytes());
                    self.bundle_reservation.grow_to(
                        (self.bundle_count + 1)
                            .checked_mul(12)
                            .ok_or(Error::Limit("compaction layout ranges"))?,
                    )?;
                    self.bundle_ranges.write_all(&row)?;
                    self.layout_budget.wrote(row.len() as u64);
                    self.bundle_count += 1;
                }
            }
        }
        let root = if let Some(projector) = projector {
            let root = projector(
                &self.source,
                &mut self.target,
                &mut self.copied,
                None,
                &cancelled,
            )?;
            self.validate_projected_root(root, &cancelled)?;
            root
        } else {
            let root = self.copied.copy_root_cancellable(
                &self.source,
                &mut self.target,
                publication.root,
                &cancelled,
            )?;
            let (_, temporary) = validate_closure_tracked(
                &self.target,
                Some(root),
                &cancelled,
                Some(self.aggregate_temporary.clone()),
            )?;
            self.statistics.validation_temporary = temporary;
            root
        };
        self.source_base_root = Some(publication.root);
        self.base_root = Some(root);
        self.adjust_retained(root, true, &cancelled)?;
        // Install and synchronize the private candidate before obtaining the
        // foreground cutover interval. Catch-up still publishes the new head
        // with the ordinary two durability barriers while the writer is held.
        self.target.publish_commit(root)?;
        if cancelled() {
            return Err(Error::Limit("compaction elapsed work"));
        }
        verify_file_path(&self.source.file, &self.source_path)?;
        // A preserved recovery input from an earlier interrupted writer keeps
        // its name. The process-local counter restarts in every process, so
        // an existing name means "taken", never "ours": choose another one.
        let mut attempts = 0;
        let backup = loop {
            let candidate = self
                .source_path
                .with_extension(format!("sac1-recovery-{}", next_file_identity()));
            match std::fs::hard_link(&self.source_path, &candidate) {
                Ok(()) => break candidate,
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 4096 =>
                {
                    attempts += 1;
                }
                Err(error) => return Err(error.into()),
            }
        };
        self.recovery_backup = Some(backup.clone());
        verify_file_path(&self.source.file, &backup)?;
        sync_parent(&backup)?;
        self.statistics.copied_bytes = self.target.end - self.target.reader.first_record_offset();
        self.statistics.copier_temporary = self.copied.temporary_statistics();
        self.statistics.retention_temporary = self.retained.budget.statistics();
        self.statistics.target_index_temporary = self.target.temporary_statistics();
        self.prepared = true;
        Ok(())
    }
    // Physical validation keys (44 bytes) are disjoint from canonical retention
    // counts (32 bytes). Immutable previously checked target occurrences stop the
    // catch-up traversal; newly authored parents and every new locator are checked.
    fn validate_projected_root(
        &mut self,
        root: ObjectRef,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        if self.target.get_verified_shared(root)?.kind != 1 {
            return Err(corrupt("projected compaction must return Commit"));
        }
        let mut stack = DiskStack::with_budget(256, self.retained.budget.clone())?;
        stack.push(root, false)?;
        while let Some((reference, expanded)) = stack.pop()? {
            if cancelled() {
                return Err(Error::Limit("compaction pause or elapsed work"));
            }
            let key = spill::encode_ref(reference);
            if self.retained.get(&key)?.is_some() {
                continue;
            }
            if expanded {
                self.retained.insert_cancellable(&key, &[], cancelled)?;
                continue;
            }
            let object = self.target.get_verified_shared(reference)?;
            validate_core_edges(&object, |child| {
                if cancelled() {
                    return Err(Error::Limit("compaction pause or elapsed work"));
                }
                self.target.get_verified_shared(child)
            })?;
            stack.push(reference, true)?;
            for child in object.children.iter().rev() {
                if child
                    .address
                    .offset
                    .checked_add(u64::from(child.address.length))
                    .is_none_or(|end| end > reference.address.offset)
                {
                    return Err(corrupt("closure child locator is not backward"));
                }
                stack.push(*child, false)?;
            }
        }
        Ok(())
    }
    fn adjust_retained(
        &mut self,
        root: ObjectRef,
        add: bool,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let mut stack = DiskStack::with_budget(256, self.retained.budget.clone())?;
        stack.push(root, false)?;
        while let Some((r, _)) = stack.pop()? {
            if cancelled() {
                return Err(Error::Limit("compaction pause or elapsed work"));
            }
            let previous = self.retained.get(&r.hash.0)?;
            let count = previous
                .as_ref()
                .map_or(0, |v| u64::from_le_bytes(v[..8].try_into().unwrap()));
            let next = if add {
                count.checked_add(1)
            } else {
                count.checked_sub(1)
            }
            .ok_or_else(|| corrupt("compaction reference count"))?;
            self.retained
                .insert_cancellable(&r.hash.0, &next.to_le_bytes(), cancelled)?;
            if add && count > 0 || !add && next > 0 {
                continue;
            }
            let reference = if self.projected {
                r
            } else {
                self.copied
                    .copied
                    .get(r.hash)?
                    .ok_or_else(|| corrupt("compaction copied reference"))?
            };
            if add && previous.is_some() {
                self.garbage = self
                    .garbage
                    .checked_sub(reference.address.length as u64)
                    .ok_or_else(|| corrupt("compaction garbage count"))?;
            } else if !add {
                self.garbage = self
                    .garbage
                    .checked_add(reference.address.length as u64)
                    .ok_or(Error::Limit("compaction garbage bytes"))?;
            }
            if self.copied.has_no_children(r.hash)? {
                continue;
            }
            let object = self.target.get_shared(reference)?;
            for child in &object.children {
                stack.push(*child, false)?;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests;
