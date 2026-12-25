//! Who uses a live file, and which of its publications they read.
//!
//! This is written down nowhere. Everyone who uses the file has locks on ranges
//! of the file itself, far beyond its end, where no data can be:
//!
//! | Offset from `BASE` | Locked by |
//! | --- | --- |
//! | 0 | The writer, exclusively |
//! | 1 | Admission and validation share it. Maintenance has it exclusively |
//! | 8 + E + K | Readers share it. `E` is the end of the publication that they read, a multiple of 8. `K` is 1, or 0 for a reader of the unpublished prefix up to `E` |
//!
//! Maintenance asks the system which of the last kind are locked, and so learns
//! what it must keep. The locks belong to the open file description. They work
//! through hard links and for readers of a replaced file, and the system ends
//! them when a process is killed. There is nothing to clean up.
//!
//! A lock never excludes its own description. A [`Domain`] is therefore the only
//! owner of the locks of its description, and counts them. Two domains must not
//! share a description, see [`own_description`].
use super::platform::{RangeLock, lock_range, locked_range};
use super::*;
use std::os::unix::fs::MetadataExt;

const BASE: u64 = 1 << 62;
const WRITER: u64 = BASE;
const GATE: u64 = BASE + 1;
const PINS: u64 = BASE + 8;
/// The last offset that a lock can have is one less.
const END: u64 = i64::MAX as u64;

/// The locks of one open file description: of a store and its pins, or of an
/// independent reader.
pub(super) struct Domain {
    file: File,
    held: Mutex<Held>,
    // False if the filesystem has no such locks. Nobody can do maintenance
    // there, so readers are safe without them.
    registered: bool,
    // Closing a copy of the descriptor in a forked process must not unlock what
    // the parent uses.
    process: u32,
}
#[derive(Default)]
struct Held {
    writer: bool,
    admitted: usize,
    maintained: bool,
    pins: BTreeMap<u64, usize>,
}
impl Domain {
    /// `file` must not share its description with another domain.
    pub(super) fn enter(file: &File) -> Result<Arc<Self>> {
        earlier::tidy_sometimes();
        let file = file.try_clone()?;
        earlier::exclude_writer(&file)?;
        // Every user can share this for a moment, except during maintenance.
        let registered = match lock_range(&file, RangeLock::Free, WRITER, 1) {
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => false,
            result => result.map(|()| true)?,
        };
        Ok(Arc::new(Self {
            file,
            held: Mutex::default(),
            registered,
            process: std::process::id(),
        }))
    }
    fn lock(&self, kind: RangeLock, at: u64) -> Result<()> {
        match lock_range(&self.file, kind, at, 1) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Err(Error::Busy),
            result => Ok(result?),
        }
    }
    fn unlock(&self, at: u64) {
        if self.registered && self.process == std::process::id() {
            // There is nothing further to do about a failure. The lock ends
            // with the last descriptor.
            let _ = lock_range(&self.file, RangeLock::Free, at, 1);
        }
    }
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|error| error.into_inner())
    }
    /// Exclude other writers of the file.
    pub(super) fn writer(self: &Arc<Self>) -> Result<Writer> {
        let mut held = self.held();
        if held.writer {
            return Err(Error::Busy);
        }
        if self.registered {
            self.lock(RangeLock::Exclusive, WRITER)?;
        } else if platform::RANGE_LOCKS {
            return Err(Error::Unsupported(
                "this filesystem cannot lock a file, so it cannot exclude other writers".into(),
            ));
        } else {
            self.file.try_lock().map_err(lock::lock_error)?;
        }
        held.writer = true;
        Ok(Writer(self.clone()))
    }
    /// Keep maintenance out, or everyone who is being admitted or validates.
    pub(super) fn gate(self: &Arc<Self>, exclusive: bool) -> Result<Gate> {
        let mut held = self.held();
        if held.maintained || exclusive && held.admitted > 0 {
            return Err(Error::Busy);
        }
        let mut earlier = None;
        if exclusive {
            if !self.registered {
                return Err(Error::Unsupported(
                    "same-file maintenance needs locks on ranges of the file".into(),
                ));
            }
            self.lock(RangeLock::Exclusive, GATE)?;
            earlier = earlier::exclude_readers(&self.file).inspect_err(|_| self.unlock(GATE))?;
            held.maintained = true;
        } else {
            if self.registered && held.admitted == 0 {
                self.lock(RangeLock::Shared, GATE)?;
            }
            held.admitted += 1;
        }
        Ok(Gate {
            domain: self.clone(),
            earlier,
        })
    }
    fn pin(&self, key: u64) -> Result<()> {
        let mut held = self.held();
        if self.registered && !held.pins.contains_key(&key) {
            self.lock(RangeLock::Shared, key)?;
        }
        *held.pins.entry(key).or_default() += 1;
        Ok(())
    }
    fn unpin(&self, key: u64) {
        let mut held = self.held();
        if let Some(count) = held.pins.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                held.pins.remove(&key);
                self.unlock(key);
            }
        }
    }
}
impl Drop for Domain {
    fn drop(&mut self) {
        if self.process == std::process::id() {
            earlier::admit_writer(&self.file);
        }
    }
}
/// The right to write the file.
pub(super) struct Writer(Arc<Domain>);
impl Drop for Writer {
    fn drop(&mut self) {
        let mut held = self.0.held();
        held.writer = false;
        if platform::RANGE_LOCKS {
            self.0.unlock(WRITER);
        } else if self.0.process == std::process::id() {
            let _ = self.0.file.unlock();
        }
    }
}
/// Admission or maintenance in progress.
pub(super) struct Gate {
    domain: Arc<Domain>,
    earlier: Option<earlier::Excluded>,
}
impl Gate {
    /// Look for readers of earlier builds once more.
    pub(super) fn exclude_late_readers(&mut self) -> Result<()> {
        if self.earlier.is_none() {
            self.earlier = earlier::exclude_readers(&self.domain.file)?;
        }
        Ok(())
    }
}
impl Drop for Gate {
    fn drop(&mut self) {
        let mut held = self.domain.held();
        if held.maintained {
            held.maintained = false;
        } else {
            held.admitted -= 1;
            if held.admitted > 0 {
                return;
            }
        }
        self.domain.unlock(GATE);
    }
}
/// Keeps what one reader needs from being reclaimed.
pub(super) struct Lease {
    domain: Arc<Domain>,
    key: u64,
}
impl Lease {
    pub(super) fn register(domain: &Arc<Domain>, reader: &Reader) -> Result<Self> {
        let _gate = domain.gate(false)?;
        if maintenance::is_interrupted(&domain.file)? {
            return Err(Error::RecoveryRequired);
        }
        let key = Self::key(reader)?;
        domain.pin(key)?;
        Ok(Self {
            domain: domain.clone(),
            key,
        })
    }
    fn key(reader: &Reader) -> Result<u64> {
        let end = reader.committed_end();
        if !end.is_multiple_of(8) {
            return Err(corrupt("publication alignment"));
        }
        PINS.checked_add(end)
            .filter(|key| *key < END - 1)
            .map(|key| key + u64::from(reader.publication.is_some()))
            .ok_or(Error::Limit("file extent"))
    }
    /// Register for the publication that the reader has advanced to.
    pub(super) fn refresh(&mut self, reader: &Reader) -> Result<()> {
        let key = Self::key(reader)?;
        let _gate = self.domain.gate(false)?;
        self.domain.pin(key)?;
        self.domain.unpin(std::mem::replace(&mut self.key, key));
        Ok(())
    }
    pub(super) fn domain(&self) -> &Arc<Domain> {
        &self.domain
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.domain.unpin(self.key);
    }
}
/// What the current readers need: the roots of their publications, and the end
/// of the prefix that readers without a publication use. The caller has the
/// gate exclusively, so nobody registers meanwhile.
pub(super) fn roots(
    domain: &Domain,
    header: &wire::Preamble,
    max: u64,
) -> Result<(Vec<ObjectRef>, u64)> {
    let mut keys: std::collections::BTreeSet<u64> = domain.held().pins.keys().copied().collect();
    // The system names any lock in a range, not the first one. Look again on
    // both sides of it.
    let mut ranges = vec![(PINS, END)];
    while let Some((start, end)) = ranges.pop() {
        if start >= end {
            continue;
        }
        let Some((first, length)) = locked_range(&domain.file, start, end - start)? else {
            continue;
        };
        // One description can have both keys of an extent. Whoever has more
        // than that is not one of us.
        if first < start || length > 2 {
            return Err(Error::Busy);
        }
        keys.extend(first..first + length);
        if keys.len() as u64 > max {
            return Err(Error::Limit("active native readers"));
        }
        ranges.push((start, first));
        ranges.push((first + length, end));
    }
    let mut roots = Vec::new();
    let mut protected = 0;
    let length = domain.file.metadata()?.len();
    for key in keys {
        let (end, published) = ((key - PINS) & !7, (key - PINS) & 7);
        match published {
            0 => protected = protected.max(end),
            1 => {
                let at = end
                    .checked_sub(wire::TRAILER_SIZE as u64)
                    .ok_or_else(|| corrupt("reader registration"))?;
                let mut bytes = [0; wire::TRAILER_SIZE];
                read_at(&domain.file, &mut bytes, at)?;
                roots.push(wire::Trailer::decode(&bytes, header, at, length)?.commit);
            }
            _ => return Err(corrupt("reader registration")),
        }
    }
    Ok((roots, protected))
}
/// A descriptor of the same file that shares its description with nobody. The
/// caller can have other copies of `file`, for example in another reader. Both
/// would own the same locks, and the first one to close would end them.
pub(super) fn own_description(file: File) -> Result<File> {
    if let Some(own) = reopen(&file, false)? {
        return Ok(own);
    }
    // Nobody can do maintenance on a file without a name, or without locks.
    if file.metadata()?.nlink() == 0 || !platform::RANGE_LOCKS {
        return Ok(file);
    }
    Err(Error::Unsupported(
        "a reader of this live file cannot register through the given descriptor; \
         open the file by its path"
            .into(),
    ))
}
/// Open the same file once more, if the system permits it.
pub(super) fn reopen(file: &File, writable: bool) -> Result<Option<File>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let path = {
        use std::os::fd::AsRawFd;
        Some(PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd())))
    };
    #[cfg(target_vendor = "apple")]
    let path = {
        use std::os::unix::ffi::OsStringExt;
        let path = rustix::fs::getpath(file).ok();
        path.map(|path| PathBuf::from(std::ffi::OsString::from_vec(path.into_bytes())))
    };
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    let path: Option<PathBuf> = None;
    let Some(own) = path.and_then(|path| options(writable).open(path).ok()) else {
        return Ok(None);
    };
    let (named, given) = (own.metadata()?, file.metadata()?);
    let same = (named.dev(), named.ino()) == (given.dev(), given.ino());
    Ok(same.then_some(own))
}
#[cfg(test)]
mod tests;
