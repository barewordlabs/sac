//! Earlier prerelease builds had a directory for each live file,
//! `~/.sac-native/<device>-<inode>`. Their readers registered there, and their
//! same-file maintenance kept its journal there. They do not know the locks in
//! [`super::leases`], and this module keeps both from harming each other. It
//! also removes what those builds left, until nothing of it remains.
//!
//! A directory has a `gate`, which is locked during admission and maintenance, a
//! locked `pin-*` file for each reader, and `manifest` or `reuse` while a journal
//! is pending. This build never creates any of it.
//!
//! Nobody asked for the removal, so it has to be right in every case. A
//! directory goes only if all of this is certain, and stays otherwise:
//!
//! - It is a private directory of this user on a local disk, where locks work.
//! - Its archive is gone, or nobody has used the directory for a day.
//! - Nobody has a lock in it. A lock that cannot be tested counts as held.
//! - It has no journal and nothing else that is unknown.
//!
//! The last three are checked while the gate is locked, for the directory that is
//! open. So nobody can register in it, and a new directory with the same name
//! is never taken for the old one.
//!
//! Everything goes through open directories and never follows a link, so nothing
//! outside can be reached. The gate stays locked to the end and goes last, so a
//! crash leaves a smaller directory that is as valid as before.
use super::*;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat, unlinkat};
use rustix::io::Errno;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

fn base() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(PathBuf::from(home).join(".sac-native"))
}
fn name_of(file: &File) -> Result<String> {
    let row = file.metadata()?;
    Ok(format!("{}-{}", row.dev(), row.ino()))
}
/// Treat a missing file or directory as an answer.
fn found<T>(result: rustix::io::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(std::io::Error::from(error).into()),
    }
}
/// Open a directory if it is one that an earlier build of this user can have
/// used. They refuse a link, and a directory of someone else or for others.
fn open_private(parent: impl AsFd, name: impl rustix::path::Arg) -> Result<Option<File>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = match openat(parent, name, flags, Mode::empty()) {
        Err(Errno::NOTDIR | Errno::LOOP | Errno::ACCESS | Errno::PERM) => None,
        result => found(result)?,
    };
    let Some(dir) = dir.map(File::from) else {
        return Ok(None);
    };
    let row = dir.metadata()?;
    let private = row.uid() == platform::uid() && row.mode() & 0o077 == 0;
    Ok(private.then_some(dir))
}
/// The directory of a file.
fn open_directory(base: &Path, file: &File) -> Result<Option<File>> {
    match open_private(CWD, base)? {
        Some(base) => open_private(&base, name_of(file)?),
        None => Ok(None),
    }
}
/// Open a regular file without waiting for anything.
fn open_regular(dir: &File, name: impl rustix::path::Arg, flags: OFlags) -> Result<Option<File>> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let Some(file) = found(openat(dir, name, flags, Mode::RUSR | Mode::WUSR))? else {
        return Ok(None);
    };
    let file = File::from(file);
    if !file.metadata()?.is_file() {
        return Err(corrupt("directory of an earlier build"));
    }
    Ok(Some(file))
}

/// Writers of earlier builds lock the whole file. On macOS that conflicts with
/// every lock on a range of it. Linux keeps the two kinds apart, so everyone
/// also shares the lock on the whole file there.
pub(super) fn exclude_writer(file: &File) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if has_separate_locks(file) {
        return file.try_lock_shared().map_err(lock::lock_error);
    }
    let _ = file;
    Ok(())
}
pub(super) fn admit_writer(file: &File) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if has_separate_locks(file) {
        let _ = file.unlock();
    }
    let _ = file;
}
/// Network filesystems turn a lock on the whole file into one on all its ranges.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn has_separate_locks(file: &File) -> bool {
    const NFS: u32 = 0x6969;
    const SMB: u32 = 0xfe53_4d42;
    const CIFS: u32 = 0xff53_4d42;
    rustix::fs::fstatfs(file).is_ok_and(|row| ![NFS, SMB, CIFS].contains(&(row.f_type as u32)))
}

/// Keeps readers of earlier builds from being admitted.
pub(super) struct Excluded {
    _gate: FileLock,
}
/// Fail if a reader of an earlier build uses the file. One that opens the file
/// later reads its first page after this check: it finds the current publication,
/// which online reclamation keeps, or the note of an in-place compaction, which
/// it rejects.
pub(super) fn exclude_readers(file: &File) -> Result<Option<Excluded>> {
    base().map_or(Ok(None), |base| exclude_readers_in(&base, file))
}
fn exclude_readers_in(base: &Path, file: &File) -> Result<Option<Excluded>> {
    let Some(dir) = open_directory(base, file)? else {
        return Ok(None);
    };
    let Some(gate) = open_regular(&dir, "gate", OFlags::RDWR)? else {
        return Ok(None);
    };
    let gate = FileLock::exclusive(gate)?;
    for entry in rustix::fs::Dir::read_from(&dir).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        if is_registration(entry.file_name().to_bytes()) {
            drop(lock_registration(&dir, entry.file_name())?);
        }
    }
    Ok(Some(Excluded { _gate: gate }))
}
/// A file that its user keeps locked.
fn is_registration(name: &[u8]) -> bool {
    name == b"users" || name.starts_with(b"pin-")
}
/// Lock the file of a user that is gone. This fails if the user is not, and also
/// if that is unknown for any reason.
fn lock_registration(dir: &File, name: &std::ffi::CStr) -> Result<Option<FileLock>> {
    let file = open_regular(dir, name, OFlags::RDONLY)?;
    file.map(FileLock::exclusive).transpose()
}

/// Fail if an earlier build was interrupted while it changed this file. Only
/// that build can read its journal.
pub(super) fn check_journal(file: &File) -> Result<()> {
    base().map_or(Ok(()), |base| check_journal_in(&base, file))
}
fn check_journal_in(base: &Path, file: &File) -> Result<()> {
    let Some(dir) = open_directory(base, file)? else {
        return Ok(());
    };
    for name in ["manifest", "reuse"] {
        let Some(journal) = open_regular(&dir, name, OFlags::RDONLY)? else {
            continue;
        };
        let mut start = Vec::new();
        journal.take(256).read_to_end(&mut start)?;
        if describes(name, &start, file)? {
            return Err(Error::Unsupported(
                "an earlier version of SAC was interrupted while it changed this file. \
                 Open the file for writing with that version once, then use this one"
                    .into(),
            ));
        }
    }
    Ok(())
}
/// The number of a deleted file is given to a new one, which has nothing to do
/// with the journal. Each live file starts with random bytes of its own, and
/// the journal repeats them.
fn describes(name: &str, journal: &[u8], file: &File) -> Result<bool> {
    let mut bootstrap = vec![0; BOOTSTRAP_SIZE];
    if file.metadata()?.len() < bootstrap.len() as u64 {
        return Ok(false);
    }
    read_at(file, &mut bootstrap, 0)?;
    let preamble = &bootstrap[..wire::PREAMBLE_SIZE];
    Ok(if name == "manifest" {
        // The last step replaces the first preamble with the second one.
        journal.len() >= 256
            && (0..preamble.len())
                .all(|at| preamble[at] == journal[at] || preamble[at] == journal[128 + at])
    } else {
        [&bootstrap[..], preamble]
            .iter()
            .any(|state| journal.starts_with(blake3::hash(state).as_bytes()))
    })
}

/// How long nobody may have used a directory whose archive is gone. Nobody can
/// open that archive any more, but this one may have been about to be created.
const GONE: Duration = Duration::from_secs(600);
/// The same for the directory of an archive that exists, or can exist for all we
/// know. An earlier build could just be opening it. That fails if its directory
/// is removed between two of its steps, which is less likely the longer it did
/// not happen.
const UNUSED: Duration = Duration::from_secs(24 * 3600);
/// How long a process does not look again after it found nothing to remove.
const QUIET: Duration = Duration::from_secs(60);
/// Entries that one pass looks at, and those of them that it tries to lock.
const LISTED: usize = 1024;
const EXAMINED: usize = 64;
/// A pass removes this many if it can, and more only while it is quick. It ends
/// after a while in any case, because someone waits for it.
const REMOVED: usize = 4;
const QUICK: Duration = Duration::from_millis(2);
const SLOW: Duration = Duration::from_millis(20);
/// Files that one pass removes from a directory.
const FILES: usize = 1024;

/// Remove a few abandoned directories, unless there were none a moment ago.
/// Nobody asked for this, so a failure is nobody's concern.
pub(super) fn tidy_sometimes() {
    static NEXT: Mutex<Option<Instant>> = Mutex::new(None);
    let Ok(mut next) = NEXT.try_lock() else {
        return;
    };
    if next.is_none_or(|next| Instant::now() >= next) {
        let removed = base().map_or(0, |base| tidy(&base, GONE, UNUSED).unwrap_or(0));
        *next = (removed == 0).then(|| Instant::now() + QUIET);
    }
}
/// Remove a few abandoned directories, and return how many. When there is none
/// left, `base` is removed after a day.
fn tidy(base: &Path, gone: Duration, unused: Duration) -> Result<usize> {
    tidy_since(Instant::now(), base, gone, unused)
}
fn tidy_since(start: Instant, base: &Path, gone: Duration, unused: Duration) -> Result<usize> {
    use std::hash::{BuildHasher, RandomState};
    let Some(open) = open_private(CWD, base)? else {
        return Ok(0);
    };
    if !has_reliable_locks(&open) {
        return Ok(0);
    }
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&open).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            names.push(entry.file_name().to_owned());
        }
        if names.len() == LISTED {
            break;
        }
    }
    if names.is_empty() {
        if is_idle(changed(&open)?, unused) && has_name(CWD, base, &open)? {
            // This never removes a directory that has got an entry meanwhile.
            std::fs::remove_dir(base)?;
        }
        return Ok(0);
    }
    // Start anywhere, so that directories in use never hide the others.
    let first = RandomState::new().hash_one(0) as usize % names.len();
    let (mut examined, mut removed) = (0, 0);
    for name in names[first..].iter().chain(&names[..first]) {
        // However slow this computer is, each pass examines one, so that they
        // become fewer.
        let elapsed = start.elapsed();
        let is_enough = elapsed > QUICK && (removed >= REMOVED || elapsed > SLOW);
        if examined == EXAMINED || examined > 0 && is_enough {
            break;
        }
        let Some((device, inode)) = parse_name(name.to_bytes()) else {
            continue;
        };
        let Ok(row) = statat(&open, &**name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        #[allow(clippy::unnecessary_cast)]
        let changed = time(row.st_mtime as i64, row.st_mtime_nsec as i64);
        let limit = if is_idle(changed, unused) {
            unused
        } else if is_idle(changed, gone) && is_archive_gone(device, inode) {
            gone
        } else {
            continue;
        };
        examined += 1;
        removed += usize::from(remove(&open, name, limit).unwrap_or(false));
    }
    Ok(removed)
}
/// Exactly what earlier builds write for a device and an inode.
fn parse_name(name: &[u8]) -> Option<(u64, u64)> {
    let name = std::str::from_utf8(name).ok()?;
    let (device, inode) = name.split_once('-')?;
    let numbers = (device.parse().ok()?, inode.parse().ok()?);
    (format!("{}-{}", numbers.0, numbers.1) == name).then_some(numbers)
}
/// The time of the last change, or nothing if it cannot be right.
fn time(seconds: i64, nanoseconds: i64) -> Option<std::time::SystemTime> {
    let nanoseconds = u32::try_from(nanoseconds).ok()?;
    let since = Duration::new(u64::try_from(seconds).ok()?, nanoseconds);
    std::time::UNIX_EPOCH.checked_add(since)
}
/// Creating a file in a directory changes this, and so does removing one.
fn changed(dir: &File) -> Result<Option<std::time::SystemTime>> {
    let row = dir.metadata()?;
    Ok(time(row.mtime(), row.mtime_nsec()))
}
/// Whether a change is at least this long ago. One in the future is no proof.
fn is_idle(changed: Option<std::time::SystemTime>, limit: Duration) -> bool {
    changed.is_some_and(|time| time.elapsed().is_ok_and(|age| age >= limit))
}
/// Whether no file has this number any more. Only macOS can tell, by a name that
/// every file has on a volume that supports it. The root of the volume shows
/// whether this one does.
fn is_archive_gone(device: u64, inode: u64) -> bool {
    let exists =
        |inode| statat(CWD, format!("/.vol/{device}/{inode}"), AtFlags::empty()).map(|_| ());
    cfg!(target_os = "macos") && exists(2).is_ok() && exists(inode) == Err(Errno::NOENT)
}
/// Whether locks in this directory are those of all its users. Another computer
/// can have some on a network filesystem that this one does not see.
fn has_reliable_locks(dir: &File) -> bool {
    #[cfg(target_vendor = "apple")]
    return rustix::fs::fstatfs(dir).is_ok_and(|row| row.f_flags & libc::MNT_LOCAL as u32 != 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // ext2 to ext4, XFS, Btrfs, F2FS, bcachefs, ZFS, overlayfs and tmpfs.
        const LOCAL: [u32; 8] = [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0xf2f5_2010,
            0xca45_1a4e,
            0x2fc1_2fc1,
            0x794c_7630,
            0x0102_1994,
        ];
        rustix::fs::fstatfs(dir).is_ok_and(|row| LOCAL.contains(&(row.f_type as u32)))
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = dir;
        false
    }
}
fn has_name(parent: impl AsFd, name: impl rustix::path::Arg, file: &File) -> Result<bool> {
    let named = found(statat(parent, name, AtFlags::SYMLINK_NOFOLLOW))?;
    let row = file.metadata()?;
    #[allow(clippy::unnecessary_cast)]
    Ok(named
        .is_some_and(|named| (named.st_dev as u64, named.st_ino as u64) == (row.dev(), row.ino())))
}
/// The files in a directory besides its gate, if earlier builds have written all
/// of them and there is no journal.
fn known_files(dir: &File) -> Result<Option<Vec<std::ffi::CString>>> {
    let mut files = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        let name = entry.file_name();
        let known = match name.to_bytes() {
            b"." | b".." => continue,
            // Without `manifest` the first three belong to no journal.
            b"plan" | b"progress" | b"redo" | b"gate" => true,
            other => is_registration(other) || other.starts_with(b".sac-tmp-"),
        };
        let row = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(std::io::Error::from)?;
        if !known || FileType::from_raw_mode(row.st_mode) != FileType::RegularFile {
            return Ok(None);
        }
        if name != c"gate" {
            files.push(name.to_owned());
        }
    }
    Ok(Some(files))
}
/// Remove the directory of an archive if nobody has used it for this time and it
/// has no journal. An error means that something is not as expected, and then it
/// stays.
fn remove(base: &File, name: &std::ffi::CStr, limit: Duration) -> Result<bool> {
    let Some(dir) = open_private(base, name)? else {
        return Ok(false);
    };
    // From here on, no user is admitted.
    let Some(gate) = open_regular(&dir, "gate", OFlags::RDWR)? else {
        // Nobody can have registered without a gate. This never removes a
        // directory that is not empty.
        let empty = known_files(&dir)?.is_some_and(|files| files.is_empty());
        if !empty || !is_idle(changed(&dir)?, limit) || !has_name(base, name, &dir)? {
            return Ok(false);
        }
        unlinkat(base, name, AtFlags::REMOVEDIR).map_err(std::io::Error::from)?;
        return Ok(true);
    };
    let gate = FileLock::exclusive(gate)?;
    // Since the decision to remove it, another process can have removed the
    // directory, and a user can have created the next one. That user does not
    // see this lock if it has opened the previous gate. But then it has changed
    // the directory just now.
    if !has_name(&dir, c"gate", &gate)?
        || !has_name(base, name, &dir)?
        || !is_idle(changed(&dir)?, limit)
    {
        return Ok(false);
    }
    let Some(files) = known_files(&dir)? else {
        return Ok(false);
    };
    // Builds of one day have a lock on `users` only, and none on the gate.
    let mut users = None;
    for file in files.iter().filter(|file| is_registration(file.to_bytes())) {
        let lock = lock_registration(&dir, file)?;
        if &**file == c"users" {
            users = lock;
        }
    }
    for file in files.iter().take(FILES) {
        found(unlinkat(&dir, &**file, AtFlags::empty()))?;
    }
    if files.len() > FILES {
        return Ok(false);
    }
    unlinkat(&dir, c"gate", AtFlags::empty()).map_err(std::io::Error::from)?;
    // This fails if a user has created a new gate by now.
    let removed = unlinkat(base, name, AtFlags::REMOVEDIR);
    drop((users, gate));
    removed.map_err(std::io::Error::from)?;
    Ok(true)
}
#[cfg(test)]
mod tests;
