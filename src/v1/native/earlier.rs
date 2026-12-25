//! Earlier prerelease builds had a directory for each live file,
//! `~/.sac-native/<device>-<inode>`. Their readers registered there, and their
//! same-file maintenance kept its journal there. They do not know the locks in
//! [`super::leases`], and this module keeps both from harming each other. It
//! also removes what those builds left, until nothing of it remains.
//!
//! A directory has a `gate`, which is locked during admission and maintenance, a
//! locked `pin-*` file for each reader, and `manifest` or `reuse` while a journal
//! is pending. This build never creates any of it.
use super::*;
use std::os::unix::fs::MetadataExt;

fn base() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(PathBuf::from(home).join(".sac-native"))
}
fn directory(base: &Path, file: &File) -> Result<PathBuf> {
    let row = file.metadata()?;
    Ok(base.join(format!("{}-{}", row.dev(), row.ino())))
}
/// Treat a missing file or directory as an answer.
fn found<T>(result: std::io::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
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
    match base() {
        Some(base) => exclude_readers_in(&directory(&base, file)?),
        None => Ok(None),
    }
}
fn exclude_readers_in(dir: &Path) -> Result<Option<Excluded>> {
    let Some(gate) = found(options(true).open(dir.join("gate")))? else {
        return Ok(None);
    };
    let gate = FileLock::exclusive(gate)?;
    if has_users(dir)? {
        return Err(Error::Busy);
    }
    Ok(Some(Excluded { _gate: gate }))
}
fn has_users(dir: &Path) -> Result<bool> {
    let Some(entries) = found(std::fs::read_dir(dir))? else {
        return Ok(false);
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if (name == "users" || name.as_encoded_bytes().starts_with(b"pin-"))
            && let Some(pin) = found(options(false).open(entry.path()))?
            && matches!(FileLock::exclusive(pin), Err(Error::Busy))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fail if an earlier build was interrupted while it changed this file. Only
/// that build can read its journal.
pub(super) fn check_journal(file: &File) -> Result<()> {
    match base() {
        Some(base) => check_journal_in(&directory(&base, file)?, file),
        None => Ok(()),
    }
}
fn check_journal_in(dir: &Path, file: &File) -> Result<()> {
    for name in ["manifest", "reuse"] {
        if let Some(journal) = found(std::fs::read(dir.join(name)))?
            && describes(name, &journal, file)?
        {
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

/// How long nobody may have used a directory before it counts as abandoned. An
/// earlier build could be about to lock a file in it.
const ABANDONED: Duration = Duration::from_secs(600);
/// How long a process does not look again after it found nothing to remove.
const QUIET: Duration = Duration::from_secs(60);
/// Entries that one pass looks at, and those of them that it tries to lock.
const LISTED: usize = 1024;
const EXAMINED: usize = 64;
/// A pass removes this many if it can, and more only while it is quick.
const REMOVED: usize = 4;
const QUICK: Duration = Duration::from_millis(2);

/// Remove a few abandoned directories, unless there were none a moment ago.
/// Nobody asked for this, so a failure is nobody's concern.
pub(super) fn tidy_sometimes() {
    static NEXT: Mutex<Option<Instant>> = Mutex::new(None);
    let Ok(mut next) = NEXT.try_lock() else {
        return;
    };
    if next.is_none_or(|next| Instant::now() >= next) {
        let removed = base().map_or(0, |base| tidy(&base, ABANDONED).unwrap_or(0));
        *next = (removed == 0).then(|| Instant::now() + QUIET);
    }
}
/// Remove a few abandoned directories, and return how many. The last pass also
/// removes `base`.
fn tidy(base: &Path, abandoned: Duration) -> Result<usize> {
    use std::hash::{BuildHasher, RandomState};
    let start = Instant::now();
    let Some(entries) = found(std::fs::read_dir(base))? else {
        return Ok(0);
    };
    let names: Vec<_> = entries
        .take(LISTED)
        .filter_map(|entry| Some(entry.ok()?.file_name()))
        .collect();
    if names.is_empty() {
        if is_abandoned(base, abandoned) {
            std::fs::remove_dir(base)?;
        }
        return Ok(0);
    }
    // Start anywhere, so that directories in use never hide the others.
    let first = RandomState::new().hash_one(0) as usize % names.len();
    let (mut examined, mut removed) = (0, 0);
    for name in names[first..].iter().chain(&names[..first]) {
        if examined == EXAMINED || removed >= REMOVED && start.elapsed() > QUICK {
            break;
        }
        let dir = base.join(name);
        if is_abandoned(&dir, abandoned) {
            examined += 1;
            removed += usize::from(remove(&dir).unwrap_or(false));
        }
    }
    Ok(removed)
}
fn is_abandoned(dir: &Path, abandoned: Duration) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|row| {
        // A time in the future is an error here, and no proof of age.
        let age = row.modified().map(|time| time.elapsed());
        row.is_dir()
            && row.uid() == platform::uid()
            && row.mode() & 0o077 == 0
            && matches!(age, Ok(Ok(age)) if age >= abandoned)
    })
}
/// Remove the directory of a file if nobody uses it and it has no journal.
fn remove(dir: &Path) -> Result<bool> {
    let numbers = dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.split_once('-'))
        .is_some_and(|(device, inode)| {
            device.parse::<u64>().is_ok() && inode.parse::<u64>().is_ok()
        });
    if !numbers {
        return Ok(false);
    }
    let gate = found(options(true).open(dir.join("gate")))?;
    let _gate = gate.map(FileLock::exclusive).transpose()?;
    let mut residue = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        match entry.file_name().as_encoded_bytes() {
            // Without `manifest`, the next three belong to no journal.
            b"gate" | b"users" | b"plan" | b"progress" | b"redo" => (),
            name if name.starts_with(b".sac-tmp-") || name.starts_with(b"pin-") => (),
            _ => return Ok(false),
        }
        residue.push(entry.path());
    }
    if has_users(dir)? {
        return Ok(false);
    }
    for path in residue {
        found(std::fs::remove_file(path))?;
    }
    std::fs::remove_dir(dir)?;
    Ok(true)
}
#[cfg(test)]
mod tests;
