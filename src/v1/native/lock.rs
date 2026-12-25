//! Advisory file locks that end when their owner does.
//!
//! A Unix `flock` belongs to the open file description, so every copy of the
//! descriptor holds it. A process that any thread starts has a copy of all
//! descriptors until it runs its program, because close-on-exec takes effect
//! only then, and macOS can keep the last copy for some time after that process
//! has ended. Closing the owner's descriptor is therefore not the end of the
//! lock: the next open of a closed store could fail with `Busy`. A [`FileLock`]
//! unlocks explicitly, which ends the lock for every copy at once.
use super::{Error, Result};
use std::fs::{File, TryLockError};
use std::ops::{Deref, DerefMut};

/// An open file and the lock on it, which lasts exactly as long as this value.
/// A plain duplicate of the file (`try_clone`) can still use it but does not
/// keep it locked: share the `FileLock` where the lock must outlive one owner.
pub(super) struct FileLock {
    file: File,
    release: fn(&File) -> std::io::Result<()>,
    // Unlocking acts on every copy, so a forked copy of this process must not
    // unlock what its parent still owns.
    process: u32,
}
impl FileLock {
    pub(super) fn exclusive(file: File) -> Result<Self> {
        file.try_lock().map_err(lock_error)?;
        Ok(Self::owned(file, File::unlock))
    }
    /// Exclude other writers of a WAL segment, and on Windows of a container, but
    /// not readers.
    pub(super) fn data(file: File) -> Result<Self> {
        #[cfg(windows)]
        {
            super::windows::lock_data(&file)?;
            Ok(Self::owned(file, super::windows::unlock_data))
        }
        #[cfg(not(windows))]
        Self::exclusive(file)
    }
    /// False in a forked copy of the process that got the lock.
    pub(super) fn is_owned(&self) -> bool {
        self.process == std::process::id()
    }
    fn owned(file: File, release: fn(&File) -> std::io::Result<()>) -> Self {
        Self {
            file,
            release,
            process: std::process::id(),
        }
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        if self.is_owned() {
            // The descriptor closes next, which also ends the lock unless a
            // copy exists. There is nothing further to do about a failure.
            let _ = (self.release)(&self.file);
        }
    }
}
impl Deref for FileLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}
impl DerefMut for FileLock {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}
pub(super) fn lock_error(error: TryLockError) -> Error {
    match error {
        TryLockError::WouldBlock => Error::Busy,
        TryLockError::Error(error) => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &std::path::Path) -> File {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }
    // A duplicate shares the open file description, as the descriptors that a
    // starting process inherits do.
    #[test]
    fn a_lock_ends_with_its_owner_while_a_copy_of_the_descriptor_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let owners: &[fn(File) -> Result<FileLock>] = &[FileLock::exclusive, FileLock::data];
        for own in owners {
            let lock = own(open(&path)).unwrap();
            let copy = lock.try_clone().unwrap();
            assert!(matches!(FileLock::data(open(&path)), Err(Error::Busy)));
            drop(lock);
            drop(FileLock::data(open(&path)).unwrap());
            drop(FileLock::exclusive(open(&path)).unwrap());
            drop(copy);
        }
    }
    #[test]
    fn a_forked_copy_of_the_owner_does_not_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let lock = FileLock::exclusive(open(&path)).unwrap();
        // What a child that was forked without an exec holds and then drops.
        drop(FileLock {
            file: lock.try_clone().unwrap(),
            release: File::unlock,
            process: lock.process.wrapping_add(1),
        });
        assert!(matches!(FileLock::exclusive(open(&path)), Err(Error::Busy)));
        drop(lock);
        FileLock::exclusive(open(&path)).unwrap();
    }
}
