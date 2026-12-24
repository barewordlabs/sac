//! Durable file publication with a constant number of device flushes.
//!
//! On Apple systems `fsync` only hands data to the drive and `F_FULLFSYNC`
//! empties the drive's cache, at a cost of milliseconds. A publication
//! therefore uses `fsync` for each file and one `F_FULLFSYNC` before the next
//! step may depend on those files. Elsewhere `fsync` does both.
use crate::Result;
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

/// Write one file's data out, without waiting for the drive's own cache.
pub(crate) fn flush(path: &Path) -> io::Result<()> {
    // Windows requires write access to flush a file.
    flush_file(
        &OpenOptions::new()
            .read(true)
            .write(cfg!(windows))
            .open(path)?,
    )
}

#[cfg(target_vendor = "apple")]
fn flush_file(file: &File) -> io::Result<()> {
    Ok(rustix::fs::fsync(file)?)
}

#[cfg(not(target_vendor = "apple"))]
fn flush_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// Write out the entries of a directory.
pub(crate) fn flush_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    flush_file(&File::open(path)?)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Wait until everything flushed before this call is on stable storage.
pub(crate) fn barrier(directory: &Path) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    File::open(directory)?.sync_all()?;
    #[cfg(not(target_vendor = "apple"))]
    let _ = directory;
    Ok(())
}

/// Create a directory if it is absent. The caller flushes its parent.
pub(crate) fn ensure_directory(path: &Path) -> Result<bool> {
    match fs::create_dir(path) {
        Ok(()) => Ok(true),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}
