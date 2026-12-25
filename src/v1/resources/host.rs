//! What extraction asks of the operating system.
//!
//! Everything happens inside a new private directory. A handle names one
//! directory in it, and every name is a single component that was checked.
use crate::v1::Result;
use std::{io, time::SystemTime};

#[cfg(unix)]
pub(super) use unix::*;
#[cfg(windows)]
pub(super) use windows::*;

/// Why a directory could not take a recorded name.
pub(super) enum NameProblem {
    /// Another name in the directory is the same one to this filesystem.
    Same,
    /// The filesystem or the system cannot hold the name.
    Invalid,
}

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::{
        fs::{self, AtFlags, Mode, OFlags, RenameFlags},
        io::Errno,
    };
    use std::{fs::File, os::unix::fs::PermissionsExt, path::Path};

    pub struct Directory(File);

    impl Directory {
        pub fn open(path: &Path) -> Result<Self> {
            Ok(Self(File::open(path)?))
        }
        pub fn try_clone(&self) -> Result<Self> {
            Ok(Self(self.0.try_clone()?))
        }
        pub fn child(&self, name: &[u8]) -> Result<Self> {
            let file = fs::openat(
                &self.0,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            Ok(Self(file.into()))
        }
        /// Create a directory that only its owner can use.
        pub fn create(&self, name: &[u8]) -> io::Result<()> {
            Ok(fs::mkdirat(&self.0, name, Mode::from_bits_truncate(0o700))?)
        }
        pub fn create_file(&self, name: &[u8]) -> Result<File> {
            Ok(fs::openat(
                &self.0,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(io::Error::from)?
            .into())
        }
        pub fn create_link(&self, name: &[u8], target: &[u8], _directory: bool) -> Result<()> {
            Ok(fs::symlinkat(target, &self.0, name).map_err(io::Error::from)?)
        }
        /// Move an entry to a name that does not exist yet.
        pub fn install(&self, name: &str, to: &Self, new: &std::ffi::OsStr) -> Result<()> {
            Ok(
                fs::renameat_with(&self.0, name, &to.0, new, RenameFlags::NOREPLACE)
                    .map_err(io::Error::from)?,
            )
        }
        pub fn remove_empty(&self, name: &str) -> io::Result<()> {
            Ok(fs::unlinkat(&self.0, name, AtFlags::REMOVEDIR)?)
        }
        pub fn remove_all(&self, name: &str) -> io::Result<()> {
            cap_std::fs::Dir::from_std_file(self.0.try_clone()?).remove_dir_all(name)
        }
        /// Permission bits that the process file-creation mask leaves to a new
        /// entry.
        pub fn creation_mask(&self) -> Result<u32> {
            fs::mkdirat(&self.0, "mask", Mode::from_bits_truncate(0o777))
                .map_err(io::Error::from)?;
            let mode = fs::statat(&self.0, "mask", AtFlags::SYMLINK_NOFOLLOW)
                .map_err(io::Error::from)?
                .st_mode;
            self.remove_empty("mask")?;
            Ok(mode as u32 & 0o777)
        }
        /// Set the attributes of a directory whose entries are all in place.
        pub fn finish(&self, mode: u32, modified: Option<SystemTime>) -> Result<()> {
            if let Some(modified) = modified {
                self.0.set_modified(modified)?;
            }
            self.0
                .set_permissions(std::fs::Permissions::from_mode(mode))?;
            flush(&self.0)
        }
        /// Hand the entries of all directories below this one to the device
        /// in a single post-order iterative walk with bounded open descriptors
        /// (`O(N)` syscalls up to depth 64, never exhausting low FD limits).
        pub fn flush_tree(&self) -> Result<()> {
            use std::os::unix::ffi::OsStrExt as _;
            const MAX_OPEN_DIRS: usize = 64;
            struct Frame {
                rel: Vec<Vec<u8>>,
                dir: Option<Directory>,
                children: Vec<Vec<u8>>,
            }
            let list_subdirs = |dir: &Directory| -> Result<Vec<Vec<u8>>> {
                let capability = cap_std::fs::Dir::from_std_file(dir.0.try_clone()?);
                let mut subdirs = Vec::new();
                for entry in capability.entries()? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        subdirs.push(entry.file_name().as_bytes().to_vec());
                    }
                }
                Ok(subdirs)
            };
            let root_dir = self.try_clone()?;
            let root_children = list_subdirs(&root_dir)?;
            let mut stack = vec![Frame {
                rel: Vec::new(),
                dir: Some(root_dir),
                children: root_children,
            }];
            let mut open_fds = 1usize;
            while let Some(top) = stack.last_mut() {
                if let Some(child_name) = top.children.pop() {
                    let child_dir = match top.dir.as_ref() {
                        Some(parent) => parent.child(&child_name)?,
                        None => {
                            let parent = self.open_relative(&top.rel)?;
                            parent.child(&child_name)?
                        }
                    };
                    let mut child_rel = top.rel.clone();
                    child_rel.push(child_name);
                    let grandchildren = list_subdirs(&child_dir)?;
                    let kept = if open_fds < MAX_OPEN_DIRS {
                        open_fds += 1;
                        Some(child_dir)
                    } else {
                        None
                    };
                    stack.push(Frame {
                        rel: child_rel,
                        dir: kept,
                        children: grandchildren,
                    });
                } else {
                    let frame = stack.pop().unwrap();
                    match frame.dir {
                        Some(dir) => {
                            open_fds -= 1;
                            flush(&dir.0)?;
                        }
                        None => {
                            let dir = self.open_relative(&frame.rel)?;
                            flush(&dir.0)?;
                        }
                    }
                }
            }
            Ok(())
        }
        fn open_relative(&self, components: &[Vec<u8>]) -> Result<Self> {
            let mut current = self.try_clone()?;
            for name in components {
                current = current.child(name)?;
            }
            Ok(current)
        }
        /// Make this directory and everything flushed before it durable.
        pub fn barrier(&self) -> Result<()> {
            #[cfg(target_os = "macos")]
            fs::fcntl_fullfsync(&self.0).map_err(io::Error::from)?;
            #[cfg(not(target_os = "macos"))]
            self.0.sync_all()?;
            Ok(())
        }
    }

    pub fn finish_file(file: &File, mode: u32, modified: Option<SystemTime>) -> Result<()> {
        if let Some(modified) = modified {
            file.set_modified(modified)?;
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        flush(file)
    }

    /// Hand one file or directory to the storage device. On macOS this does
    /// not ask the device to empty its own write cache: `barrier` does that
    /// once, for every earlier `flush`, before the result is installed.
    pub fn flush(file: &File) -> Result<()> {
        #[cfg(target_os = "macos")]
        fs::fsync(file).map_err(io::Error::from)?;
        #[cfg(not(target_os = "macos"))]
        file.sync_all()?;
        Ok(())
    }

    pub fn name_problem(error: &io::Error) -> Option<NameProblem> {
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Some(NameProblem::Same);
        }
        [Errno::ILSEQ, Errno::INVAL, Errno::NAMETOOLONG]
            .iter()
            .any(|errno| error.raw_os_error() == Some(errno.raw_os_error()))
            .then_some(NameProblem::Invalid)
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::v1::Error;
    use std::{
        ffi::OsStr,
        fs::{self, File, OpenOptions},
        os::windows::fs::{OpenOptionsExt, symlink_dir, symlink_file},
        path::{Path, PathBuf},
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    /// Windows has no operations relative to a directory handle in its public
    /// API. The private directory is new, and [`component`] keeps every path
    /// inside of it, so a path is as good here.
    pub struct Directory(PathBuf);

    /// A name as one ordinary component. Windows gives some names a meaning:
    /// `a:b` is a stream of `a`, `a\b` is two components, `NUL.txt` is a device,
    /// and `a.` is `a`.
    pub(in crate::v1::resources) fn component(name: &[u8]) -> io::Result<&str> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidFilename);
        let text = std::str::from_utf8(name).map_err(|_| invalid())?;
        let forbidden = |c: char| c < ' ' || "<>:\"/\\|?*".contains(c);
        if text.is_empty() || text.ends_with(['.', ' ']) || text.contains(forbidden) {
            return Err(invalid());
        }
        let base = text.split('.').next().unwrap_or_default().trim_end();
        let base = base.to_ascii_uppercase();
        let numbered = ["COM", "LPT"].iter().any(|device| {
            base.strip_prefix(device).is_some_and(|number| {
                let mut digits = number.chars();
                matches!(
                    (digits.next(), digits.next()),
                    (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
                )
            })
        });
        let device = matches!(
            &*base,
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        );
        if device || numbered {
            return Err(invalid());
        }
        Ok(text)
    }

    impl Directory {
        pub fn open(path: &Path) -> Result<Self> {
            // An absolute path can be longer than 260 characters.
            Ok(Self(std::path::absolute(path)?))
        }
        pub fn try_clone(&self) -> Result<Self> {
            Ok(Self(self.0.clone()))
        }
        pub fn child(&self, name: &[u8]) -> Result<Self> {
            Ok(Self(self.0.join(component(name)?)))
        }
        pub fn create(&self, name: &[u8]) -> io::Result<()> {
            fs::create_dir(self.0.join(component(name)?))
        }
        pub fn create_file(&self, name: &[u8]) -> Result<File> {
            Ok(OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.0.join(component(name)?))?)
        }
        pub fn create_link(&self, name: &[u8], target: &[u8], directory: bool) -> Result<()> {
            let target = std::str::from_utf8(target)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?
                .replace('/', "\\");
            let link = self.0.join(component(name)?);
            let created = if directory {
                symlink_dir(target, link)
            } else {
                symlink_file(target, link)
            };
            created.map_err(|error| {
                if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) {
                    Error::Unsupported(
                        "the archive has symbolic links, which Windows permits only to administrators \
                         or in Developer Mode; use the contained extraction, which records them"
                            .into(),
                    )
                } else {
                    error.into()
                }
            })
        }
        pub fn install(&self, name: &str, to: &Self, new: &OsStr) -> Result<()> {
            crate::v1::native::rename_new(&self.0.join(name), &to.0.join(new))
        }
        pub fn remove_empty(&self, name: &str) -> io::Result<()> {
            fs::remove_dir(self.0.join(name))
        }
        pub fn remove_all(&self, name: &str) -> io::Result<()> {
            fs::remove_dir_all(self.0.join(name))
        }
        /// Windows has one attribute that corresponds to a permission bit.
        pub fn creation_mask(&self) -> Result<u32> {
            Ok(0o777)
        }
        pub fn finish(&self, _mode: u32, modified: Option<SystemTime>) -> Result<()> {
            let directory = OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&self.0)?;
            if let Some(modified) = modified {
                directory.set_modified(modified)?;
            }
            // Not every filesystem can flush a directory on request.
            let _ = directory.sync_all();
            Ok(())
        }
        pub fn flush_tree(&self) -> Result<()> {
            // Iterative post-order walk: drain child subdirectory names before
            // descending so at most one directory search handle is open at once.
            let mut stack: Vec<(PathBuf, bool)> = vec![(self.0.clone(), false)];
            while let Some((path, visited)) = stack.pop() {
                if visited {
                    Self(path).finish(0, None)?;
                    continue;
                }
                let mut subdirs = Vec::new();
                for entry in fs::read_dir(&path)? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        subdirs.push(entry.path());
                    }
                }
                stack.push((path, true));
                for subdir in subdirs.into_iter().rev() {
                    stack.push((subdir, false));
                }
            }
            Ok(())
        }
        pub fn barrier(&self) -> Result<()> {
            self.finish(0, None)
        }
    }

    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

    pub fn finish_file(file: &File, mode: u32, modified: Option<SystemTime>) -> Result<()> {
        if let Some(modified) = modified {
            file.set_modified(modified)?;
        }
        file.sync_all()?;
        if mode & 0o200 == 0 {
            let mut permissions = file.metadata()?.permissions();
            permissions.set_readonly(true);
            file.set_permissions(permissions)?;
        }
        Ok(())
    }

    pub fn flush(file: &File) -> Result<()> {
        Ok(file.sync_all()?)
    }

    pub fn name_problem(error: &io::Error) -> Option<NameProblem> {
        match error.kind() {
            io::ErrorKind::AlreadyExists => Some(NameProblem::Same),
            io::ErrorKind::InvalidFilename | io::ErrorKind::InvalidInput => {
                Some(NameProblem::Invalid)
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn names_with_a_meaning_of_their_own_are_refused() {
            for name in [
                "a", "a.txt", ".hidden", "a b", "COM", "COM10", "LPTX", "nul1", "é",
            ] {
                assert_eq!(super::component(name.as_bytes()).unwrap(), name);
            }
            for name in [
                "",
                ".",
                "..",
                "a.",
                "a ",
                "a:b",
                "a:$DATA",
                "a\\b",
                "..\\x",
                "C:",
                "a/b",
                "a?",
                "a*",
                "a|b",
                "a\"b",
                "<a>",
                "a\nb",
                "\0",
                "CON",
                "con",
                "nul.txt",
                "Aux.tar.gz",
                "COM1",
                "com9.x",
                "LPT\u{b2}",
                "CONIN$",
                "NUL .txt",
            ] {
                assert!(super::component(name.as_bytes()).is_err(), "{name:?}");
            }
            assert!(super::component(b"\xff").is_err());
        }
    }
}
