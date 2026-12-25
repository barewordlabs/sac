//! The filesystem registry: content-addressed blobs, archive layouts and
//! immutable release records in one directory.
use crate::{
    Artifact, Error, MAX_LAYOUT_BYTES, MAX_RECORD_BYTES, Page, Query, Reference, Release, Result,
    archive::{ArchiveReader, Check, admit, sections},
    backend::{Archive, Backend, Load, Settings},
    cache::Cache,
    check_digest,
    durable::{barrier, ensure_directory, flush, flush_directory},
    layout::{Blob, Kind, Layout, Plan, Section},
    progress::{Observer, Step},
    transfer::{WORKERS, copy_bounded, parallel},
    trust::{Policy, Signature, SigningKey},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};
use tempfile::{NamedTempFile, TempPath};

pub(crate) const STORE_FORMAT: &str = "sac.registry.store/v2";
const PUBLISHERS: &str = "publishers";
const DIRECTORIES: [&str; 4] = ["objects", "archives", "releases", "staging"];
/// Release records examined for one catalog page.
const MAX_SCAN: usize = 10_000;
const MAX_PAGE_BYTES: u64 = 4 << 20;

struct Inner {
    root: PathBuf,
    writable: bool,
    /// Layouts by archive, with the time and length of their file.
    plans: Cache<(String, SystemTime, u64), Plan>,
    links: Cache<String, Vec<u8>>,
    /// Restored sections by archive, start and end. Two layouts of the same
    /// archive can divide it differently.
    sections: Cache<(String, u64, u64), Vec<u8>>,
    settings: Settings,
}

/// A registry directory. Clones share their caches.
#[derive(Clone)]
pub struct Registry(Arc<Inner>);

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("root", &self.0.root)
            .field("maximum", &self.0.settings.maximum)
            .field("writable", &self.0.writable)
            .finish()
    }
}

/// A release record on disk. A deleted release keeps its record, so that its
/// coordinate can never name different bytes later.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    reference: String,
    artifact: Artifact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signatures: Vec<Signature>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
}

/// Who vouches for a publication: keys that sign it here, or signatures that
/// came with it.
#[derive(Clone, Copy)]
pub(crate) enum Author<'a> {
    Keys(&'a [SigningKey]),
    Signatures(&'a [Signature]),
}

struct Record {
    release: Release,
    deleted: bool,
}

impl Record {
    fn encode(release: &Release, deleted: bool) -> Result<Vec<u8>> {
        let Release {
            reference,
            artifact,
            profile,
            signatures,
        } = release.clone();
        encode(
            &StoredRecord {
                reference,
                artifact,
                profile,
                signatures,
                deleted,
            },
            MAX_RECORD_BYTES,
        )
    }
}

/// Holds the registry lock. Writers share it; maintenance excludes them.
pub(crate) struct Guard {
    _file: File,
}

/// An incoming file in the staging directory. It disappears unless installed.
pub(crate) struct Staged {
    pub file: NamedTempFile,
    _guard: Arc<Guard>,
}

pub(crate) enum StoreFormat {
    Current,
    /// Directories without any content or format record.
    Empty,
    /// Content written before the store had a format record.
    Legacy,
}

pub(crate) fn read_format(root: &Path) -> Result<StoreFormat> {
    match fs::read_to_string(root.join("format")) {
        Ok(text) if text.trim_end() == STORE_FORMAT => return Ok(StoreFormat::Current),
        Ok(_) => {
            return Err(Error::Invalid(format!(
                "{} uses a store format that this version does not support",
                root.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    for name in ["releases", "archives", "objects"] {
        match fs::read_dir(root.join(name)) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Ok(StoreFormat::Legacy);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NoRegistry(root.display().to_string()));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(StoreFormat::Empty)
}

fn legacy(root: &Path) -> Error {
    Error::Invalid(format!(
        "{} uses the version 1 store format; run `sac registry --registry PATH upgrade`",
        root.display()
    ))
}

impl Registry {
    /// Open an existing registry for reading.
    pub fn open(path: impl AsRef<Path>, maximum: u64) -> Result<Self> {
        Self::open_existing(path, maximum, false)
    }

    /// Open an existing registry for deletion and collection.
    pub fn open_writable(path: impl AsRef<Path>, maximum: u64) -> Result<Self> {
        Self::open_existing(path, maximum, true)
    }

    fn open_existing(path: impl AsRef<Path>, maximum: u64, writable: bool) -> Result<Self> {
        let path = path.as_ref();
        at_path(path, Self::open_in(path, maximum, writable))
    }

    fn open_in(path: &Path, maximum: u64, writable: bool) -> Result<Self> {
        let root = fs::canonicalize(path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::NoRegistry(path.display().to_string())
            } else {
                error.into()
            }
        })?;
        if matches!(read_format(&root)?, StoreFormat::Legacy) {
            return Err(legacy(&root));
        }
        Self::at(root, maximum, writable)
    }

    /// Open a registry for reading and writing, and create it if necessary.
    ///
    /// A new registry needs an empty directory, so that a mistyped path never
    /// mixes a registry with other files.
    pub fn create(path: impl AsRef<Path>, maximum: u64) -> Result<Self> {
        let path = path.as_ref();
        at_path(path, Self::create_in(path, maximum))
    }

    fn create_in(path: &Path, maximum: u64) -> Result<Self> {
        fs::create_dir_all(path)?;
        let root = fs::canonicalize(path)?;
        if !root.join("format").exists() {
            for entry in fs::read_dir(&root)? {
                let name = entry?.file_name();
                let name = name.to_string_lossy();
                // An interrupted creation leaves our own entries. The root of
                // a volume holds entries that the system made.
                let expected = DIRECTORIES.contains(&&*name)
                    || matches!(&*name, "lock" | "lost+found" | "System Volume Information")
                    || name.starts_with('.');
                if !expected {
                    return Err(Error::Invalid(format!(
                        "{} is not a registry, and it holds other files such as {name}; a new registry needs an empty directory",
                        path.display()
                    )));
                }
            }
        }
        let mut changed = false;
        for name in DIRECTORIES {
            changed |= ensure_directory(&root.join(name))?;
        }
        let registry = Self::at(root, maximum, true)?;
        match read_format(&registry.0.root)? {
            StoreFormat::Current => (),
            StoreFormat::Empty => {
                registry.write_format()?;
                changed = true;
            }
            StoreFormat::Legacy => return Err(legacy(&registry.0.root)),
        }
        if changed {
            flush_directory(&registry.0.root)?;
            if let Some(parent) = registry.0.root.parent() {
                flush_directory(parent)?;
            }
            barrier(&registry.0.root)?;
        }
        registry.sweep_if_idle()?;
        Ok(registry)
    }

    pub(crate) fn at(root: PathBuf, maximum: u64, writable: bool) -> Result<Self> {
        if maximum == 0 {
            return Err(Error::Invalid(
                "maximum artifact size must be positive".into(),
            ));
        }
        let settings = Settings {
            maximum,
            ..Settings::default()
        };
        Ok(Self(Arc::new(Inner {
            root,
            writable,
            plans: Cache::new(32 << 20),
            links: Cache::new(16 << 20),
            sections: Cache::new(0),
            settings,
        })))
    }

    /// Keep up to `bytes` of restored archive sections in memory. This helps
    /// a server that answers many small ranges.
    #[must_use]
    pub fn with_cache(self, bytes: usize) -> Self {
        self.rebuild(bytes, self.0.settings.clone())
    }

    /// Report the progress of publications, downloads and verification.
    #[must_use]
    pub fn with_observer(self, observer: Arc<dyn Observer>) -> Self {
        let settings = Settings {
            observer,
            ..self.0.settings.clone()
        };
        self.rebuild(self.0.sections.budget(), settings)
    }

    fn rebuild(&self, sections: usize, settings: Settings) -> Self {
        Self(Arc::new(Inner {
            root: self.0.root.clone(),
            writable: self.0.writable,
            plans: Cache::new(32 << 20),
            links: Cache::new(16 << 20),
            sections: Cache::new(sections),
            settings,
        }))
    }

    pub(crate) fn observer(&self) -> &dyn Observer {
        &*self.0.settings.observer
    }

    /// The largest archive that this handle accepts.
    pub fn maximum(&self) -> u64 {
        self.0.settings.maximum
    }

    /// Whether this handle can change the registry.
    pub fn writable(&self) -> bool {
        self.0.writable
    }

    pub(crate) fn write_format(&self) -> Result<()> {
        let mut file = NamedTempFile::new_in(self.directory("staging"))?;
        writeln!(file, "{STORE_FORMAT}")?;
        let path = file.into_temp_path();
        flush(&path)?;
        path.persist(self.0.root.join("format"))
            .map_err(|error| error.error)?;
        Ok(())
    }

    pub(crate) fn directory(&self, name: &str) -> PathBuf {
        self.0.root.join(name)
    }

    fn lock_file(&self) -> Result<File> {
        if !self.0.writable {
            return Err(Error::Invalid("the registry is open for reading".into()));
        }
        let path = self.0.root.join("lock");
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| in_file(&path, error))
    }

    /// Keep maintenance away while blobs are staged or not yet referenced.
    pub(crate) fn share(&self) -> Result<Arc<Guard>> {
        let file = self.lock_file()?;
        file.lock_shared()?;
        Ok(Arc::new(Guard { _file: file }))
    }

    /// Coordinate read-only verification with exclusive maintenance (`collect`)
    /// without requiring write access to the registry directory.
    pub(crate) fn share_read(&self) -> Result<Option<Guard>> {
        let path = self.0.root.join("lock");
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(in_file(&path, error)),
        };
        file.lock_shared()?;
        Ok(Some(Guard { _file: file }))
    }

    /// Wait for writers in every process, then keep them out.
    pub(crate) fn exclude(&self) -> Result<Guard> {
        let file = self.lock_file()?;
        file.lock()?;
        Ok(Guard { _file: file })
    }

    /// Remove files that an interrupted writer left behind, unless another
    /// writer is active.
    fn sweep_if_idle(&self) -> Result<()> {
        let staging = self.directory("staging");
        if fs::read_dir(&staging)?.next().is_none() {
            return Ok(());
        }
        let file = self.lock_file()?;
        match file.try_lock() {
            Ok(()) => self.sweep(&Guard { _file: file }, false).map(|_| ()),
            Err(fs::TryLockError::WouldBlock) => Ok(()),
            Err(fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// Everything in staging is abandoned while no writer holds the lock.
    pub(crate) fn sweep(&self, _: &Guard, dry_run: bool) -> Result<(u64, u64)> {
        let (mut files, mut bytes) = (0, 0);
        for entry in fs::read_dir(self.directory("staging"))? {
            let entry = entry?;
            files += 1;
            bytes += entry.metadata()?.len();
            if !dry_run {
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        Ok((files, bytes))
    }

    pub(crate) fn stage(&self, guard: &Arc<Guard>) -> Result<Staged> {
        Ok(Staged {
            file: NamedTempFile::new_in(self.directory("staging"))?,
            _guard: guard.clone(),
        })
    }

    /// Publish a sealed archive under an exact coordinate.
    pub fn publish(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        input: impl Read,
    ) -> Result<Release> {
        self.publish_signed(reference, profile, input, &[])
    }

    /// Publish a sealed archive and sign its release record. Publishing the
    /// same archive again with other keys adds their signatures.
    pub fn publish_signed(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        input: impl Read,
        keys: &[SigningKey],
    ) -> Result<Release> {
        let mut staged = self.stage(&self.share()?)?;
        copy_bounded(input, &mut staged.file, self.0.settings.maximum)?;
        self.publish_staged(reference, profile, staged, None, Author::Keys(keys))
    }

    /// Publish the archive in a file, like `publish_signed`. Reads through an
    /// open descriptor into a private staging file with strict size bounds.
    pub fn publish_file(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: impl AsRef<Path>,
        keys: &[SigningKey],
    ) -> Result<Release> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|error| {
            if path.is_dir() {
                directory(path)
            } else {
                in_file(path, error)
            }
        })?;
        let metadata = file.metadata().map_err(|error| in_file(path, error))?;
        if metadata.is_dir() {
            return Err(directory(path));
        }
        if metadata.is_file() && metadata.len() > self.0.settings.maximum {
            return Err(Error::Limit("archive size (see --max-bytes)"));
        }
        at_path(
            &self.0.root,
            self.publish_signed(reference, profile, file, keys),
        )
    }

    pub(crate) fn publish_staged(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        staged: Staged,
        expected: Option<&Artifact>,
        author: Author<'_>,
    ) -> Result<Release> {
        self.publish_staged_with_verified(reference, profile, staged, expected, author, None)
    }

    fn publish_staged_with_verified(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        staged: Staged,
        expected: Option<&Artifact>,
        author: Author<'_>,
        verified_blobs: Option<&std::collections::HashSet<String>>,
    ) -> Result<Release> {
        // Blobs reach the shared store only after the whole archive passes.
        let incoming: Mutex<Vec<(Blob, TempPath)>> = Mutex::default();
        let length = fs::metadata(staged.file.path())?.len();
        self.observer().start(Step::Checking, Some(length));
        let layout = admit(
            || Ok(File::open(staged.file.path())?),
            self.0.settings.maximum,
            Check::Full,
            |kind, blob, data| {
                let already_verified = verified_blobs.is_some_and(|set| set.contains(&blob.sha256))
                    || holds(&self.blob_path(&blob.sha256)?, data)?;
                if !already_verified {
                    let mut file = NamedTempFile::new_in(self.directory("staging"))?;
                    file.write_all(data)?;
                    // A repeated blob replaces an equal file later.
                    lock(&incoming).push((blob.clone(), file.into_temp_path()));
                }
                // Links describe the archive, and are not a part of it.
                if kind == Kind::Chunk {
                    self.observer().advance(blob.bytes);
                }
                Ok(())
            },
        )?;
        let mut release = Release {
            reference: reference.to_string(),
            artifact: layout.artifact.clone(),
            profile: profile.map(str::to_owned),
            signatures: Vec::new(),
        };
        let signatures = match author {
            Author::Keys(keys) => keys
                .iter()
                .map(|key| key.sign(&release))
                .collect::<Result<_>>()?,
            Author::Signatures(signatures) => signatures.to_vec(),
        };
        release.add_signatures(&signatures)?;
        self.authorize(&release)?;
        // Its client may divide an archive differently. What counts is that the
        // blobs restore the archive that the release describes.
        if expected.is_some_and(|expected| *expected != layout.artifact) {
            return Err(Error::Integrity(
                "the release does not describe its archive",
            ));
        }
        // Report a conflict before adding anything to the store.
        self.check_available(reference, &release)?;
        let incoming = std::mem::take(&mut *lock(&incoming));
        self.install_blobs(incoming)?;
        let complete = self.commit(reference, &release, &layout)?;
        // Changing an existing record needs the exclusive lock.
        drop(staged);
        if complete {
            Ok(release)
        } else {
            self.add_signatures(reference, &release)
        }
    }

    /// Refuse a publication whose signatures are false, or whose signers may
    /// not publish under its name.
    fn authorize(&self, release: &Release) -> Result<()> {
        let reference = release.validate()?;
        release.signers()?;
        let Some(policy) = self.publishers()? else {
            return Ok(());
        };
        // Repairing or restoring a signed release preserves its existing
        // signatures, including when the record is currently marked deleted.
        let mut full = release.clone();
        if let Ok(existing) = self.record(&reference)
            && existing.release.same_content(release)
        {
            full.add_signatures(&existing.release.signatures)?;
        }
        policy.check(&full).map(|_| ())
    }

    /// The registry's own policy. Without one, names belong to nobody.
    pub fn publishers(&self) -> Result<Option<Policy>> {
        match Policy::load(&self.0.root.join(PUBLISHERS)) {
            Ok(policy) => Ok(Some(policy)),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Change the registry's policy. Later publications follow it.
    pub fn set_publishers(&self, change: impl FnOnce(&mut Policy) -> Result<()>) -> Result<Policy> {
        let _guard = self.exclude()?;
        let mut policy = self.publishers()?.unwrap_or_default();
        change(&mut policy)?;
        self.write_file(&encode(&policy, MAX_RECORD_BYTES)?)?
            .persist(self.0.root.join(PUBLISHERS))
            .map_err(|error| error.error)?;
        flush_directory(&self.0.root)?;
        barrier(&self.0.root)?;
        Ok(policy)
    }

    /// Add new signatures to a published (or deleted) release and return the full record.
    fn add_signatures(&self, reference: &Reference, release: &Release) -> Result<Release> {
        let _guard = self.exclude()?;
        let mut record = self.record(reference)?;
        if !record.release.same_content(release) {
            return Err(record.release.conflict(release));
        }
        if let Some(policy) = self.publishers()? {
            let new = |row: &&Signature| {
                record
                    .release
                    .signatures
                    .iter()
                    .all(|old| old.key != row.key)
            };
            for signature in release.signatures.iter().filter(new) {
                if !policy.permits(reference, &signature.key) {
                    return Err(Error::Untrusted(format!(
                        "{} may not sign {reference}",
                        signature.key
                    )));
                }
            }
        }
        let added = record.release.add_signatures(&release.signatures)?;
        if added || record.deleted {
            self.replace_record(reference, &record.release, false)?;
        }
        Ok(record.release)
    }

    /// Replace a record. The caller excludes other writers.
    fn replace_record(
        &self,
        reference: &Reference,
        release: &Release,
        deleted: bool,
    ) -> Result<()> {
        let path = self.release_path(reference)?;
        self.write_file(&Record::encode(release, deleted)?)?
            .persist(&path)
            .map_err(|error| error.error)?;
        flush_directory(path.parent().expect("a release path has a parent"))?;
        barrier(&self.0.root)?;
        Ok(())
    }

    fn check_available(&self, reference: &Reference, release: &Release) -> Result<()> {
        match self.record(reference) {
            Ok(record) if record.release.same_content(release) => Ok(()),
            Ok(record) => Err(record.release.conflict(release)),
            Err(Error::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Make the archive durable, then its release record, in that order.
    /// Returns false if an existing record lacks some of the signatures.
    fn commit(&self, reference: &Reference, release: &Release, layout: &Layout) -> Result<bool> {
        // Another writer may have installed a blob without flushing it yet, so
        // reused blobs are flushed as well. That costs little when clean.
        let mut paths = Vec::new();
        let mut directories = BTreeSet::from([self.directory("objects")]);
        for blob in layout.blobs() {
            let path = self.blob_path(&blob.sha256)?;
            directories.extend(path.parent().map(Path::to_path_buf));
            paths.push(path);
        }
        parallel(&paths, WORKERS, |path| Ok(flush(path)?))?;
        let directories: Vec<_> = directories.into_iter().collect();
        parallel(&directories, WORKERS, |path| Ok(flush_directory(path)?))?;
        let archive = self.archive_path(&layout.artifact.sha256)?;
        let bytes = encode(layout, MAX_LAYOUT_BYTES)?;
        if !holds(&archive, &bytes)?
            && let Err(error) = self.write_file(&bytes)?.persist(&archive)
            && !holds(&archive, &bytes)?
        {
            return Err(error.error.into());
        }
        flush(&archive)?;
        flush_directory(&self.directory("archives"))?;
        barrier(&self.0.root)?;

        let path = self.release_path(reference)?;
        let releases = self.directory("releases");
        let mut parents = Vec::new();
        for parent in path.ancestors().skip(1) {
            parents.push(parent.to_path_buf());
            if parent == releases {
                break;
            }
        }
        for parent in parents.iter().rev().skip(1) {
            ensure_directory(parent)?;
        }
        let staged = self.write_file(&Record::encode(release, false)?)?;
        let mut complete = true;
        if let Err(error) = staged.persist_noclobber(&path) {
            if error.error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.error.into());
            }
            let existing = self.record(reference)?;
            if !existing.release.same_content(release) {
                return Err(existing.release.conflict(release));
            }
            // Restoring a deleted record or merging additional signatures takes
            // the exclusive lock in `add_signatures` so existing signatures are
            // preserved atomically.
            complete = !existing.deleted && existing.release == *release;
        }
        for parent in &parents {
            flush_directory(parent)?;
        }
        barrier(&self.0.root)?;
        Ok(complete)
    }

    /// Write bytes to a flushed staging file.
    fn write_file(&self, bytes: &[u8]) -> Result<TempPath> {
        let mut file = NamedTempFile::new_in(self.directory("staging"))?;
        file.write_all(bytes)?;
        let path = file.into_temp_path();
        flush(&path)?;
        Ok(path)
    }

    /// Publish an archive whose blobs are already stored, or that `load` can
    /// supply. `Error::Missing` lists the blobs that neither can provide.
    pub(crate) fn receive(
        &self,
        reference: &Reference,
        release: &Release,
        layout: Layout,
        load: impl Fn(&Blob) -> Result<Vec<u8>> + Sync,
    ) -> Result<Release> {
        if release.validate()? != *reference || release.artifact != layout.artifact {
            return Err(Error::Integrity("release and layout binding"));
        }
        // Refuse before any work. The full check repeats this with the record
        // that it derives from the archive.
        self.authorize(release)?;
        let published = match self.resolve(reference) {
            Ok(existing) if existing.same_content(release) => true,
            Ok(existing) => return Err(existing.conflict(release)),
            Err(Error::NotFound(_) | Error::Deleted(_)) => false,
            Err(error) => return Err(error),
        };
        let guard = self.share()?;
        let plan = Plan::new(layout, self.0.settings.maximum)?;
        let missing = Mutex::new(Vec::new());
        let repaired = Mutex::new(Vec::new());
        parallel(&plan.layout.blobs(), WORKERS, |blob| {
            match self.load_blob(blob) {
                Ok(_) => return Ok(()),
                Err(Error::Missing(_) | Error::Integrity(_)) => (),
                Err(error) => return Err(error),
            }
            match load(blob) {
                Ok(data) => {
                    blob.check(&data)?;
                    self.store_blob(blob, &data)?;
                    repaired
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(self.blob_path(&blob.sha256)?);
                    Ok(())
                }
                Err(Error::Missing(_)) => {
                    missing
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(blob.clone());
                    Ok(())
                }
                Err(error) => Err(error),
            }
        })?;
        let missing = missing
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !missing.is_empty() {
            // Wait for other writers without holding the lock that they need.
            drop(guard);
            self.remove_damaged(&missing)?;
            return Err(Error::Missing(missing.len()));
        }
        let repaired = repaired
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // An intact release needs no second validation, but any repaired or
        // freshly stored blobs must be flushed durably before acknowledging.
        let stored = read_json::<Layout>(
            &self.archive_path(&plan.layout.artifact.sha256)?,
            MAX_LAYOUT_BYTES,
        );
        if published && stored.is_ok_and(|stored| stored == plan.layout) {
            if !repaired.is_empty() {
                let mut directories = BTreeSet::from([self.directory("objects")]);
                for path in &repaired {
                    directories.extend(path.parent().map(Path::to_path_buf));
                }
                parallel(&repaired, WORKERS, |path| Ok(flush(path)?))?;
                let directories: Vec<_> = directories.into_iter().collect();
                parallel(&directories, WORKERS, |path| Ok(flush_directory(path)?))?;
                barrier(&self.0.root)?;
            }
            drop(guard);
            return self.add_signatures(reference, release);
        }
        let verified_blobs: std::collections::HashSet<String> = plan
            .layout
            .blobs()
            .into_iter()
            .map(|blob| blob.sha256)
            .collect();
        let mut staged = self.stage(&guard)?;
        drop(guard);
        for (section, _) in sections(&plan) {
            let bytes = plan.restore(section, self)?;
            staged.file.write_all(&bytes)?;
        }
        self.publish_staged_with_verified(
            reference,
            release.profile.as_deref(),
            staged,
            Some(&plan.layout.artifact),
            Author::Signatures(&release.signatures),
            Some(&verified_blobs),
        )
    }

    /// Remove blobs whose bytes do not match their digest, so that inventories
    /// report them as missing and clients send them again. Excluding writers
    /// protects a good copy that another publication has just installed.
    fn remove_damaged(&self, blobs: &[Blob]) -> Result<()> {
        let _guard = self.exclude()?;
        for blob in blobs {
            match self.load_blob(blob) {
                Err(Error::Integrity(_)) => fs::remove_file(self.blob_path(&blob.sha256)?)?,
                Ok(_) | Err(Error::Missing(_)) => (),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(crate) fn load_blob(&self, blob: &Blob) -> Result<Vec<u8>> {
        blob.validate()?;
        let mut file = match File::open(self.blob_path(&blob.sha256)?) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::Missing(1));
            }
            Err(error) => return Err(error.into()),
        };
        if file.metadata()?.len() != blob.bytes {
            return Err(Error::Integrity("stored blob digest or length"));
        }
        let mut data = vec![0; blob.bytes as usize];
        file.read_exact(&mut data)?;
        blob.check(&data)?;
        Ok(data)
    }

    /// A stored blob by its digest alone.
    pub(crate) fn stored_blob(&self, digest: &str) -> Result<Vec<u8>> {
        let bytes = match fs::metadata(self.blob_path(digest)?) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NotFound(digest.into()));
            }
            Err(error) => return Err(error.into()),
        };
        self.load_blob(&Blob {
            sha256: digest.into(),
            bytes,
        })
    }

    /// The subset of `blobs` that a client still has to send. Finding a blob
    /// restarts its grace period, so that collection cannot take it before
    /// the client's publication arrives.
    pub(crate) fn missing_blobs(&self, blobs: Vec<Blob>) -> Result<Vec<Blob>> {
        let _guard = self.share()?;
        let mut seen = std::collections::HashSet::with_capacity(blobs.len());
        let mut missing = Vec::new();
        for blob in blobs {
            blob.validate()?;
            if !seen.insert(blob.clone()) {
                continue;
            }
            let options = OpenOptions::new()
                .read(true)
                .write(cfg!(windows))
                .open(self.blob_path(&blob.sha256)?);
            match options {
                Ok(file) if file.metadata()?.len() == blob.bytes => {
                    file.set_modified(SystemTime::now())?;
                }
                Ok(_) => missing.push(blob),
                Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(blob),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(missing)
    }

    /// Store verified bytes, replacing a damaged file with the same name.
    fn store_blob(&self, blob: &Blob, data: &[u8]) -> Result<()> {
        let mut file = NamedTempFile::new_in(self.directory("staging"))?;
        file.write_all(data)?;
        self.install_blob(blob, file.into_temp_path())
    }

    pub(crate) fn install_staged(&self, blob: &Blob, staged: Staged) -> Result<()> {
        let Staged { file, _guard } = staged;
        self.install_blob(blob, file.into_temp_path())
    }

    fn install_blobs(&self, staged: Vec<(Blob, TempPath)>) -> Result<()> {
        let mut parents = BTreeSet::new();
        let mut moves = Vec::with_capacity(staged.len());
        for (blob, source) in staged {
            let path = self.blob_path(&blob.sha256)?;
            let parent = path.parent().expect("a blob path has a parent");
            if !parents.contains(parent) {
                parents.insert(parent.to_path_buf());
            }
            moves.push(Mutex::new(Some((blob, source, path))));
        }
        for parent in &parents {
            ensure_directory(parent)?;
        }
        parallel(&moves, WORKERS, |row| match lock(row).take() {
            Some((blob, source, path)) => self.move_blob(&blob, source, &path),
            None => Ok(()),
        })
    }

    fn install_blob(&self, blob: &Blob, staged: TempPath) -> Result<()> {
        let path = self.blob_path(&blob.sha256)?;
        ensure_directory(path.parent().expect("a blob path has a parent"))?;
        self.move_blob(blob, staged, &path)
    }

    /// Windows does not always replace a file that somebody has open, such as
    /// another publisher or a virus scanner. The name of a blob is its content,
    /// so an intact file with that name is as good as the new one.
    fn move_blob(&self, blob: &Blob, staged: TempPath, path: &Path) -> Result<()> {
        match staged.persist(path) {
            Ok(()) => Ok(()),
            Err(_) if self.load_blob(blob).is_ok() => Ok(()),
            Err(error) => Err(error.error.into()),
        }
    }

    fn record(&self, reference: &Reference) -> Result<Record> {
        let row: StoredRecord = match read_json(&self.release_path(reference)?, MAX_RECORD_BYTES) {
            Err(Error::NotFound(_)) => return Err(Error::NotFound(reference.to_string())),
            result => result?,
        };
        let release = Release {
            reference: row.reference,
            artifact: row.artifact,
            profile: row.profile,
            signatures: row.signatures,
        };
        if release.validate()? != *reference {
            return Err(Error::Integrity("release name binding"));
        }
        Ok(Record {
            release,
            deleted: row.deleted,
        })
    }

    /// The record of a release.
    pub fn resolve(&self, reference: &Reference) -> Result<Release> {
        let record = self.record(reference)?;
        if record.deleted {
            return Err(Error::Deleted(reference.to_string()));
        }
        Ok(record.release)
    }

    /// Withdraw a release. Its coordinate stays reserved for the same bytes,
    /// and `collect` later reclaims storage that no other release uses.
    pub fn delete(&self, reference: &Reference) -> Result<Release> {
        let _guard = self.exclude()?;
        let release = self.resolve(reference)?;
        self.replace_record(reference, &release, true)?;
        Ok(release)
    }

    /// One page of releases, ordered by namespace, name and version.
    pub fn list(&self, query: &Query) -> Result<Page> {
        query.validate()?;
        let limit = query.page_limit();
        let after = query
            .after
            .as_deref()
            .map(str::parse::<Reference>)
            .transpose()?;
        let after = after
            .as_ref()
            .map(|row| (&*row.namespace, &*row.name, &*row.version));
        let mut page = Page::default();
        let mut last = None;
        let (mut scanned, mut bytes) = (0, 0);
        let root = self.directory("releases");
        for namespace in children(&root)? {
            if after.is_some_and(|after| *namespace < *after.0)
                || !query.may_contain(&format!("{namespace}/"))
            {
                continue;
            }
            let directory = root.join(component(&namespace));
            for name in children(&directory)? {
                if after.is_some_and(|after| (&*namespace, &*name) < (after.0, after.1))
                    || !query.may_contain(&format!("{namespace}/{name}@"))
                {
                    continue;
                }
                let directory = directory.join(component(&name));
                for version in children(&directory)? {
                    if after.is_some_and(|after| (&*namespace, &*name, &*version) <= after) {
                        continue;
                    }
                    let reference = Reference::new(&namespace, &name, &version)?;
                    let key = reference.to_string();
                    if !query.may_contain(&key) {
                        continue;
                    }
                    if page.releases.len() == limit || scanned == MAX_SCAN || bytes > MAX_PAGE_BYTES
                    {
                        page.next = last;
                        return Ok(page);
                    }
                    scanned += 1;
                    match self.record(&reference) {
                        Ok(record) if record.deleted => (),
                        Ok(record) => {
                            if record.release.matches(query) {
                                bytes += fs::metadata(directory.join(component(&version)))?.len();
                                page.releases.push(record.release);
                            }
                        }
                        // A concurrent change or one damaged record must not
                        // hide the rest of the catalog.
                        Err(Error::NotFound(_)) => (),
                        Err(Error::Json(_) | Error::Integrity(_) | Error::Invalid(_)) => {
                            page.damaged.push(key.clone());
                        }
                        Err(error) => return Err(error),
                    }
                    last = Some(key);
                }
            }
        }
        Ok(page)
    }

    /// Every live and deleted record, for maintenance.
    pub(crate) fn each_record(
        &self,
        mut visit: impl FnMut(&Reference, Result<(Release, bool)>) -> Result<()>,
    ) -> Result<()> {
        let root = self.directory("releases");
        for namespace in children(&root)? {
            let directory = root.join(component(&namespace));
            for name in children(&directory)? {
                for version in children(&directory.join(component(&name)))? {
                    let reference = Reference::new(&namespace, &name, &version)?;
                    let record = self.record(&reference);
                    visit(&reference, record.map(|row| (row.release, row.deleted)))?;
                }
            }
        }
        Ok(())
    }

    /// Random access to a stored archive by its SHA-256 digest.
    pub fn archive(&self, digest: &str) -> Result<ArchiveReader> {
        Ok(ArchiveReader::new(self.clone(), self.plan(digest)?))
    }

    /// Resolve a release and write its archive to a new file.
    pub fn fetch(&self, reference: &Reference, output: impl AsRef<Path>) -> Result<Release> {
        let release = self.resolve(reference)?;
        self.fetch_release(&release, output)?;
        Ok(release)
    }

    /// Fetch exactly the archive of a release that the caller has checked.
    pub fn fetch_release(&self, release: &Release, output: impl AsRef<Path>) -> Result<()> {
        let mut download = Download::new(output.as_ref())?;
        let archive = at_path(&self.0.root, self.archive(&release.artifact.sha256))?;
        self.observer()
            .start(Step::Receiving, Some(release.artifact.bytes));
        io::copy(&mut Observed::new(archive, self.observer()), &mut download)?;
        download.finish(release)
    }

    pub(crate) fn plan(&self, digest: &str) -> Result<Arc<Plan>> {
        let path = self.archive_path(digest)?;
        // Another process can replace or remove a layout.
        let stamp = |metadata: fs::Metadata| Ok((metadata.modified()?, metadata.len()));
        let (time, length) = match fs::metadata(&path).and_then(stamp) {
            Ok(stamp) => stamp,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NotFound(digest.into()));
            }
            Err(error) => return Err(error.into()),
        };
        let key = (digest.to_owned(), time, length);
        if let Some(plan) = self.0.plans.get(&key) {
            return Ok(plan);
        }
        let layout: Layout = read_json(&path, MAX_LAYOUT_BYTES)?;
        if layout.artifact.sha256 != digest {
            return Err(Error::Integrity("archive digest binding"));
        }
        let plan = Arc::new(Plan::new(layout, self.0.settings.maximum)?);
        self.0.plans.insert(key, plan.clone(), plan.weight());
        Ok(plan)
    }

    /// Drop cached layouts after their files may have been removed.
    pub(crate) fn forget(&self) {
        self.0.plans.clear();
        self.0.links.clear();
        self.0.sections.clear();
    }

    pub(crate) fn cached_section(
        &self,
        plan: &Plan,
        section: Section,
        start: u64,
    ) -> Result<Arc<Vec<u8>>> {
        let end = plan.end(section, start);
        let key = (plan.layout.artifact.sha256.clone(), start, end);
        if let Some(bytes) = self.0.sections.get(&key) {
            return Ok(bytes);
        }
        let bytes = Arc::new(plan.restore(section, self)?);
        self.0.sections.insert(key, bytes.clone(), bytes.len());
        Ok(bytes)
    }

    pub(crate) fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        check_digest(digest)?;
        Ok(self.directory("objects").join(&digest[..2]).join(digest))
    }

    pub(crate) fn archive_path(&self, digest: &str) -> Result<PathBuf> {
        check_digest(digest)?;
        Ok(self.directory("archives").join(digest))
    }

    fn release_path(&self, reference: &Reference) -> Result<PathBuf> {
        let Reference {
            namespace,
            name,
            version,
        } = Reference::new(&reference.namespace, &reference.name, &reference.version)?;
        Ok(self
            .directory("releases")
            .join(component(&namespace))
            .join(component(&name))
            .join(component(&version)))
    }
}

impl Backend for Registry {
    fn settings(&self) -> &Settings {
        &self.0.settings
    }

    fn resolve(&self, reference: &Reference) -> Result<Release> {
        at_path(&self.0.root, self.resolve(reference))
    }

    fn list(&self, query: &Query) -> Result<Page> {
        at_path(&self.0.root, self.list(query))
    }

    fn layout(&self, release: &Release) -> Result<Layout> {
        let plan = at_path(&self.0.root, self.plan(&release.artifact.sha256))?;
        Ok(plan.layout.clone())
    }

    fn blob(&self, blob: &Blob) -> Result<Vec<u8>> {
        at_path(&self.0.root, self.load_blob(blob))
    }

    fn publish_layout(
        &self,
        release: &Release,
        layout: &Layout,
        load: Load<'_>,
    ) -> Result<Release> {
        let reference = release.reference.parse()?;
        let observed = |blob: &Blob| {
            let data = load(blob)?;
            self.observer().advance(blob.bytes);
            Ok(data)
        };
        at_path(
            &self.0.root,
            self.receive(&reference, release, layout.clone(), observed),
        )
    }

    fn publish_file(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: &Path,
        keys: &[SigningKey],
    ) -> Result<Release> {
        self.publish_file(reference, profile, path, keys)
    }

    fn fetch_release(&self, release: &Release, output: &Path) -> Result<()> {
        self.fetch_release(release, output)
    }

    fn open_archive(&self, release: &Release) -> Result<Archive<'_>> {
        let archive = at_path(&self.0.root, self.archive(&release.artifact.sha256))?;
        Archive::new(archive)
    }

    fn is_local(&self) -> bool {
        true
    }
}

impl crate::layout::BlobSource for Registry {
    fn chunk(&self, blob: &Blob) -> Result<Vec<u8>> {
        self.load_blob(blob)
    }

    fn links(&self, blob: &Blob) -> Result<Arc<Vec<u8>>> {
        if let Some(bytes) = self.0.links.get(&blob.sha256) {
            return Ok(bytes);
        }
        let bytes = Arc::new(self.load_blob(blob)?);
        self.0
            .links
            .insert(blob.sha256.clone(), bytes.clone(), bytes.len());
        Ok(bytes)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // No update here leaves a value half changed.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Only archives can be published.
pub(crate) fn directory(path: &Path) -> Error {
    let path = path.display();
    Error::Invalid(format!(
        "{path} is a directory; make an archive of it first: sac pack {path} {path}.sac"
    ))
}

/// Say which file an operating-system error is about.
pub(crate) fn in_file(path: &Path, error: io::Error) -> Error {
    Error::Io(name_path(path, error))
}

fn name_path(path: &Path, error: io::Error) -> io::Error {
    let kind = error.kind();
    let reason = match kind {
        io::ErrorKind::NotFound => "no such file".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::StorageFull => "the disk is full".into(),
        io::ErrorKind::ReadOnlyFilesystem => "the disk is read-only".into(),
        _ => error.to_string(),
    };
    io::Error::new(kind, format!("{}: {reason}", path.display()))
}

/// Say where a bare operating-system error happened. Errors that name their
/// file already stay as they are.
pub(crate) fn at_path<T>(path: &Path, result: Result<T>) -> Result<T> {
    result.map_err(|error| match error {
        Error::Io(error) if error.raw_os_error().is_some() => in_file(path, error),
        error => error,
    })
}

/// A local file is in the way. This is not a conflict between releases.
pub(crate) fn already_exists(path: &Path) -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{} already exists, and is never replaced", path.display()),
    ))
}

/// Coordinates contain names that some filesystems reserve or alter, such as
/// `con` or `1.`. The marks keep every directory entry ordinary.
fn component(part: &str) -> String {
    format!("+{part}+")
}

/// Sorted coordinate parts in one release directory.
fn children(directory: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if let Some(part) = name
            .to_str()
            .and_then(|name| name.strip_prefix('+')?.strip_suffix('+'))
            .filter(|part| crate::valid_part(part))
        {
            names.push(part.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

/// Whether a regular file already holds exactly these bytes.
fn holds(path: &Path, expected: &[u8]) -> Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() != expected.len() as u64 {
        return Ok(false);
    }
    let mut buffer = vec![0; expected.len().min(256 << 10)];
    for chunk in expected.chunks(buffer.len().max(1)) {
        file.read_exact(&mut buffer[..chunk.len()])?;
        if buffer[..chunk.len()] != *chunk {
            return Ok(false);
        }
    }
    Ok(true)
}

fn encode(value: &impl Serialize, maximum: u64) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() as u64 > maximum {
        return Err(Error::Limit("serialized registry record size"));
    }
    Ok(bytes)
}

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path, maximum: u64) -> Result<T> {
    let file = File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::NotFound(
                path.file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy()
                    .into(),
            )
        } else {
            Error::Io(error)
        }
    })?;
    let mut bytes = Vec::new();
    copy_bounded(file, &mut bytes, maximum)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Reports every byte that is read.
struct Observed<'a, R> {
    inner: R,
    observer: &'a dyn Observer,
}

impl<'a, R> Observed<'a, R> {
    fn new(inner: R, observer: &'a dyn Observer) -> Self {
        Self { inner, observer }
    }
}

impl<R: Read> Read for Observed<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.observer.advance(count as u64);
        Ok(count)
    }
}

/// A new file that appears at its destination only after its exact digest has
/// been verified.
pub(crate) struct Download {
    file: NamedTempFile,
    destination: PathBuf,
    digest: Sha256,
    length: u64,
}

impl Download {
    pub fn new(destination: &Path) -> Result<Self> {
        if fs::symlink_metadata(destination).is_ok() {
            return Err(already_exists(destination));
        }
        let file = NamedTempFile::new_in(parent(destination));
        Ok(Self {
            // The temporary name that this error holds would only confuse.
            file: file
                .map_err(|error| in_file(parent(destination), io::Error::from(error.kind())))?,
            destination: destination.into(),
            digest: Sha256::new(),
            length: 0,
        })
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    /// Forget everything received, to start the transfer again.
    pub fn restart(&mut self) -> Result<()> {
        self.file.as_file().set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.digest = Sha256::new();
        self.length = 0;
        Ok(())
    }

    pub fn finish(self, release: &Release) -> Result<()> {
        let artifact = &release.artifact;
        if self.length != artifact.bytes || hex::encode(self.digest.finalize()) != artifact.sha256 {
            return Err(Error::Integrity("download digest or length"));
        }
        self.file.as_file().sync_all()?;
        self.file
            .persist_noclobber(&self.destination)
            .map_err(|error| error.error)?;
        flush_directory(parent(&self.destination))?;
        Ok(())
    }
}

impl Write for Download {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self
            .file
            .write(bytes)
            .map_err(|error| name_path(&self.destination, error))?;
        self.digest.update(&bytes[..count]);
        self.length += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fixture::Archive, layout::split_to};
    use std::collections::HashMap;

    /// Blobs and a layout as another version of this program might make them.
    fn divide(
        archive: &[u8],
        artifact: &Artifact,
        target: usize,
    ) -> (Layout, HashMap<Blob, Vec<u8>>) {
        let blobs = Mutex::new(HashMap::new());
        let split = split_to(archive, archive.len() as u64, target, |_, blob, data| {
            blobs.lock().unwrap().insert(blob.clone(), data.to_vec());
            Ok(())
        })
        .unwrap();
        (
            split.into_layout(artifact.clone()),
            blobs.into_inner().unwrap(),
        )
    }

    fn read(registry: &Registry, digest: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut archive = registry.archive(digest).unwrap();
        archive.read_to_end(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn archives_that_another_version_divided_differently_stay_usable() {
        let root = tempfile::tempdir().unwrap();
        let bytes = Archive {
            nodes: 3000,
            ..Archive::default()
        }
        .build();
        let own = Registry::create(root.path().join("own"), 1 << 30).unwrap();
        let reference = "team/a@1".parse().unwrap();
        let release = own.publish(&reference, None, &*bytes).unwrap();
        let digest = &release.artifact.sha256;
        let usual = own.plan(digest).unwrap().layout.clone();
        let (layout, blobs) = divide(&bytes, &release.artifact, 40 << 10);
        assert_ne!(layout, usual);

        // A registry accepts such an upload, and stores it in its own way.
        let other = Registry::create(root.path().join("other"), 1 << 30).unwrap();
        let load = |blob: &Blob| blobs.get(blob).cloned().ok_or(Error::Missing(1));
        let received = other
            .receive(&reference, &release, layout.clone(), load)
            .unwrap();
        assert_eq!(received, release);
        assert_eq!(other.plan(digest).unwrap().layout, usual);
        assert!(read(&other, digest) == bytes);
        // A layout must still describe the archive of its release.
        let mut false_claim = (release.clone(), layout.clone());
        false_claim.0.artifact.commit_id = "0".repeat(64);
        false_claim.1.artifact.commit_id = "0".repeat(64);
        let third = Registry::create(root.path().join("third"), 1 << 30).unwrap();
        assert!(matches!(
            third.receive(&reference, &false_claim.0, false_claim.1, load),
            Err(Error::Integrity(_))
        ));

        // A directory that such a version wrote, read by a server with caches
        // while another process publishes the same archive again.
        for (blob, data) in &blobs {
            own.store_blob(blob, data).unwrap();
        }
        let encoded = encode(&layout, MAX_LAYOUT_BYTES).unwrap();
        fs::write(own.archive_path(digest).unwrap(), encoded).unwrap();
        let server = Registry::open(root.path().join("own"), 1 << 30)
            .unwrap()
            .with_cache(64 << 20);
        assert!(read(&server, digest) == bytes);
        // Without cached sections, each read needs the blobs of its layout.
        let plain = Registry::open(root.path().join("own"), 1 << 30).unwrap();
        assert!(read(&plain, digest) == bytes);
        own.publish(&reference, None, &*bytes).unwrap();
        assert_eq!(own.plan(digest).unwrap().layout, usual);
        assert!(read(&server, digest) == bytes);
        // Collection now removes the blobs that only the old layout named.
        let removed = own.collect(std::time::Duration::ZERO, false).unwrap();
        assert!(removed.blobs > 0);
        assert!(read(&server, digest) == bytes);
        assert!(read(&plain, digest) == bytes);
        assert!(server.verify().unwrap().problems.is_empty());
        fs::remove_file(own.archive_path(digest).unwrap()).unwrap();
        assert!(matches!(server.archive(digest), Err(Error::NotFound(_))));
    }

    /// A blob that cannot be replaced is fine if it is intact, and only then.
    #[test]
    fn an_intact_blob_that_cannot_be_replaced_is_installed_already() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::create(root.path().join("registry"), 1 << 30).unwrap();
        let data = b"some bytes".to_vec();
        let blob = Blob {
            sha256: crate::sha256(&data),
            bytes: data.len() as u64,
        };
        // Moving a file that has gone fails on every system.
        let gone = || {
            let file = NamedTempFile::new_in(registry.directory("staging")).unwrap();
            let path = file.into_temp_path();
            fs::remove_file(&path).unwrap();
            path
        };
        assert!(registry.install_blob(&blob, gone()).is_err());
        registry.store_blob(&blob, &data).unwrap();
        registry.install_blob(&blob, gone()).unwrap();
        fs::write(registry.blob_path(&blob.sha256).unwrap(), b"other data").unwrap();
        assert!(registry.install_blob(&blob, gone()).is_err());
    }

    #[test]
    fn receive_repairs_damaged_blob_on_published_release_and_missing_blobs_deduplicates() {
        let root = tempfile::tempdir().unwrap();
        let bytes = Archive {
            nodes: 500,
            ..Archive::default()
        }
        .build();
        let registry = Registry::create(root.path().join("reg"), 1 << 30).unwrap();
        let reference: Reference = "team/repair@1".parse().unwrap();
        let release = registry.publish(&reference, None, &*bytes).unwrap();
        let plan = registry.plan(&release.artifact.sha256).unwrap();
        let layout = plan.layout.clone();
        let first_blob = layout.blobs().into_iter().next().unwrap();
        let good_bytes = registry.load_blob(&first_blob).unwrap();

        // Corrupt the stored blob on disk, verify damage is detected, then
        // verify `missing_blobs` deduplicates 50 identical entries to 1.
        let blob_path = registry.blob_path(&first_blob.sha256).unwrap();
        fs::write(&blob_path, b"corrupt").unwrap();
        let repeated = vec![first_blob.clone(); 50];
        let missing = registry.missing_blobs(repeated).unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0], first_blob);

        // Re-receiving the exact published release + layout repairs and
        // durably flushes the damaged blob on disk.
        let repaired = registry
            .receive(&reference, &release, layout, |blob| {
                if *blob == first_blob {
                    Ok(good_bytes.clone())
                } else {
                    Err(Error::Missing(1))
                }
            })
            .unwrap();
        assert_eq!(repaired, release);
        assert!(registry.verify().unwrap().problems.is_empty());
        assert_eq!(read(&registry, &release.artifact.sha256), bytes);
    }
}
