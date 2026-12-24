//! The filesystem registry: content-addressed blobs, archive layouts and
//! immutable release records in one directory.
use crate::{
    Artifact, Error, MAX_LAYOUT_BYTES, MAX_RECORD_BYTES, Page, Query, Reference, Release, Result,
    archive::{ArchiveReader, Check, admit, sections},
    cache::Cache,
    check_digest,
    durable::{barrier, ensure_directory, flush, flush_directory},
    layout::{Blob, Layout, Plan, Section},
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
    maximum: u64,
    writable: bool,
    plans: Cache<String, Plan>,
    links: Cache<String, Vec<u8>>,
    sections: Cache<(String, u64), Vec<u8>>,
}

/// A registry directory. Clones share their caches.
#[derive(Clone)]
pub struct Registry(Arc<Inner>);

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("root", &self.0.root)
            .field("maximum", &self.0.maximum)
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
                return Err(Error::NotFound(format!(
                    "no SAC registry at {}",
                    root.display()
                )));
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
        let root = fs::canonicalize(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::NotFound(format!("no SAC registry at {}", path.as_ref().display()))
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
    pub fn create(path: impl AsRef<Path>, maximum: u64) -> Result<Self> {
        fs::create_dir_all(&path)?;
        let root = fs::canonicalize(path)?;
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
        Ok(Self(Arc::new(Inner {
            root,
            maximum,
            writable,
            plans: Cache::new(32 << 20),
            links: Cache::new(16 << 20),
            sections: Cache::new(0),
        })))
    }

    /// Keep up to `bytes` of restored archive sections in memory. This helps
    /// a server that answers many small ranges.
    #[must_use]
    pub fn with_cache(self, bytes: usize) -> Self {
        Self(Arc::new(Inner {
            root: self.0.root.clone(),
            maximum: self.0.maximum,
            writable: self.0.writable,
            plans: Cache::new(32 << 20),
            links: Cache::new(16 << 20),
            sections: Cache::new(bytes),
        }))
    }

    pub fn maximum(&self) -> u64 {
        self.0.maximum
    }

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
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.0.root.join("lock"))?)
    }

    /// Keep maintenance away while blobs are staged or not yet referenced.
    pub(crate) fn share(&self) -> Result<Arc<Guard>> {
        let file = self.lock_file()?;
        file.lock_shared()?;
        Ok(Arc::new(Guard { _file: file }))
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
        copy_bounded(input, &mut staged.file, self.0.maximum)?;
        self.publish_staged(reference, profile, staged, None, Author::Keys(keys))
    }

    /// Publish the archive in a file, like `publish_signed`. Where the
    /// filesystem can clone files, this copies no data.
    pub fn publish_file(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: impl AsRef<Path>,
        keys: &[SigningKey],
    ) -> Result<Release> {
        let path = path.as_ref();
        if !fs::metadata(path)?.is_file() {
            // A pipe has no length and can be read only once.
            return self.publish_signed(reference, profile, File::open(path)?, keys);
        }
        if fs::metadata(path)?.len() > self.0.maximum {
            return Err(Error::Limit("artifact length"));
        }
        let guard = self.share()?;
        // Cloning needs a destination that does not exist yet. Only registry
        // processes write to this directory, and each picks a random name.
        let name = self.stage(&guard)?.file.into_temp_path().to_path_buf();
        let clone = TempPath::try_from_path(name)?;
        fs::copy(path, &clone)?;
        let staged = Staged {
            file: NamedTempFile::from_parts(File::open(&clone)?, clone),
            _guard: guard,
        };
        self.publish_staged(reference, profile, staged, None, Author::Keys(keys))
    }

    pub(crate) fn publish_staged(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        staged: Staged,
        expected: Option<&Layout>,
        author: Author<'_>,
    ) -> Result<Release> {
        // Blobs reach the shared store only after the whole archive passes.
        let incoming: Mutex<Vec<(Blob, TempPath)>> = Mutex::default();
        let layout = admit(
            || Ok(File::open(staged.file.path())?),
            self.0.maximum,
            Check::Full,
            |_, blob, data| {
                if !holds(&self.blob_path(&blob.sha256)?, data)? {
                    let mut file = NamedTempFile::new_in(self.directory("staging"))?;
                    file.write_all(data)?;
                    // A repeated blob replaces an equal file later.
                    lock(&incoming).push((blob.clone(), file.into_temp_path()));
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
        if expected.is_some_and(|expected| *expected != layout) {
            return Err(Error::Integrity("received layout differs from the archive"));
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
        // Repairing a signed release takes its archive, not another signature.
        let mut full = release.clone();
        if let Ok(existing) = self.resolve(&reference)
            && existing.same_content(release)
        {
            full.add_signatures(&existing.signatures)?;
        }
        policy.check(&full).map(|_| ())
    }

    /// The registry's own policy. Without one, names belong to nobody.
    pub fn publishers(&self) -> Result<Option<Policy>> {
        match Policy::load(&self.0.root.join(PUBLISHERS)) {
            Ok(policy) => Ok(Some(policy)),
            Err(Error::NotFound(_)) => Ok(None),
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

    /// Add new signatures to a published release and return the full record.
    fn add_signatures(&self, reference: &Reference, release: &Release) -> Result<Release> {
        let _guard = self.exclude()?;
        let mut existing = self.resolve(reference)?;
        if !existing.same_content(release) {
            return Err(existing.conflict(release));
        }
        if let Some(policy) = self.publishers()? {
            let new = |row: &&Signature| existing.signatures.iter().all(|old| old.key != row.key);
            for signature in release.signatures.iter().filter(new) {
                if !policy.permits(reference, &signature.key) {
                    return Err(Error::Untrusted(format!(
                        "{} may not sign {reference}",
                        signature.key
                    )));
                }
            }
        }
        if existing.add_signatures(&release.signatures)? {
            self.replace_record(reference, &existing, false)?;
        }
        Ok(existing)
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
        for blob in layout.unique_blobs() {
            let path = self.blob_path(&blob.sha256)?;
            directories.extend(path.parent().map(Path::to_path_buf));
            paths.push(path);
        }
        parallel(&paths, WORKERS, |path| Ok(flush(path)?))?;
        let directories: Vec<_> = directories.into_iter().collect();
        parallel(&directories, WORKERS, |path| Ok(flush_directory(path)?))?;
        let archive = self.archive_path(&layout.artifact.sha256)?;
        let bytes = encode(layout, MAX_LAYOUT_BYTES)?;
        if !holds(&archive, &bytes)? {
            self.write_file(&bytes)?
                .persist(&archive)
                .map_err(|error| error.error)?;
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
            if existing.deleted {
                error.path.persist(&path).map_err(|error| error.error)?;
            } else {
                complete = existing.release == *release;
            }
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
    pub(crate) fn publish_layout(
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
        let plan = Plan::new(layout, self.0.maximum)?;
        let missing = Mutex::new(Vec::new());
        parallel(&plan.layout.unique_blobs(), WORKERS, |blob| {
            match self.load_blob(blob) {
                Ok(_) => return Ok(()),
                Err(Error::Missing(_) | Error::Integrity(_)) => (),
                Err(error) => return Err(error),
            }
            match load(blob) {
                Ok(data) => {
                    blob.check(&data)?;
                    self.store_blob(blob, &data)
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
        // An intact release needs no second validation.
        let stored = read_json::<Layout>(
            &self.archive_path(&plan.layout.artifact.sha256)?,
            MAX_LAYOUT_BYTES,
        );
        if published && stored.is_ok_and(|stored| stored == plan.layout) {
            drop(guard);
            return self.add_signatures(reference, release);
        }
        let mut staged = self.stage(&guard)?;
        drop(guard);
        for (section, _) in sections(&plan) {
            let bytes = plan.restore(section, self)?;
            staged.file.write_all(&bytes)?;
        }
        self.publish_staged(
            reference,
            release.profile.as_deref(),
            staged,
            Some(&plan.layout),
            Author::Signatures(&release.signatures),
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

    /// The subset of `blobs` that a client still has to send. Finding a blob
    /// restarts its grace period, so that collection cannot take it before
    /// the client's publication arrives.
    pub(crate) fn missing_blobs(&self, blobs: Vec<Blob>) -> Result<Vec<Blob>> {
        let _guard = self.share()?;
        let mut missing = Vec::new();
        for blob in blobs {
            blob.validate()?;
            let options = OpenOptions::new()
                .read(true)
                .write(cfg!(windows))
                .open(self.blob_path(&blob.sha256)?);
            match options {
                Ok(file) if file.metadata()?.len() == blob.bytes => {
                    file.set_modified(std::time::SystemTime::now())?;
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
            parents.extend(path.parent().map(Path::to_path_buf));
            moves.push(Mutex::new(Some((source, path))));
        }
        for parent in &parents {
            ensure_directory(parent)?;
        }
        parallel(&moves, WORKERS, |row| {
            if let Some((source, path)) = lock(row).take() {
                source.persist(path).map_err(|error| error.error)?;
            }
            Ok(())
        })
    }

    fn install_blob(&self, blob: &Blob, staged: TempPath) -> Result<()> {
        let path = self.blob_path(&blob.sha256)?;
        ensure_directory(path.parent().expect("a blob path has a parent"))?;
        staged.persist(path).map_err(|error| error.error)?;
        Ok(())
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
                        page.next = page.last.take();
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
                    page.last = Some(key);
                }
            }
        }
        page.last = None;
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

    pub fn archive(&self, digest: &str) -> Result<ArchiveReader> {
        Ok(ArchiveReader::new(self.clone(), self.plan(digest)?))
    }

    pub fn fetch(&self, reference: &Reference, output: impl AsRef<Path>) -> Result<Release> {
        let release = self.resolve(reference)?;
        self.fetch_release(&release, output)?;
        Ok(release)
    }

    /// Fetch exactly the archive of a release that the caller has checked.
    pub fn fetch_release(&self, release: &Release, output: impl AsRef<Path>) -> Result<()> {
        let mut download = Download::new(output.as_ref())?;
        io::copy(&mut self.archive(&release.artifact.sha256)?, &mut download)?;
        download.finish(release)
    }

    pub(crate) fn plan(&self, digest: &str) -> Result<Arc<Plan>> {
        let key = digest.to_owned();
        if let Some(plan) = self.0.plans.get(&key) {
            return Ok(plan);
        }
        let layout: Layout = read_json(&self.archive_path(digest)?, MAX_LAYOUT_BYTES)?;
        if layout.artifact.sha256 != digest {
            return Err(Error::Integrity("archive digest binding"));
        }
        let plan = Arc::new(Plan::new(layout, self.0.maximum)?);
        self.0.plans.insert(key, plan.clone(), plan.weight());
        Ok(plan)
    }

    /// Drop cached layouts after their files may have been removed.
    pub(crate) fn forget(&self) {
        self.0.plans.clear();
        self.0.links.clear();
        self.0.sections.clear();
    }

    pub(crate) fn section(
        &self,
        plan: &Plan,
        section: Section,
        start: u64,
    ) -> Result<Arc<Vec<u8>>> {
        let key = (plan.layout.artifact.sha256.clone(), start);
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
            return Err(Error::Conflict(destination.display().to_string()));
        }
        Ok(Self {
            file: NamedTempFile::new_in(parent(destination))?,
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
        let count = self.file.write(bytes)?;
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
