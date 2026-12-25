//! The operations that every kind of registry provides.
use crate::{
    DEFAULT_MAX_BYTES, Error, Page, Query, Reference, Release, Result,
    archive::{Assembly, Check, Sections, admit},
    cache::Cache,
    layout::{Blob, BlobSource, Kind, Layout, Plan, Section},
    progress::{Observer, Step, silent},
    store::{Download, directory, in_file},
    transfer::CONNECTIONS,
    trust::SigningKey,
};
use sac::v1::{ReadAt, http::ReadAhead};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::Write as _,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

/// Bytes of an archive that a download restores at a time.
const PIECE: u64 = 4 << 20;
/// Largest window of a sequential read from a distance.
pub(crate) const WINDOW: usize = 8 << 20;

/// What applies to every operation on one registry.
#[derive(Clone)]
pub struct Settings {
    /// Largest archive to accept.
    pub maximum: u64,
    /// Follows long operations.
    pub observer: Arc<dyn Observer>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            maximum: DEFAULT_MAX_BYTES,
            observer: silent(),
        }
    }
}

/// Supplies the bytes of a blob that a registry lacks.
pub type Load<'a> = &'a (dyn Fn(&Blob) -> Result<Vec<u8>> + Sync);

/// A place that keeps releases: a directory, a server, an OCI repository, or
/// something of your own.
///
/// A backend stores release records, one [`Layout`] for each archive, and the
/// blobs that layouts name. It does not decide whom to trust: use it through a
/// [`Connection`](crate::Connection), which checks every record and signature
/// that a backend returns.
///
/// The first six methods are enough. The others have implementations that work
/// for every backend, and a backend replaces them where it knows a faster way.
/// `registry/tests/backend.rs` in the repository is a complete backend that
/// keeps everything in memory.
pub trait Backend: Send + Sync {
    /// The limits and the observer that apply to this registry.
    fn settings(&self) -> &Settings;

    /// The record of a release. Fails with [`Error::NotFound`] or
    /// [`Error::Deleted`] if there is none.
    fn resolve(&self, reference: &Reference) -> Result<Release>;

    /// One page of releases, ordered by namespace, name and version.
    fn list(&self, query: &Query) -> Result<Page>;

    /// How the archive of a release is stored.
    fn layout(&self, release: &Release) -> Result<Layout>;

    /// The bytes of one blob. Callers check them against the blob's digest.
    fn blob(&self, blob: &Blob) -> Result<Vec<u8>>;

    /// Store a release, and the blobs that this registry lacks.
    ///
    /// A name never changes its content. If the release exists, combine both
    /// records with [`Release::merge`], which refuses other content. Store the
    /// record last, so that an interruption leaves no release without its
    /// blobs. Returns the record as it is stored.
    fn publish_layout(&self, release: &Release, layout: &Layout, load: Load<'_>)
    -> Result<Release>;

    /// Publish the sealed archive in a file, signed with `keys`.
    fn publish_file(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: &Path,
        keys: &[SigningKey],
    ) -> Result<Release> {
        publish_file(self, reference, profile, path, keys)
    }

    /// Write the archive of a release to a new file. The file appears only
    /// after its complete digest matches.
    fn fetch_release(&self, release: &Release, output: &Path) -> Result<()> {
        let mut download = Download::new(output)?;
        let archive = Assembly::new(Remote::new(self), plan(self, release)?);
        let settings = self.settings();
        let length = release.artifact.bytes;
        settings.observer.start(Step::Receiving, Some(length));
        let mut offset = 0;
        let mut piece = Vec::new();
        while offset < length {
            piece.resize(PIECE.min(length - offset) as usize, 0);
            archive.read(offset, &mut piece)?;
            download.write_all(&piece)?;
            settings.observer.advance(piece.len() as u64);
            offset += piece.len() as u64;
        }
        download.finish(release)
    }

    /// Random access to the archive of a release.
    fn open_archive(&self, release: &Release) -> Result<Archive<'_>> {
        let archive = Assembly::new(Remote::new(self), plan(self, release)?);
        Archive::new(ReadAhead::new(archive, WINDOW)?)
    }

    /// Whether reads are so quick that fetching ahead gains nothing.
    fn is_local(&self) -> bool {
        false
    }
}

/// The bytes of a published archive.
pub struct Archive<'a>(Box<dyn ReadAt + Send + Sync + 'a>);

impl<'a> Archive<'a> {
    /// The bytes can come from anywhere. Readers authenticate them.
    pub fn new(source: impl ReadAt + Send + Sync + 'a) -> Result<Self> {
        Ok(Self(Box::new(source)))
    }
}

impl ReadAt for Archive<'_> {
    fn len(&self) -> sac::Result<u64> {
        self.0.len()
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> sac::Result<()> {
        self.0.read_exact_at(offset, bytes)
    }
    fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
        self.0.slice_at(offset, length)
    }
}

fn plan<B: Backend + ?Sized>(backend: &B, release: &Release) -> Result<Arc<Plan>> {
    let layout = backend.layout(release)?;
    if layout.artifact != release.artifact {
        return Err(Error::Integrity("release and layout binding"));
    }
    Ok(Arc::new(Plan::new(layout, backend.settings().maximum)?))
}

/// Blobs of any backend, checked and with a small cache for link segments.
struct Remote<'a, B: ?Sized> {
    backend: &'a B,
    links: Cache<String, Vec<u8>>,
}

impl<'a, B: Backend + ?Sized> Remote<'a, B> {
    fn new(backend: &'a B) -> Self {
        Self {
            backend,
            links: Cache::new(16 << 20),
        }
    }
}

impl<B: Backend + ?Sized> BlobSource for Remote<'_, B> {
    fn chunk(&self, blob: &Blob) -> Result<Vec<u8>> {
        let data = self.backend.blob(blob)?;
        blob.check(&data)?;
        Ok(data)
    }

    fn links(&self, blob: &Blob) -> Result<Arc<Vec<u8>>> {
        if let Some(data) = self.links.get(&blob.sha256) {
            return Ok(data);
        }
        let data = Arc::new(self.chunk(blob)?);
        self.links
            .insert(blob.sha256.clone(), data.clone(), data.len());
        Ok(data)
    }
}

impl<B: Backend + ?Sized> Sections for Remote<'_, B> {
    const PARALLEL: usize = CONNECTIONS;

    fn section(&self, plan: &Plan, section: Section, _: u64) -> Result<Arc<Vec<u8>>> {
        plan.restore(section, self).map(Arc::new)
    }
}

/// Describe an archive, sign its record, and send what the registry lacks. The
/// record comes from the archive on this machine, so a signature never vouches
/// for anything that only a registry claims.
fn publish_file<B: Backend + ?Sized>(
    backend: &B,
    reference: &Reference,
    profile: Option<&str>,
    path: &Path,
    keys: &[SigningKey],
) -> Result<Release> {
    let Settings { maximum, observer } = backend.settings();
    let metadata = fs::metadata(path).map_err(|error| in_file(path, error))?;
    if metadata.is_dir() {
        return Err(directory(path));
    }
    observer.start(Step::Checking, Some(metadata.len()));
    // Chunks can be read again from the archive. Link segments are small.
    let links = Mutex::new(HashMap::new());
    let open = || File::open(path).map_err(|error| in_file(path, error));
    let layout = admit(open, *maximum, Check::Outline, |kind, blob, data| {
        match kind {
            Kind::Chunk => observer.advance(blob.bytes),
            Kind::Links => {
                let mut links = links.lock().unwrap_or_else(PoisonError::into_inner);
                links.insert(blob.sha256.clone(), data.to_vec());
            }
        }
        Ok(())
    })?;
    let links = links.into_inner().unwrap_or_else(PoisonError::into_inner);
    let mut release = Release {
        reference: reference.to_string(),
        artifact: layout.artifact.clone(),
        profile: profile.map(str::to_owned),
        signatures: Vec::new(),
    };
    let signatures = keys
        .iter()
        .map(|key| key.sign(&release))
        .collect::<Result<Vec<_>>>()?;
    release.add_signatures(&signatures)?;
    release.validate()?;
    let plan = Plan::new(layout, *maximum)?;
    let positions: HashMap<_, _> = plan
        .layout
        .chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| (chunk.sha256.as_str(), index))
        .collect();
    let load = |blob: &Blob| {
        let data = match (links.get(&blob.sha256), positions.get(&*blob.sha256)) {
            (Some(data), _) => data.clone(),
            (None, Some(index)) => plan.chunk_from_archive(*index, &open()?)?,
            (None, None) => return Err(Error::Integrity("blob inventory response")),
        };
        blob.check(&data)
            .map_err(|_| Error::Integrity("the archive changed during publication"))?;
        Ok(data)
    };
    let published = backend.publish_layout(&release, &plan.layout, &load)?;
    let complete = release
        .signatures
        .iter()
        .all(|row| published.signatures.contains(row));
    if !published.same_content(&release) || !complete {
        return Err(Error::Integrity("published release binding"));
    }
    Ok(published)
}
