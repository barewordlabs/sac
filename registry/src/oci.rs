//! OCI distribution of releases as one layout and shared chunk layers.
#[path = "oci_auth.rs"]
mod auth;
#[path = "oci_model.rs"]
mod model;

pub use auth::Credentials;

use crate::{
    Error, MAX_BLOB_BYTES, MAX_LAYOUT_BYTES, MAX_RECORD_BYTES, Page, Query, Reference, Release,
    Result,
    backend::{Backend, Load, Settings},
    check_digest,
    http::{client, is_protected, response_bytes, send},
    layout::{Blob, Layout},
    progress::Step,
    sha256,
    transfer::{CONNECTIONS, parallel},
};
use auth::Session;
use axum::body::Bytes;
use model::{OciDescriptor, OciManifest};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{self, RequestBuilder, Response},
    header,
};
use serde::Deserialize;
use std::{
    cell::Cell,
    collections::BTreeSet,
    sync::{Arc, Mutex, PoisonError},
};

const MANIFEST_MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG_MEDIA: &str = "application/vnd.oci.empty.v1+json";
const RELEASE_MEDIA: &str = "application/vnd.sac.registry.release.v1+json";
const LAYOUT_MEDIA: &str = "application/vnd.sac.registry.layout.v2+json";
const CHUNK_MEDIA: &str = "application/vnd.sac.registry.chunk.v2";
const LINKS_MEDIA: &str = "application/vnd.sac.registry.links.v2";
const ARTIFACT: &str = "application/vnd.sac.registry.archive.v2";
/// Registries commonly refuse larger manifests.
const MAX_MANIFEST_BYTES: u64 = 4 << 20;
const MAX_REDIRECTS: usize = 5;
const TAG_PREFIX: &str = "sac-release-";
/// Tags that one repository may have.
const MAX_TAGS: usize = 100_000;
/// Maximum cumulative bytes of manifest JSON cached inside one listing catalog.
/// Repositories exceeding this budget still list cleanly by re-fetching overflow
/// manifests on demand instead of growing memory unboundedly.
const MAX_CATALOG_MANIFEST_BYTES: usize = 8 << 20;
const TITLE: &str = "org.opencontainers.image.title";
const VERSION: &str = "org.opencontainers.image.version";
/// Signed storage addresses are long. Anything longer than this is not one.
const MAX_LOCATION_BYTES: usize = 16 << 10;

/// What a manifest names.
enum Part<'a> {
    Record(&'a Vec<u8>),
    Layer(&'a Blob),
}

/// A repository in an OCI registry, such as GHCR, Docker Hub, ECR, Harbor or
/// zot. Use it through a [`Connection`](crate::Connection).
///
/// Each release is one tagged manifest. An OCI registry lets everyone who can
/// push move a tag. This client never replaces a release, but another client
/// can. Signatures reveal that to readers who require a key.
pub struct Client {
    endpoint: Url,
    http: blocking::Client,
    session: Session,
    repository: String,
    settings: Settings,
    /// The release that was resolved last. Its layout is usually next.
    last: Mutex<Option<Arc<Manifest>>>,
    /// The catalog that the current listing walks through.
    catalog: Mutex<Option<Arc<Catalog>>>,
}

fn retain_catalog_manifest(
    cached_bytes: &mut usize,
    json: Vec<u8>,
    limit: usize,
) -> Option<Vec<u8>> {
    let next = cached_bytes.checked_add(json.len())?;
    if next <= limit {
        *cached_bytes = next;
        Some(json)
    } else {
        None
    }
}

/// Every release of the repository in order, with its tag and optional bounded cached manifest JSON.
type Catalog = Vec<(Reference, String, Option<Vec<u8>>)>;

/// A manifest that was checked, and the release that it stores.
struct Manifest {
    release: Release,
    layout: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

/// Split `oci://HOST/REPOSITORY` into the service URL and repository name.
fn parse_locator(locator: &str) -> Result<(Url, String)> {
    let address = if let Some(suffix) = locator.strip_prefix("oci://") {
        format!("https://{suffix}")
    } else if let Some(suffix) = locator.strip_prefix("oci+http://") {
        format!("http://{suffix}")
    } else {
        return Err(Error::Invalid("expected oci://HOST/REPOSITORY".into()));
    };
    let mut url = Url::parse(&address).map_err(|_| Error::Invalid("invalid OCI URL".into()))?;
    if !is_protected(&url)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Invalid("an OCI repository requires oci:// or loopback oci+http://, without credentials, query, or fragment".into()));
    }
    let mut repository = url.path().trim_matches('/').to_owned();
    if url.host_str() == Some("docker.io") {
        // The registry API of Docker Hub has its own host, and official
        // repositories have an implied namespace.
        url.set_host(Some("registry-1.docker.io"))
            .map_err(|_| Error::Invalid("invalid OCI URL".into()))?;
        if !repository.contains('/') {
            repository = format!("library/{repository}");
        }
    }
    if repository.is_empty()
        || repository.len() > 255
        || !repository.split('/').all(repository_part)
    {
        return Err(Error::Invalid("invalid OCI repository name".into()));
    }
    url.set_path("/");
    Ok((url, repository))
}

/// The host whose login a repository locator needs.
pub fn host(locator: &str) -> Result<String> {
    let (url, _) = parse_locator(locator)?;
    let host = url.host_str().unwrap_or_default();
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

impl Client {
    /// Use the repository at `locator`, such as `oci://ghcr.io/team/archives`.
    /// Nothing is sent yet.
    pub fn new(locator: &str, credentials: Credentials) -> Result<Self> {
        let (endpoint, repository) = parse_locator(locator)?;
        Ok(Self {
            session: Session::new(endpoint.clone(), credentials, &repository)?,
            endpoint,
            http: client()?,
            repository,
            settings: Settings::default(),
            last: Mutex::new(None),
            catalog: Mutex::new(None),
        })
    }

    /// Replace the limits and the observer.
    #[must_use]
    pub fn with_settings(self, settings: Settings) -> Self {
        Self { settings, ..self }
    }

    /// Read the release that a tag names.
    fn manifest(&self, reference: &Reference) -> Result<Arc<Manifest>> {
        let json = self
            .get_manifest(&release_tag(reference)?)
            .map_err(|error| match error {
                Error::NotFound(_) => Error::NotFound(reference.to_string()),
                error => error,
            })?;
        self.manifest_from_json(reference, &json)
    }

    /// Decode and authenticate a manifest JSON already fetched for `reference`.
    fn manifest_from_json(&self, reference: &Reference, json: &[u8]) -> Result<Arc<Manifest>> {
        let manifest: OciManifest = serde_json::from_slice(json)?;
        let [release, layout, layers @ ..] = manifest.layers.as_slice() else {
            return Err(Error::Integrity("OCI release layers"));
        };
        if manifest.schema_version != 2
            || manifest.media_type != MANIFEST_MEDIA
            || manifest.artifact_type != ARTIFACT
            || manifest.config != descriptor(CONFIG_MEDIA, b"{}")
            || manifest.subject.is_some()
            || release.media_type != RELEASE_MEDIA
            || layout.media_type != LAYOUT_MEDIA
        {
            return Err(Error::Integrity("OCI SAC artifact manifest"));
        }
        let release: Release = serde_json::from_slice(&self.get_blob(release, MAX_RECORD_BYTES)?)?;
        if release.validate()? != *reference {
            return Err(Error::Integrity("OCI release binding"));
        }
        let manifest = Arc::new(Manifest {
            release,
            layout: layout.clone(),
            layers: layers.to_vec(),
        });
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(manifest.clone());
        Ok(manifest)
    }

    /// Tags do not sort like releases, so ordering needs every manifest's
    /// title. They are read once for each listing.
    fn read_catalog(&self) -> Result<Arc<Catalog>> {
        #[derive(Deserialize)]
        struct Tags {
            #[serde(default)]
            tags: Option<Vec<String>>,
        }
        let mut tags = Vec::new();
        let mut url = self.url("tags/list?n=1000")?;
        loop {
            let response = self.get(Method::GET, url.clone(), None)?;
            if response.status() == StatusCode::NOT_FOUND {
                // A repository comes into being with its first push.
                break;
            }
            let response = require(response, StatusCode::OK, "list tags")?;
            let next = next_page(&url, response.headers())?;
            let page: Tags = serde_json::from_slice(&response_bytes(response, MAX_LAYOUT_BYTES)?)?;
            tags.extend(
                page.tags
                    .into_iter()
                    .flatten()
                    .filter(|tag| tag.starts_with(TAG_PREFIX)),
            );
            if tags.len() > MAX_TAGS {
                return Err(Error::Limit("tags in one OCI repository"));
            }
            match next {
                Some(next) => url = next,
                None => break,
            }
        }
        tags.sort();
        tags.dedup();
        let state = Mutex::new((Vec::with_capacity(tags.len()), 0usize));
        parallel(&tags, CONNECTIONS, |tag| {
            let json = match self.get_manifest(tag) {
                Err(Error::NotFound(_)) => return Ok(()),
                json => json?,
            };
            // The release itself is checked when its page is read.
            let title = serde_json::from_slice::<OciManifest>(&json)
                .ok()
                .and_then(|manifest| {
                    let (name, version) = (
                        manifest.annotations.get(TITLE)?,
                        manifest.annotations.get(VERSION)?,
                    );
                    format!("{name}@{version}").parse::<Reference>().ok()
                })
                .filter(|reference| release_tag(reference).is_ok_and(|own| own == *tag));
            if let Some(reference) = title {
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                let cached =
                    retain_catalog_manifest(&mut guard.1, json, MAX_CATALOG_MANIFEST_BYTES);
                guard.0.push((reference, tag.clone(), cached));
            }
            Ok(())
        })?;
        let (mut rows, _) = state.into_inner().unwrap_or_else(PoisonError::into_inner);
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(Arc::new(rows))
    }

    /// Store a manifest under a tag, if that tag does not name a release yet.
    fn put_release(&self, reference: &Reference, manifest: &[u8], replace: bool) -> Result<()> {
        let tag = release_tag(reference)?;
        let url = self.url(&format!("manifests/{tag}"))?;
        let response = self.request(Method::PUT, &url, |request| {
            let request = request
                .header(header::CONTENT_TYPE, MANIFEST_MEDIA)
                .body(manifest.to_vec());
            // Registries that support this close the race with another client.
            if replace {
                request
            } else {
                request.header(header::IF_NONE_MATCH, "*")
            }
        })?;
        match response.status() {
            StatusCode::CREATED
            | StatusCode::OK
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => (),
            status => return Err(refused("publish manifest", status)),
        }
        if self.get_manifest(&tag)? == manifest {
            Ok(())
        } else {
            Err(Error::taken(reference))
        }
    }
}

impl Backend for Client {
    fn settings(&self) -> &Settings {
        &self.settings
    }

    fn resolve(&self, reference: &Reference) -> Result<Release> {
        Ok(self.manifest(reference)?.release.clone())
    }

    fn list(&self, query: &Query) -> Result<Page> {
        let after = query
            .after
            .as_deref()
            .map(str::parse::<Reference>)
            .transpose()?;
        let held = || self.catalog.lock().unwrap_or_else(PoisonError::into_inner);
        let known = held().clone().filter(|_| after.is_some());
        let catalog = match known {
            Some(catalog) => catalog,
            None => self.read_catalog()?,
        };
        *held() = Some(catalog.clone());
        let from = after.map_or(0, |after| {
            catalog.partition_point(|(reference, _, _)| *reference <= after)
        });
        let mut page = Page::default();
        // Releases that a filter needs in full are read a few at a time.
        let batch = query.page_limit().min(4 * CONNECTIONS);
        let mut rows = catalog[from..]
            .iter()
            .filter(|(reference, _, _)| query.may_contain(&reference.to_string()))
            .peekable();
        while rows.peek().is_some() {
            let wanted = batch.min(query.page_limit() - page.releases.len());
            let batch: Vec<_> = rows.by_ref().take(wanted).collect();
            let found = Mutex::new(Vec::new());
            parallel(&batch, CONNECTIONS, |(reference, _, manifest_json)| {
                let decoded = match manifest_json {
                    Some(json) => self.manifest_from_json(reference, json),
                    None => self.manifest(reference),
                };
                let release = match decoded {
                    Ok(manifest) => Ok(manifest.release.clone()),
                    Err(Error::NotFound(_)) => return Ok(()),
                    Err(Error::Json(_) | Error::Integrity(_) | Error::Invalid(_)) => {
                        Err(reference.to_string())
                    }
                    Err(error) => return Err(error),
                };
                found
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((reference.clone(), release));
                Ok(())
            })?;
            let mut found = found.into_inner().unwrap_or_else(PoisonError::into_inner);
            found.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, release) in found {
                match release {
                    Ok(release) if release.matches(query) => page.releases.push(release),
                    Ok(_) => (),
                    Err(reference) => page.damaged.push(reference),
                }
            }
            if page.releases.len() == query.page_limit() {
                if rows.peek().is_some() {
                    page.next = batch.last().map(|(reference, _, _)| reference.to_string());
                }
                break;
            }
        }
        Ok(page)
    }

    fn layout(&self, release: &Release) -> Result<Layout> {
        let last = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let manifest = match last.filter(|last| last.release == *release) {
            Some(manifest) => manifest,
            None => self.manifest(&release.reference.parse()?)?,
        };
        if manifest.release != *release {
            return Err(Error::Integrity("the release changed in the OCI registry"));
        }
        let layout: Layout =
            serde_json::from_slice(&self.get_blob(&manifest.layout, MAX_LAYOUT_BYTES)?)?;
        layout.validate(self.settings.maximum)?;
        let expected = layers(&layout);
        if expected.len() != manifest.layers.len()
            || manifest
                .layers
                .iter()
                .zip(&expected)
                .any(|(found, (media, blob))| *found != blob_descriptor(media, blob))
        {
            return Err(Error::Integrity("OCI chunk descriptors"));
        }
        Ok(layout)
    }

    fn blob(&self, blob: &Blob) -> Result<Vec<u8>> {
        // The media type does not matter for reading a layer.
        self.get_blob(&blob_descriptor(CHUNK_MEDIA, blob), MAX_BLOB_BYTES)
    }

    fn publish_layout(
        &self,
        release: &Release,
        layout: &Layout,
        load: Load<'_>,
    ) -> Result<Release> {
        let reference: Reference = release.reference.parse()?;
        let mut release = release.clone();
        let existing = match self.manifest(&reference) {
            Ok(manifest) => Some(manifest.release.clone()),
            Err(Error::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        if let Some(existing) = &existing {
            release.merge(existing)?;
        }
        let layout_bytes = serde_json::to_vec(layout)?;
        let release_bytes = serde_json::to_vec(&release)?;
        let blobs = layers(layout);
        let mut descriptors = vec![
            descriptor(RELEASE_MEDIA, &release_bytes),
            descriptor(LAYOUT_MEDIA, &layout_bytes),
        ];
        descriptors.extend(
            blobs
                .iter()
                .map(|(media, blob)| blob_descriptor(media, blob)),
        );
        let mut manifest = OciManifest::new(ARTIFACT, oci_digest(b"{}"), descriptors);
        manifest.annotations.extend([
            (
                TITLE.into(),
                format!("{}/{}", reference.namespace, reference.name),
            ),
            (VERSION.into(), reference.version.clone()),
        ]);
        let manifest = serde_json::to_vec(&manifest)?;
        if manifest.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::Limit("OCI manifest size"));
        }
        let records = [b"{}".to_vec(), release_bytes, layout_bytes];
        let parts: Vec<_> = records
            .iter()
            .map(Part::Record)
            .chain(blobs.iter().map(|(_, blob)| Part::Layer(blob)))
            .collect();
        let observer = &self.settings.observer;
        let total = blobs.iter().map(|(_, blob)| blob.bytes).sum();
        observer.start(Step::Sending, Some(total));
        // The manifest goes last, so it never names a part that is absent.
        parallel(&parts, CONNECTIONS, |part| {
            let digest = match part {
                Part::Record(data) => oci_digest(data),
                Part::Layer(blob) => format!("sha256:{}", blob.sha256),
            };
            if !self.has_blob(&digest)? {
                let data = match part {
                    Part::Record(data) => data.to_vec(),
                    Part::Layer(blob) => load(blob)?,
                };
                self.upload_blob(&digest, data.into())?;
            }
            if let Part::Layer(blob) = part {
                observer.advance(blob.bytes);
            }
            Ok(())
        })?;
        if existing.as_ref() != Some(&release) {
            self.put_release(&reference, &manifest, existing.is_some())?;
        }
        Ok(release)
    }
}

/// The address of the next page of tags, from a `Link` header.
fn next_page(current: &Url, headers: &header::HeaderMap) -> Result<Option<Url>> {
    let Some(link) = headers.get(header::LINK) else {
        return Ok(None);
    };
    let invalid = || Error::Integrity("OCI tag pagination");
    let link = link.to_str().map_err(|_| invalid())?;
    let Some((address, parameters)) = link.strip_prefix('<').and_then(|link| link.split_once('>'))
    else {
        return Err(invalid());
    };
    if !parameters.replace(['"', ' '], "").contains("rel=next") {
        return Ok(None);
    }
    let next = current.join(address).map_err(|_| invalid())?;
    // Credentials go along, so the address must stay at this registry. The
    // same address again would never end.
    if next.origin() != current.origin() || next == *current {
        return Err(invalid());
    }
    Ok(Some(next))
}

impl Client {
    fn url(&self, path: &str) -> Result<Url> {
        self.endpoint
            .join(&format!("v2/{}/{path}", self.repository))
            .map_err(|_| Error::Invalid("invalid OCI path".into()))
    }

    /// Send one request. Credentials go to the registry's own origin only.
    fn request(
        &self,
        method: Method,
        url: &Url,
        complete: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let own = url.origin() == self.endpoint.origin();
        let mut renewals = 0;
        loop {
            let generation = Cell::new(0);
            let response = send(|| {
                let request = self
                    .http
                    .request(method.clone(), url.clone())
                    .header(header::ACCEPT_ENCODING, "identity");
                let request = complete(request);
                if !own {
                    return Ok(request);
                }
                let (current, request) = self.session.authorize(request);
                generation.set(current);
                Ok(request)
            })?;
            if response.status() != StatusCode::UNAUTHORIZED || !own || renewals == 2 {
                return Ok(response);
            }
            renewals += 1;
            if !self
                .session
                .renew(&self.http, &response, generation.get())?
            {
                return Ok(response);
            }
        }
    }

    /// Read a resource, following redirects to a registry's blob storage.
    fn get(&self, method: Method, mut url: Url, accept: Option<&str>) -> Result<Response> {
        for _ in 0..=MAX_REDIRECTS {
            let response = self.request(method.clone(), &url, |request| match accept {
                Some(accept) => request.header(header::ACCEPT, accept),
                None => request,
            })?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            url = self.location(&url, &response)?;
        }
        Err(Error::Transport("too many OCI redirects".into()))
    }

    /// Resolve a `Location`. Its scheme is checked before the URL is used,
    /// and a redirect never leaves HTTPS.
    fn location(&self, base: &Url, response: &Response) -> Result<Url> {
        let invalid = || Error::Integrity("OCI redirect or upload location");
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= MAX_LOCATION_BYTES)
            .ok_or_else(invalid)?;
        let url = base.join(location).map_err(|_| invalid())?;
        let permitted =
            url.scheme() == "https" || self.endpoint.scheme() == "http" && is_protected(&url);
        if !permitted || !url.username().is_empty() || url.password().is_some() {
            return Err(invalid());
        }
        Ok(url)
    }

    fn get_manifest(&self, locator: &str) -> Result<Vec<u8>> {
        let url = self.url(&format!("manifests/{locator}"))?;
        let response = self.get(Method::GET, url, Some(MANIFEST_MEDIA))?;
        response_bytes(
            require(response, StatusCode::OK, "get manifest")?,
            MAX_MANIFEST_BYTES,
        )
    }

    fn get_blob(&self, descriptor: &OciDescriptor, maximum: u64) -> Result<Vec<u8>> {
        let digest = descriptor
            .digest
            .strip_prefix("sha256:")
            .ok_or(Error::Integrity("OCI blob digest algorithm"))?;
        check_digest(digest)?;
        if descriptor.size > maximum {
            return Err(Error::Limit("OCI blob size"));
        }
        let url = self.url(&format!("blobs/{}", descriptor.digest))?;
        let response = require(
            self.get(Method::GET, url, None)?,
            StatusCode::OK,
            "get blob",
        )?;
        let data = response_bytes(response, descriptor.size)?;
        if data.len() as u64 != descriptor.size || sha256(&data) != digest {
            return Err(Error::Integrity("OCI descriptor digest or length"));
        }
        Ok(data)
    }

    fn has_blob(&self, digest: &str) -> Result<bool> {
        let url = self.url(&format!("blobs/{digest}"))?;
        match self.get(Method::HEAD, url, None)?.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => Err(refused("check blob", status)),
        }
    }

    /// A clone of `Bytes` shares its data, so a retry copies nothing.
    fn upload_blob(&self, digest: &str, bytes: Bytes) -> Result<()> {
        let start = self.url("blobs/uploads/")?;
        let response = self.request(Method::POST, &start, |request| {
            request.header(header::CONTENT_LENGTH, 0)
        })?;
        let response = require(response, StatusCode::ACCEPTED, "start upload")?;
        let mut upload = self.location(&start, &response)?;
        if upload.query_pairs().any(|(key, _)| key == "digest") {
            return Err(Error::Integrity(
                "OCI upload location already supplied a digest",
            ));
        }
        upload.query_pairs_mut().append_pair("digest", digest);
        let response = self.request(Method::PUT, &upload, |request| {
            request
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(bytes.clone())
        })?;
        // A retried upload can find that its first attempt had succeeded.
        if response.status() != StatusCode::CREATED && !self.has_blob(digest)? {
            return Err(refused("complete upload", response.status()));
        }
        Ok(())
    }
}

fn refused(operation: &str, status: StatusCode) -> Error {
    let message = format!("OCI {operation}: HTTP {status}");
    match status {
        StatusCode::NOT_FOUND => Error::NotFound(message),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Error::Denied(message),
        _ => Error::Transport(message),
    }
}

fn require(response: Response, status: StatusCode, operation: &str) -> Result<Response> {
    if response.status() == status {
        Ok(response)
    } else {
        Err(refused(operation, response.status()))
    }
}

/// The archive's distinct blobs in manifest order, with their media types.
fn layers(layout: &Layout) -> Vec<(&'static str, Blob)> {
    let mut seen = BTreeSet::new();
    layout
        .sequence()
        .enumerate()
        .filter(|(_, blob)| seen.insert(blob.sha256.clone()))
        .map(|(index, blob)| {
            let media = if index < layout.links.len() {
                LINKS_MEDIA
            } else {
                CHUNK_MEDIA
            };
            (media, blob)
        })
        .collect()
}

fn repository_part(value: &str) -> bool {
    fn base(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    let mut rest = value.as_bytes();
    if rest.first().is_none_or(|byte| !base(*byte)) {
        return false;
    }
    loop {
        let Some(split) = rest.iter().position(|byte| !base(*byte)) else {
            return true;
        };
        let separator = rest[split];
        let count = rest[split..]
            .iter()
            .take_while(|byte| **byte == separator)
            .count();
        if !(separator == b'-'
            || separator == b'_' && count <= 2
            || separator == b'.' && count == 1)
        {
            return false;
        }
        rest = &rest[split + count..];
        if rest.first().is_none_or(|byte| !base(*byte)) {
            return false;
        }
    }
}

fn release_tag(reference: &Reference) -> Result<String> {
    Ok(format!("{TAG_PREFIX}{}", reference.key()?))
}

fn oci_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256(bytes))
}

fn descriptor(media: &str, bytes: &[u8]) -> OciDescriptor {
    OciDescriptor::new(media, oci_digest(bytes), bytes.len() as u64)
}

fn blob_descriptor(media: &str, blob: &Blob) -> OciDescriptor {
    OciDescriptor::new(media, format!("sha256:{}", blob.sha256), blob.bytes)
}

/// Parse an address and the headers of a hostile registry.
#[cfg(fuzzing)]
pub(crate) fn fuzz_headers(text: &str) {
    if let Ok((url, repository)) = parse_locator(text) {
        assert!(is_protected(&url) && !repository.is_empty());
    }
    let Ok(value) = header::HeaderValue::from_str(text) else {
        return;
    };
    let current = Url::parse("https://registry.example/v2/a/tags/list?n=2").expect("a URL");
    let headers = header::HeaderMap::from_iter([(header::LINK, value)]);
    if let Ok(Some(next)) = next_page(&current, &headers) {
        assert!(next.origin() == current.origin() && next != current);
    }
    auth::fuzz_challenge(text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locators_name_one_protected_repository() {
        let parse = |text| parse_locator(text).map(|(url, name)| (url.to_string(), name));
        assert_eq!(
            parse("oci://ghcr.io/team/sac").unwrap(),
            ("https://ghcr.io/".into(), "team/sac".into())
        );
        assert_eq!(
            parse("oci://docker.io/sac").unwrap(),
            ("https://registry-1.docker.io/".into(), "library/sac".into())
        );
        assert_eq!(
            host("oci+http://127.0.0.1:5000/a").unwrap(),
            "127.0.0.1:5000"
        );
        for text in [
            "https://ghcr.io/team/sac",
            "oci+http://ghcr.io/team/sac",
            "oci://user:key@ghcr.io/team/sac",
            "oci://ghcr.io/",
            "oci://ghcr.io/Team",
            "oci://ghcr.io/a..b",
            "oci://ghcr.io/a?b",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn catalog_manifest_cache_enforces_hard_byte_ceiling() {
        let mut used = 0usize;
        let cap = 256;
        let mut kept = 0;
        let mut spilled = 0;
        for _ in 0..10 {
            if retain_catalog_manifest(&mut used, vec![b'a'; 100], cap).is_some() {
                kept += 1;
            } else {
                spilled += 1;
            }
        }
        assert_eq!(kept, 2);
        assert_eq!(spilled, 8);
        assert_eq!(used, 200);
        // Overflowing addition fails closed to None without mutating `used`.
        let mut max_used = usize::MAX - 10;
        assert!(retain_catalog_manifest(&mut max_used, vec![0; 32], usize::MAX).is_none());
        assert_eq!(max_used, usize::MAX - 10);
    }

    /// Run with `cargo test -p sac-registry -- --ignored`. It reads one small
    /// public blob from each service, through an anonymous token and the
    /// service's redirect to its blob storage.
    #[test]
    #[ignore = "contacts public registries"]
    fn public_registries_serve_blobs_through_tokens_and_redirects() {
        for (locator, tag) in [
            ("oci://ghcr.io/homebrew/core/hello", "2.12.1"),
            ("oci://docker.io/alpine", "latest"),
        ] {
            let client = Client::new(locator, Credentials::Anonymous).unwrap();
            let index = "application/vnd.oci.image.index.v1+json";
            let manifest = |name: &str, accept| -> serde_json::Value {
                let url = client.url(&format!("manifests/{name}")).unwrap();
                let response = client.get(Method::GET, url, Some(accept)).unwrap();
                let response = require(response, StatusCode::OK, "get manifest").unwrap();
                serde_json::from_slice(&response_bytes(response, MAX_MANIFEST_BYTES).unwrap())
                    .unwrap()
            };
            let first = manifest(tag, index)["manifests"][0]["digest"].clone();
            let image = manifest(first.as_str().unwrap(), MANIFEST_MEDIA);
            let config = &image["config"];
            let descriptor = OciDescriptor::new(
                "",
                config["digest"].as_str().unwrap(),
                config["size"].as_u64().unwrap(),
            );
            let digest = &descriptor.digest;
            assert!(client.has_blob(digest).unwrap(), "{locator}");
            let data = client.get_blob(&descriptor, 1 << 20).unwrap();
            assert_eq!(data.len() as u64, descriptor.size);
        }
    }
}
