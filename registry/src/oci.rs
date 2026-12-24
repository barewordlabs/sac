//! OCI distribution of releases as one layout and shared chunk layers.
#[path = "oci_auth.rs"]
mod auth;
#[path = "oci_model.rs"]
mod model;

pub use auth::Credentials;

use crate::{
    Error, MAX_BLOB_BYTES, MAX_LAYOUT_BYTES, MAX_RECORD_BYTES, Reference, Registry, Release,
    Result, check_digest,
    http::{CONNECTIONS, client, is_protected, response_bytes, send},
    layout::{Blob, Layout},
    sha256,
    transfer::parallel,
    trust::Policy,
};
use auth::Session;
use model::{OciDescriptor, OciManifest};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{self, RequestBuilder, Response},
    header,
};
use std::{cell::Cell, collections::BTreeSet, sync::Mutex};

const MANIFEST_MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG_MEDIA: &str = "application/vnd.oci.empty.v1+json";
const RELEASE_MEDIA: &str = "application/vnd.sac.registry.release.v1+json";
const LAYOUT_MEDIA: &str = "application/vnd.sac.registry.layout.v2+json";
const CHUNK_MEDIA: &str = "application/vnd.sac.registry.chunk.v2";
const LINKS_MEDIA: &str = "application/vnd.sac.registry.links.v2";
const ARTIFACT: &str = "application/vnd.sac.registry.archive.v2";
const PROBE: &str = "sac-registry-create-only-v1";
const PROBE_MEDIA: &str = "application/vnd.sac.registry.create-only-probe.v1";
/// Registries commonly refuse larger manifests.
const MAX_MANIFEST_BYTES: u64 = 4 << 20;
const MAX_REDIRECTS: usize = 5;
/// Signed storage addresses are long. Anything longer than this is not one.
const MAX_LOCATION_BYTES: usize = 16 << 10;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Naming {
    /// Use a tag if the registry enforces create-only tags, or else publish
    /// by manifest digest alone.
    #[default]
    PreferName,
    /// Fail unless the registry enforces create-only tags.
    RequireName,
    /// Publish by manifest digest, without touching any tag.
    DigestOnly,
    /// Use a tag on any registry. The client refuses to change an existing
    /// tag, but the registry lets other clients do so.
    MutableName,
}

#[derive(Debug, serde::Serialize)]
pub struct Publication {
    #[serde(flatten)]
    pub release: Release,
    pub manifest_digest: String,
    /// Whether a tag names this release.
    pub named: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

pub struct Client {
    endpoint: Url,
    http: blocking::Client,
    session: Session,
    repository: String,
    create_only: Mutex<Option<bool>>,
    trust: Option<Policy>,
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
    pub fn new(locator: &str, credentials: Credentials) -> Result<Self> {
        let (endpoint, repository) = parse_locator(locator)?;
        Ok(Self {
            endpoint,
            http: client()?,
            session: Session::new(credentials, &repository)?,
            repository,
            create_only: Mutex::new(None),
            trust: None,
        })
    }

    /// Pull only releases that a trusted publisher signed.
    #[must_use]
    pub fn with_trust(self, policy: Option<Policy>) -> Self {
        Self {
            trust: policy,
            ..self
        }
    }

    pub fn push(&self, registry: &Registry, reference: &Reference) -> Result<Publication> {
        self.push_with_naming(registry, reference, Naming::PreferName)
    }

    pub fn push_with_naming(
        &self,
        registry: &Registry,
        reference: &Reference,
        naming: Naming,
    ) -> Result<Publication> {
        let release = registry.resolve(reference)?;
        let tag = release_tag(reference)?;
        let plan = registry.plan(&release.artifact.sha256)?;
        let layout_bytes = serde_json::to_vec(&plan.layout)?;
        let release_bytes = serde_json::to_vec(&release)?;
        let blobs = layers(&plan.layout);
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
                "org.opencontainers.image.title".into(),
                format!("{}/{}", reference.namespace, reference.name),
            ),
            (
                "org.opencontainers.image.version".into(),
                reference.version.clone(),
            ),
        ]);
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::Limit("OCI manifest size"));
        }
        let manifest_digest = oci_digest(&manifest_bytes);

        let named = if naming == Naming::DigestOnly {
            false
        } else {
            match self.get_manifest(&tag) {
                Ok(existing) if existing != manifest_bytes => {
                    return Err(Error::Conflict(reference.to_string()));
                }
                Ok(_) | Err(Error::NotFound(_)) => (),
                Err(error) => return Err(error),
            }
            naming == Naming::MutableName || self.supports_create_only()?
        };
        if !named && naming == Naming::RequireName {
            return Err(Error::Invalid(
                "OCI named releases require conditional manifest creation".into(),
            ));
        }
        let locator = if named { &tag } else { &manifest_digest };
        let publication = Publication {
            release,
            manifest_digest: manifest_digest.clone(),
            named,
            tag: named.then(|| tag.clone()),
        };
        match self.get_manifest(locator) {
            Ok(existing) if existing == manifest_bytes => return Ok(publication),
            Ok(_) => return Err(Error::Conflict(reference.to_string())),
            Err(Error::NotFound(_)) => (),
            Err(error) => return Err(error),
        }

        // The manifest goes last, so it never names a layer that is absent.
        for data in [&b"{}"[..], &release_bytes, &layout_bytes] {
            self.put_blob(&oci_digest(data), data)?;
        }
        parallel(&blobs, CONNECTIONS, |(_, blob)| {
            let digest = format!("sha256:{}", blob.sha256);
            if self.has_blob(&digest)? {
                return Ok(());
            }
            self.upload_blob(&digest, &registry.load_blob(blob)?)
        })?;
        let conditional = named && naming != Naming::MutableName;
        match self.put_manifest(locator, &manifest_bytes, conditional)? {
            StatusCode::CREATED | StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                if self.get_manifest(locator)? == manifest_bytes {
                    Ok(publication)
                } else {
                    Err(Error::Conflict(reference.to_string()))
                }
            }
            status => Err(refused("publish manifest", status)),
        }
    }

    pub fn pull(
        &self,
        registry: &Registry,
        reference: &Reference,
        expected_sha256: Option<&str>,
    ) -> Result<Release> {
        self.pull_manifest(registry, reference, None, expected_sha256)
    }

    pub fn pull_manifest(
        &self,
        registry: &Registry,
        reference: &Reference,
        manifest_digest: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<Release> {
        let locator = match manifest_digest {
            Some(digest) => {
                check_digest(digest.strip_prefix("sha256:").ok_or(Error::Invalid(
                    "expected sha256:HEX OCI manifest digest".into(),
                ))?)?;
                digest.to_owned()
            }
            None => release_tag(reference)?,
        };
        let json = self.get_manifest(&locator)?;
        if manifest_digest.is_some_and(|digest| oci_digest(&json) != digest) {
            return Err(Error::Integrity("OCI manifest digest"));
        }
        let manifest: OciManifest = serde_json::from_slice(&json)?;
        let [release_desc, layout_desc, rest @ ..] = manifest.layers.as_slice() else {
            return Err(Error::Integrity("OCI release layers"));
        };
        if manifest.schema_version != 2
            || manifest.media_type != MANIFEST_MEDIA
            || manifest.artifact_type != ARTIFACT
            || manifest.config != descriptor(CONFIG_MEDIA, b"{}")
            || manifest.subject.is_some()
            || release_desc.media_type != RELEASE_MEDIA
            || layout_desc.media_type != LAYOUT_MEDIA
        {
            return Err(Error::Integrity("OCI SAC artifact manifest"));
        }
        let release: Release =
            serde_json::from_slice(&self.get_blob(release_desc, MAX_RECORD_BYTES)?)?;
        if release.validate()? != *reference
            || expected_sha256.is_some_and(|value| value != release.artifact.sha256)
        {
            return Err(Error::Integrity("OCI release binding"));
        }
        // The registry's own policy applies as well, when it stores the release.
        if let Some(policy) = &self.trust {
            policy.check(&release)?;
        }
        if release.artifact.bytes > registry.maximum() {
            return Err(Error::Limit("artifact length"));
        }
        let layout: Layout =
            serde_json::from_slice(&self.get_blob(layout_desc, MAX_LAYOUT_BYTES)?)?;
        layout.validate(registry.maximum())?;
        let expected = layers(&layout);
        if expected.len() != rest.len()
            || rest
                .iter()
                .zip(&expected)
                .any(|(desc, (media, blob))| *desc != blob_descriptor(media, blob))
        {
            return Err(Error::Integrity("OCI chunk descriptors"));
        }
        // The chunk media type does not matter for reading a layer.
        registry.publish_layout(reference, &release, layout, |blob| {
            self.get_blob(&blob_descriptor(CHUNK_MEDIA, blob), MAX_BLOB_BYTES)
        })
    }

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

    fn put_manifest(&self, locator: &str, bytes: &[u8], conditional: bool) -> Result<StatusCode> {
        let url = self.url(&format!("manifests/{locator}"))?;
        let response = self.request(Method::PUT, &url, |request| {
            let request = request
                .header(header::CONTENT_TYPE, MANIFEST_MEDIA)
                .body(bytes.to_vec());
            if conditional {
                request.header(header::IF_NONE_MATCH, "*")
            } else {
                request
            }
        })?;
        Ok(response.status())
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

    fn put_blob(&self, digest: &str, bytes: &[u8]) -> Result<()> {
        if self.has_blob(digest)? {
            return Ok(());
        }
        self.upload_blob(digest, bytes)
    }

    fn upload_blob(&self, digest: &str, bytes: &[u8]) -> Result<()> {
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
                .body(bytes.to_vec())
        })?;
        // A retried upload can find that its first attempt had succeeded.
        if response.status() != StatusCode::CREATED && !self.has_blob(digest)? {
            return Err(refused("complete upload", response.status()));
        }
        Ok(())
    }

    fn supports_create_only(&self) -> Result<bool> {
        let mut result = self
            .create_only
            .lock()
            .map_err(|_| Error::Integrity("OCI client lock"))?;
        if let Some(supported) = *result {
            return Ok(supported);
        }
        // Adapted from Koda's retained conditional manifest-write probe.
        let first = b"sac.registry.oci-create-only/v1 first";
        let second = b"sac.registry.oci-create-only/v1 second";
        for data in [&b"{}"[..], first.as_slice(), second.as_slice()] {
            self.put_blob(&oci_digest(data), data)?;
        }
        let make = |data| {
            serde_json::to_vec(&OciManifest::new(
                PROBE_MEDIA,
                oci_digest(b"{}"),
                vec![descriptor(PROBE_MEDIA, data)],
            ))
        };
        let first = make(first)?;
        let second = make(second)?;
        match self.put_manifest(PROBE, &first, true)? {
            StatusCode::CREATED | StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => (),
            status => return Err(refused("probe conditional writes", status)),
        }
        let baseline = self.get_manifest(PROBE)?;
        let candidate = if baseline == first {
            second
        } else if baseline == second {
            first
        } else {
            return Err(Error::Conflict(
                "reserved OCI conditional-write probe".into(),
            ));
        };
        let supported = match self.put_manifest(PROBE, &candidate, true)? {
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                self.get_manifest(PROBE)? == baseline
            }
            status if status.is_success() => false,
            status => return Err(refused("probe conditional writes", status)),
        };
        *result = Some(supported);
        Ok(supported)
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
        .blobs()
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
    Ok(format!("sac-release-{}", reference.key()?))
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
