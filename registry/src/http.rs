//! Client for the HTTP registry service.
use crate::{
    Error, MAX_LAYOUT_BYTES, MAX_LIST_BYTES, MAX_RECORD_BYTES, Page, Query, Reference, Release,
    Result,
    archive::{Check, admit},
    layout::{Blob, Kind, Layout, Plan},
    store::Download,
    transfer::{backoff, copy_bounded, parallel},
    trust::{Policy, SigningKey},
};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{self, RequestBuilder, Response},
    header,
};
use sac::v1::{
    PositionalStore,
    http::{HttpLimits, HttpSource},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write as _},
    net::IpAddr,
    path::Path,
    sync::Mutex,
    thread::sleep,
    time::Duration,
};

pub(crate) const PUBLICATION_MEDIA: &str = "application/vnd.sac.registry.publication.v2+json";
/// Attempts for one request, and consecutive attempts without progress for a
/// download.
const ATTEMPTS: u32 = 5;
/// Requests that one transfer keeps in flight.
pub(crate) const CONNECTIONS: usize = 8;
/// Longest wait for any response. A server answers a long publication within
/// 20 seconds and asks the client to come back.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publication {
    pub release: Release,
    pub layout: Layout,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Deserialize)]
struct ErrorDetail {
    code: String,
    message: String,
    missing: Option<usize>,
}

pub(crate) fn valid_token(token: &str) -> Result<()> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Error::Invalid("invalid bearer token".into()));
    }
    Ok(())
}

pub(crate) fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

/// HTTPS anywhere, or plain HTTP to this machine.
pub(crate) fn is_protected(url: &Url) -> bool {
    url.scheme() == "https" || url.scheme() == "http" && is_loopback(url)
}

pub(crate) fn client() -> Result<blocking::Client> {
    blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(RESPONSE_TIMEOUT)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("sac-registry/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(network)
}

pub(crate) struct Transport {
    pub endpoint: Url,
    client: blocking::Client,
    token: Option<String>,
}

impl Transport {
    pub fn new(endpoint: &str, token: Option<&str>) -> Result<Self> {
        let mut endpoint =
            Url::parse(endpoint).map_err(|_| Error::Invalid("invalid registry URL".into()))?;
        if !is_protected(&endpoint)
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(Error::Invalid("registry URL requires HTTPS or loopback HTTP, without credentials, query, or fragment".into()));
        }
        if !endpoint.path().ends_with('/') {
            endpoint
                .path_segments_mut()
                .map_err(|()| Error::Invalid("invalid endpoint path".into()))?
                .push("");
        }
        token.map(valid_token).transpose()?;
        Ok(Self {
            endpoint,
            client: client()?,
            token: token.map(str::to_owned),
        })
    }

    pub fn url(&self, path: &str) -> Result<Url> {
        self.endpoint
            .join(path)
            .map_err(|_| Error::Invalid("invalid registry path".into()))
    }

    fn request(&self, method: Method, url: Url) -> RequestBuilder {
        let request = self
            .client
            .request(method, url)
            .header(header::ACCEPT_ENCODING, "identity");
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }
}

/// Send a request that is safe to repeat. Connection failures and temporary
/// server conditions are retried.
pub(crate) fn send(build: impl Fn() -> Result<RequestBuilder>) -> Result<Response> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let delay = match build()?.send() {
            Ok(response) => {
                let temporary = matches!(
                    response.status(),
                    StatusCode::TOO_MANY_REQUESTS
                        | StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT
                );
                if !temporary || attempt == ATTEMPTS {
                    return Ok(response);
                }
                retry_after(&response).unwrap_or_else(|| backoff(attempt - 1))
            }
            Err(error) if attempt == ATTEMPTS || error.is_builder() => return Err(network(error)),
            Err(_) => backoff(attempt - 1),
        };
        sleep(delay);
    }
}

fn retry_after(response: &Response) -> Option<Duration> {
    let seconds = response
        .headers()
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(seconds.min(30)))
}

/// Describe a network error without the URL, which can hold credentials.
pub(crate) fn network(error: reqwest::Error) -> Error {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    Error::Transport(message)
}

pub(crate) fn response_bytes(response: Response, maximum: u64) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|len| len > maximum) {
        return Err(Error::Limit("transfer byte count"));
    }
    let mut data = Vec::new();
    copy_bounded(response, &mut data, maximum)?;
    Ok(data)
}

fn failure(response: Response, operation: &str) -> Error {
    let status = response.status();
    let detail = response_bytes(response, 64 << 10)
        .ok()
        .and_then(|body| serde_json::from_slice::<ErrorBody>(&body).ok());
    if let Some(ErrorBody { error }) = detail {
        let message = error.message;
        return match error.code.as_str() {
            "not_found" => Error::NotFound(message),
            "deleted" => Error::Deleted(message),
            "conflict" => Error::Conflict(message),
            "untrusted" => Error::Untrusted(message),
            "invalid" => Error::Invalid(message),
            "missing_blobs" => Error::Missing(error.missing.unwrap_or(1)),
            "unauthorized" | "denied" => Error::Denied(message),
            _ => Error::Transport(format!("{operation}: HTTP {status}: {message}")),
        };
    }
    match status {
        StatusCode::NOT_FOUND => Error::NotFound(operation.into()),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            Error::Denied(format!("{operation}: HTTP {status}"))
        }
        status => Error::Transport(format!("{operation}: HTTP {status}")),
    }
}

fn require(response: Response, status: StatusCode, operation: &str) -> Result<Response> {
    if response.status() == status {
        Ok(response)
    } else {
        Err(failure(response, operation))
    }
}

/// A registry service. With a trust policy, it returns only releases that a
/// trusted publisher signed, whatever the service claims.
pub struct Client {
    transport: Transport,
    trust: Option<Policy>,
}

impl Client {
    pub fn new(endpoint: &str, token: Option<&str>) -> Result<Self> {
        Ok(Self {
            transport: Transport::new(endpoint, token)?,
            trust: None,
        })
    }

    #[must_use]
    pub fn with_trust(self, policy: Option<Policy>) -> Self {
        Self {
            trust: policy,
            ..self
        }
    }

    fn release_url(&self, reference: &Reference) -> Result<Url> {
        let Reference {
            namespace,
            name,
            version,
        } = Reference::new(&reference.namespace, &reference.name, &reference.version)?;
        self.transport
            .url(&format!("v1/releases/{namespace}/{name}/{version}"))
    }

    pub fn resolve(&self, reference: &Reference) -> Result<Release> {
        let release = self.record(reference)?;
        match &self.trust {
            Some(policy) => policy.check(&release).map(|_| ())?,
            None => release.signers().map(|_| ())?,
        }
        Ok(release)
    }

    /// What the service has under this name, before any trust decision.
    fn record(&self, reference: &Reference) -> Result<Release> {
        let url = self.release_url(reference)?;
        let response = send(|| Ok(self.transport.request(Method::GET, url.clone())))?;
        decode_release(
            require(response, StatusCode::OK, "resolve release")?,
            reference,
        )
    }

    /// One page of the remote catalog.
    pub fn list(&self, query: &Query) -> Result<Page> {
        query.validate()?;
        let mut url = self.transport.url("v1/releases")?;
        {
            let mut pairs = url.query_pairs_mut();
            for (name, value) in [
                ("profile", query.profile.clone()),
                ("version", query.version.map(|value| value.to_string())),
                ("tag", query.tag.clone()),
                ("prefix", query.prefix.clone()),
                ("after", query.after.clone()),
                ("limit", query.limit.map(|value| value.to_string())),
            ] {
                if let Some(value) = value {
                    pairs.append_pair(name, &value);
                }
            }
        }
        let response = send(|| Ok(self.transport.request(Method::GET, url.clone())))?;
        let mut page: Page = serde_json::from_slice(&response_bytes(
            require(response, StatusCode::OK, "list releases")?,
            MAX_LIST_BYTES,
        )?)?;
        for release in &page.releases {
            release.validate()?;
            if !release.matches(query) {
                return Err(Error::Integrity("catalog filter"));
            }
        }
        if let Some(policy) = &self.trust {
            policy.filter(&mut page)?;
        }
        Ok(page)
    }

    /// Publish the sealed archive at `path`. Only blobs that the registry
    /// lacks are sent. The registry validates the complete archive.
    pub fn publish(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: impl AsRef<Path>,
        maximum: u64,
    ) -> Result<Release> {
        self.publish_signed(reference, profile, path, maximum, &[])
    }

    /// Publish, and sign the release record with these keys. Publishing the
    /// same archive again with other keys adds their signatures.
    pub fn publish_signed(
        &self,
        reference: &Reference,
        profile: Option<&str>,
        path: impl AsRef<Path>,
        maximum: u64,
        keys: &[SigningKey],
    ) -> Result<Release> {
        let path = path.as_ref();
        // Chunks can be read again from the archive. Link segments are small.
        let links = Mutex::new(HashMap::new());
        let layout = admit(
            || Ok(File::open(path)?),
            maximum,
            Check::Outline,
            |kind, blob, data| {
                if kind == Kind::Links {
                    links
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .insert(blob.sha256.clone(), data.to_vec());
                }
                Ok(())
            },
        )?;
        let links = links
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut release = Release {
            reference: reference.to_string(),
            artifact: layout.artifact.clone(),
            profile: profile.map(str::to_owned),
            signatures: Vec::new(),
        };
        // The record is derived from the archive here, so a signature never
        // vouches for anything that only the service claims.
        let signatures = keys
            .iter()
            .map(|key| key.sign(&release))
            .collect::<Result<Vec<_>>>()?;
        release.add_signatures(&signatures)?;
        release.validate()?;
        match self.record(reference) {
            // Publishing the same archive again repairs damaged storage.
            Ok(existing) if existing.same_content(&release) => (),
            Ok(existing) => return Err(existing.conflict(&release)),
            Err(Error::NotFound(_) | Error::Deleted(_)) => (),
            Err(error) => return Err(error),
        }
        let plan = Plan::new(layout, maximum)?;
        let url = self.release_url(reference)?;
        let publication = serde_json::to_vec(&Publication {
            release: release.clone(),
            layout: plan.layout.clone(),
        })?;
        for _ in 0..3 {
            self.send_missing(&plan, path, &links)?;
            match self.finish(&url, &publication, reference) {
                // Collection or damage removed a blob after the inventory.
                Err(Error::Missing(_)) => continue,
                Ok(published) => {
                    let complete = release
                        .signatures
                        .iter()
                        .all(|row| published.signatures.contains(row));
                    if !published.same_content(&release) || !complete {
                        return Err(Error::Integrity("published release binding"));
                    }
                    published.signers()?;
                    return Ok(published);
                }
                result => return result,
            }
        }
        Err(Error::Transport(
            "the registry keeps losing uploaded blobs".into(),
        ))
    }

    fn finish(&self, url: &Url, publication: &[u8], reference: &Reference) -> Result<Release> {
        loop {
            let response = send(|| {
                Ok(self
                    .transport
                    .request(Method::PUT, url.clone())
                    .header(header::IF_NONE_MATCH, "*")
                    .header(header::CONTENT_TYPE, PUBLICATION_MEDIA)
                    .body(publication.to_vec()))
            })?;
            if response.status() != StatusCode::ACCEPTED {
                return decode_release(
                    require(response, StatusCode::CREATED, "publish release")?,
                    reference,
                );
            }
            sleep(retry_after(&response).unwrap_or(Duration::from_secs(1)));
        }
    }

    fn send_missing(
        &self,
        plan: &Plan,
        path: &Path,
        links: &HashMap<String, Vec<u8>>,
    ) -> Result<()> {
        let inventory = serde_json::to_vec(&plan.layout.unique_blobs())?;
        let url = self.transport.url("v1/blobs/missing")?;
        let response = send(|| {
            Ok(self
                .transport
                .request(Method::POST, url.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(inventory.clone()))
        })?;
        let missing: Vec<Blob> = serde_json::from_slice(&response_bytes(
            require(response, StatusCode::OK, "compare blob inventory")?,
            MAX_LAYOUT_BYTES,
        )?)?;
        let positions: HashMap<_, _> = plan
            .layout
            .chunks
            .iter()
            .enumerate()
            .map(|(index, chunk)| (chunk.sha256.as_str(), index))
            .collect();
        parallel(&missing, CONNECTIONS, |blob| {
            let data = match (links.get(&blob.sha256), positions.get(&*blob.sha256)) {
                (Some(data), _) => data.clone(),
                (None, Some(index)) => plan.chunk_from_archive(*index, &File::open(path)?)?,
                (None, None) => return Err(Error::Integrity("blob inventory response")),
            };
            blob.check(&data)
                .map_err(|_| Error::Integrity("the archive changed during publication"))?;
            let url = self.transport.url(&format!("v1/blobs/{}", blob.sha256))?;
            let response = send(|| {
                Ok(self
                    .transport
                    .request(Method::PUT, url.clone())
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(data.clone()))
            })?;
            require(response, StatusCode::CREATED, "send blob").map(|_| ())
        })
    }

    /// Download and verify a release at a new path. An interrupted transfer
    /// continues where it stopped.
    pub fn fetch(
        &self,
        reference: &Reference,
        output: &Path,
        maximum: u64,
        expected_digest: Option<&str>,
    ) -> Result<Release> {
        let release = self.resolve(reference)?;
        if release.artifact.bytes > maximum {
            return Err(Error::Limit("artifact length"));
        }
        if expected_digest.is_some_and(|digest| digest != release.artifact.sha256) {
            return Err(Error::Integrity("release digest pin"));
        }
        let url = self.archive_url(&release)?;
        let etag = format!("\"sha256:{}\"", release.artifact.sha256);
        let mut download = Download::new(output)?;
        let mut idle_attempts = 0;
        while download.length() < release.artifact.bytes {
            let start = download.length();
            let result = self.continue_download(&url, &etag, &release, &mut download);
            if download.length() > start {
                idle_attempts = 0;
            }
            match result {
                Ok(()) => (),
                Err(error @ (Error::Io(_) | Error::Transport(_))) => {
                    idle_attempts += 1;
                    if idle_attempts == ATTEMPTS {
                        return Err(error);
                    }
                    sleep(backoff(idle_attempts - 1));
                }
                Err(error) => return Err(error),
            }
        }
        download.finish(&release)?;
        Ok(release)
    }

    fn continue_download(
        &self,
        url: &Url,
        etag: &str,
        release: &Release,
        download: &mut Download,
    ) -> Result<()> {
        let start = download.length();
        let response = send(|| {
            let request = self
                .transport
                .request(Method::GET, url.clone())
                .header(header::IF_MATCH, etag);
            Ok(if start == 0 {
                request
            } else {
                request.header(header::RANGE, format!("bytes={start}-"))
            })
        })?;
        match response.status() {
            StatusCode::OK if start == 0 => (),
            // The server or a proxy ignored the range.
            StatusCode::OK => download.restart()?,
            StatusCode::PARTIAL_CONTENT
                if response
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.starts_with(&format!("bytes {start}-"))) => {}
            _ => return Err(failure(response, "fetch archive")),
        }
        let remaining = release.artifact.bytes - download.length();
        let mut response = crate::transfer::CappedReader::new(response, remaining);
        let mut buffer = vec![0; 256 << 10];
        loop {
            match response.read(&mut buffer) {
                Ok(0) if download.length() == release.artifact.bytes => return Ok(()),
                Ok(0) => return Err(Error::Transport("the archive transfer ended early".into())),
                Ok(count) => download.write_all(&buffer[..count])?,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    return Err(Error::Integrity("download digest or length"));
                }
                Err(error) => return Err(Error::Transport(error.to_string())),
            }
        }
    }

    pub(crate) fn archive_url(&self, release: &Release) -> Result<Url> {
        self.transport
            .url(&format!("v1/archives/{}", release.artifact.sha256))
    }

    /// Open a release for reading single resources over byte ranges. The
    /// archive must hold the snapshot and commit that the release names.
    pub fn open(&self, release: &Release) -> Result<PositionalStore<HttpSource>> {
        let url = self.archive_url(release)?;
        let source = HttpSource::open_with_token(
            url.as_str(),
            HttpLimits::interactive(),
            self.transport.token.as_deref(),
        )?;
        crate::archive::open_release(source, release)
    }
}

fn decode_release(response: Response, reference: &Reference) -> Result<Release> {
    let release: Release = serde_json::from_slice(&response_bytes(response, MAX_RECORD_BYTES)?)?;
    if release.validate()? != *reference {
        return Err(Error::Integrity("release binding"));
    }
    Ok(release)
}
