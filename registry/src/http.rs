//! Client for the HTTP registry service.
use crate::{
    Error, MAX_LAYOUT_BYTES, MAX_LIST_BYTES, MAX_RECORD_BYTES, Page, Query, Reference, Release,
    Result,
    backend::{Archive, Backend, Load, Settings, WINDOW},
    check_digest,
    layout::{Blob, Layout, Plan},
    progress::Step,
    store::Download,
    transfer::{CONNECTIONS, backoff, copy_bounded, parallel},
};
use axum::body::Bytes;
use reqwest::{
    Method, StatusCode, Url,
    blocking::{self, RequestBuilder, Response},
    header,
};
use sac::v1::http::{HttpLimits, HttpSource, ReadAhead};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    io::{Read, Write as _},
    net::IpAddr,
    path::Path,
    thread::sleep,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const PUBLICATION_MEDIA: &str = "application/vnd.sac.registry.publication.v2+json";
/// Attempts for one request, and consecutive attempts without progress for a
/// download.
const ATTEMPTS: u32 = 5;
/// Longest wait for any response. A server answers a long publication within
/// 20 seconds and asks the client to come back.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
/// Maximum polling attempts and elapsed time while awaiting `202 Accepted`
/// completion of a remote publication.
const FINISH_POLLS: u32 = 300;
const FINISH_TIMEOUT: Duration = Duration::from_secs(600);
/// Minimum bytes an interrupted download attempt must advance to reset the
/// consecutive-stalled counter (prevents 1-byte-per-request trickle loops).
const MIN_RESUME_PROGRESS_BYTES: u64 = 4096;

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
    token: Option<Zeroizing<String>>,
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
            token: token.map(|t| Zeroizing::new(t.to_owned())),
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
            Some(token) => request.bearer_auth(token.as_str()),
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

/// Describe a network error with its host and its first cause. The rest of the
/// URL can hold credentials.
pub(crate) fn network(error: reqwest::Error) -> Error {
    let host = error
        .url()
        .and_then(|url| {
            let host = url.host_str()?;
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            })
        })
        .unwrap_or_else(|| "the registry".into());
    let problem = if error.is_connect() {
        format!("cannot connect to {host}")
    } else if error.is_timeout() {
        return Error::Transport(format!("{host} did not answer in time"));
    } else {
        format!("the connection to {host} failed")
    };
    let mut cause: &dyn std::error::Error = &error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    // An error without a cause describes itself, together with its URL.
    Error::Transport(if std::error::Error::source(&error).is_some() {
        format!("{problem}: {cause}")
    } else {
        problem
    })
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

/// The HTTP service client for a registry. Use it through a
/// [`Connection`](crate::Connection).
pub struct Client {
    transport: Transport,
    settings: Settings,
}

impl Client {
    /// Use the service at `endpoint`, with an optional bearer token. The token
    /// goes to this address only. Nothing is sent yet.
    pub fn new(endpoint: &str, token: Option<&str>) -> Result<Self> {
        Ok(Self {
            transport: Transport::new(endpoint, token)?,
            settings: Settings::default(),
        })
    }

    /// Replace the limits and the observer.
    #[must_use]
    pub fn with_settings(self, settings: Settings) -> Self {
        Self { settings, ..self }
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

    fn archive_url(&self, release: &Release) -> Result<Url> {
        check_digest(&release.artifact.sha256)?;
        self.transport
            .url(&format!("v1/archives/{}", release.artifact.sha256))
    }

    /// Get one document of at most `maximum` bytes.
    fn get(&self, url: &Url, maximum: u64, operation: &str) -> Result<Vec<u8>> {
        let response = send(|| Ok(self.transport.request(Method::GET, url.clone())))?;
        response_bytes(require(response, StatusCode::OK, operation)?, maximum)
    }

    fn finish(&self, url: &Url, publication: &[u8]) -> Result<Release> {
        self.finish_bounded(url, publication, FINISH_POLLS, FINISH_TIMEOUT)
    }

    fn finish_bounded(
        &self,
        url: &Url,
        publication: &[u8],
        max_polls: u32,
        max_elapsed: Duration,
    ) -> Result<Release> {
        let started = Instant::now();
        let mut polls = 0u32;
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
                let response = require(response, StatusCode::CREATED, "publish release")?;
                let record = response_bytes(response, MAX_RECORD_BYTES)?;
                let release: Release = serde_json::from_slice(&record)?;
                release.validate()?;
                return Ok(release);
            }
            polls += 1;
            let delay = retry_after(&response).unwrap_or(Duration::from_secs(1));
            if polls >= max_polls || started.elapsed().saturating_add(delay) >= max_elapsed {
                return Err(Error::Transport(
                    "the registry did not finish publication in time".into(),
                ));
            }
            sleep(delay);
        }
    }

    fn send_missing(&self, layout: &Layout, load: Load<'_>) -> Result<()> {
        let layout_blobs = layout.blobs();
        let expected: HashSet<Blob> = layout_blobs.iter().cloned().collect();
        let inventory = serde_json::to_vec(&layout_blobs)?;
        let url = self.transport.url("v1/blobs/missing")?;
        let response = send(|| {
            Ok(self
                .transport
                .request(Method::POST, url.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(inventory.clone()))
        })?;
        let raw_missing: Vec<Blob> = serde_json::from_slice(&response_bytes(
            require(response, StatusCode::OK, "compare blob inventory")?,
            MAX_LAYOUT_BYTES,
        )?)?;
        let mut seen = HashSet::with_capacity(raw_missing.len().min(expected.len()));
        let mut missing = Vec::with_capacity(raw_missing.len().min(expected.len()));
        for blob in raw_missing {
            blob.validate()?;
            if !expected.contains(&blob) {
                return Err(Error::Integrity("blob inventory response"));
            }
            if seen.insert(blob.clone()) {
                missing.push(blob);
            }
        }
        let observer = &self.settings.observer;
        if !missing.is_empty() {
            let total = missing.iter().map(|blob| blob.bytes).sum();
            observer.start(Step::Sending, Some(total));
        }
        parallel(&missing, CONNECTIONS, |blob| {
            let data = Bytes::from(load(blob)?);
            let url = self.transport.url(&format!("v1/blobs/{}", blob.sha256))?;
            let response = send(|| {
                Ok(self
                    .transport
                    .request(Method::PUT, url.clone())
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(data.clone()))
            })?;
            require(response, StatusCode::CREATED, "send blob")?;
            observer.advance(blob.bytes);
            Ok(())
        })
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
        let observer = &self.settings.observer;
        match response.status() {
            StatusCode::OK if start == 0 => (),
            // The server or a proxy ignored the range.
            StatusCode::OK => {
                download.restart()?;
                observer.start(Step::Receiving, Some(release.artifact.bytes));
            }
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
                Ok(count) => {
                    download.write_all(&buffer[..count])?;
                    observer.advance(count as u64);
                }
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    return Err(Error::Integrity("download digest or length"));
                }
                Err(error) => return Err(Error::Transport(error.to_string())),
            }
        }
    }
}

impl Backend for Client {
    fn settings(&self) -> &Settings {
        &self.settings
    }

    fn resolve(&self, reference: &Reference) -> Result<Release> {
        let url = self.release_url(reference)?;
        let record = self.get(&url, MAX_RECORD_BYTES, "resolve release")?;
        let release: Release = serde_json::from_slice(&record)?;
        if release.validate()? != *reference {
            return Err(Error::Integrity("release name binding"));
        }
        Ok(release)
    }

    fn list(&self, query: &Query) -> Result<Page> {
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
        let page: Page =
            serde_json::from_slice(&self.get(&url, MAX_LIST_BYTES, "list releases")?)?;
        for release in &page.releases {
            release.validate()?;
        }
        Ok(page)
    }

    fn layout(&self, release: &Release) -> Result<Layout> {
        let digest = &release.artifact.sha256;
        check_digest(digest)?;
        let url = self.transport.url(&format!("v1/layouts/{digest}"))?;
        let layout: Layout =
            serde_json::from_slice(&self.get(&url, MAX_LAYOUT_BYTES, "get layout")?)?;
        if layout.artifact != release.artifact {
            return Err(Error::Integrity("release and layout binding"));
        }
        Plan::new(layout.clone(), self.settings.maximum)?;
        Ok(layout)
    }

    fn blob(&self, blob: &Blob) -> Result<Vec<u8>> {
        blob.validate()?;
        let url = self.transport.url(&format!("v1/blobs/{}", blob.sha256))?;
        self.get(&url, blob.bytes, "get blob")
    }

    /// Only blobs that the service lacks are sent. It validates the complete
    /// archive.
    fn publish_layout(
        &self,
        release: &Release,
        layout: &Layout,
        load: Load<'_>,
    ) -> Result<Release> {
        let reference: Reference = release.reference.parse()?;
        match self.resolve(&reference) {
            // Publishing the same archive again repairs damaged storage.
            Ok(existing) if existing.same_content(release) => (),
            Ok(existing) => return Err(existing.conflict(release)),
            Err(Error::NotFound(_) | Error::Deleted(_)) => (),
            Err(error) => return Err(error),
        }
        let url = self.release_url(&reference)?;
        let publication = serde_json::to_vec(&Publication {
            release: release.clone(),
            layout: layout.clone(),
        })?;
        for _ in 0..3 {
            self.send_missing(layout, load)?;
            self.settings.observer.start(Step::Waiting, None);
            match self.finish(&url, &publication) {
                // Collection or damage removed a blob after the inventory.
                Err(Error::Missing(_)) => (),
                result => return result,
            }
        }
        Err(Error::Transport(
            "the registry keeps losing uploaded blobs".into(),
        ))
    }

    /// An interrupted transfer continues where it stopped.
    fn fetch_release(&self, release: &Release, output: &Path) -> Result<()> {
        release.validate()?;
        let url = self.archive_url(release)?;
        let etag = format!("\"sha256:{}\"", release.artifact.sha256);
        let mut download = Download::new(output)?;
        let length = release.artifact.bytes;
        let observer = &self.settings.observer;
        observer.start(Step::Receiving, Some(length));
        let max_segments = 64u64.saturating_add(length / (1 << 20)).min(100_000);
        let mut idle_attempts = 0;
        let mut segments = 0u64;
        while download.length() < length {
            segments += 1;
            if segments > max_segments {
                return Err(Error::Transport(
                    "too many interrupted responses while fetching archive".into(),
                ));
            }
            let start = download.length();
            let result = self.continue_download(&url, &etag, release, &mut download);
            let advanced = download.length().saturating_sub(start);
            if advanced >= MIN_RESUME_PROGRESS_BYTES {
                idle_attempts = 0;
            }
            match result {
                Ok(()) => (),
                Err(error @ Error::Transport(_)) => {
                    idle_attempts += 1;
                    if idle_attempts == ATTEMPTS {
                        return Err(error);
                    }
                    sleep(backoff(idle_attempts - 1));
                }
                Err(error) => return Err(error),
            }
        }
        download.finish(release)
    }

    fn open_archive(&self, release: &Release) -> Result<Archive<'_>> {
        let url = self.archive_url(release)?;
        let token = self.transport.token.as_deref().map(String::as_str);
        let limits = HttpLimits::interactive();
        let source = HttpSource::open_with_token(url.as_str(), limits, token)?;
        Archive::new(ReadAhead::new(source, WINDOW)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, fixture::Archive, layout::split_to};
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    /// Spawn a minimal single-shot-per-connection HTTP server for adversarial
    /// protocol testing (endless 202, duplicate/hostile missing lists, bad JSON,
    /// and 1-byte trickle disconnects).
    fn mock_server(
        handler: impl Fn(&str, usize) -> Vec<u8> + Send + Sync + 'static,
        max_requests: usize,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let join = thread::spawn(move || {
            for idx in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_length = 0usize;
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);
                }
                counter.fetch_add(1, Ordering::Relaxed);
                let reply = handler(line.trim(), idx);
                let _ = stream.write_all(&reply);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), count, join)
    }

    #[test]
    fn finish_bounded_stops_on_endless_202_accepted() {
        let (endpoint, hits, join) = mock_server(
            |_, _| {
                b"HTTP/1.1 202 Accepted\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            },
            3,
        );
        let client = Client::new(&endpoint, None).unwrap();
        let url = client.transport.url("v1/releases/team/pkg/1").unwrap();
        let err = client
            .finish_bounded(&url, b"{}", 3, Duration::from_secs(30))
            .unwrap_err();
        assert!(matches!(err, Error::Transport(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        join.join().unwrap();
    }

    #[test]
    fn send_missing_rejects_foreign_or_traversal_blobs_and_deduplicates_repeats() {
        let archive = Archive::default().build();
        let artifact = Artifact {
            sha256: crate::sha256(&archive),
            bytes: archive.len() as u64,
            commit_id: "1".repeat(64),
            snapshot_id: "2".repeat(64),
            profiles: Vec::new(),
            annotations: std::collections::BTreeMap::new(),
        };
        let store_blobs = std::sync::Mutex::new(std::collections::HashMap::new());
        let split = split_to(&archive, archive.len() as u64, 64 << 10, |_, blob, data| {
            store_blobs
                .lock()
                .unwrap()
                .insert(blob.clone(), data.to_vec());
            Ok(())
        })
        .unwrap();
        let store_blobs = store_blobs.into_inner().unwrap();
        let layout = split.into_layout(artifact);
        let valid_blob = layout.blobs()[0].clone();

        // 1. Path-traversal sha256 in server response must fail closed before any PUT.
        let bad_json = serde_json::to_vec(&vec![Blob {
            sha256: "../../admin/reset".into(),
            bytes: 10,
        }])
        .unwrap();
        let (endpoint, hits, join) = mock_server(
            move |_, _| {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bad_json.len()
                )
                .into_bytes()
                .into_iter()
                .chain(bad_json.iter().copied())
                .collect()
            },
            1,
        );
        let client = Client::new(&endpoint, None).unwrap();
        let load = |blob: &Blob| store_blobs.get(blob).cloned().ok_or(Error::Missing(1));
        let err = client.send_missing(&layout, &load).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        join.join().unwrap();

        // 2. Valid-looking digest NOT in layout must fail with Integrity before any PUT.
        let foreign_json = serde_json::to_vec(&vec![Blob {
            sha256: "f".repeat(64),
            bytes: 16,
        }])
        .unwrap();
        let (endpoint, hits, join) = mock_server(
            move |_, _| {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    foreign_json.len()
                )
                .into_bytes()
                .into_iter()
                .chain(foreign_json.iter().copied())
                .collect()
            },
            1,
        );
        let client = Client::new(&endpoint, None).unwrap();
        let err = client.send_missing(&layout, &load).unwrap_err();
        assert!(matches!(err, Error::Integrity(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        join.join().unwrap();

        // 3. 50 repeated copies of a valid layout blob must be deduplicated into 1 PUT.
        let dup_json = serde_json::to_vec(&vec![valid_blob; 50]).unwrap();
        let puts = Arc::new(AtomicUsize::new(0));
        let puts_srv = puts.clone();
        let (endpoint, hits, join) = mock_server(
            move |req_line, _| {
                if req_line.starts_with("POST ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        dup_json.len()
                    )
                    .into_bytes()
                    .into_iter()
                    .chain(dup_json.iter().copied())
                    .collect()
                } else {
                    puts_srv.fetch_add(1, Ordering::Relaxed);
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                }
            },
            2,
        );
        let client = Client::new(&endpoint, None).unwrap();
        client.send_missing(&layout, &load).unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        assert_eq!(puts.load(Ordering::Relaxed), 1);
        join.join().unwrap();
    }

    #[test]
    fn resolve_rejects_unvalidated_remote_release_and_fetch_rejects_1byte_trickle() {
        // 1. Malicious server returns a release whose artifact.sha256 is a traversal path.
        let bad_release = serde_json::to_vec(&Release {
            reference: "team/pkg@1".into(),
            artifact: Artifact {
                sha256: "../../etc/passwd".into(),
                bytes: 100,
                commit_id: "a".repeat(64),
                snapshot_id: "b".repeat(64),
                profiles: Vec::new(),
                annotations: std::collections::BTreeMap::new(),
            },
            profile: None,
            signatures: Vec::new(),
        })
        .unwrap();
        let (endpoint, _, join) = mock_server(
            move |_, _| {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bad_release.len()
                )
                .into_bytes()
                .into_iter()
                .chain(bad_release.iter().copied())
                .collect()
            },
            1,
        );
        let client = Client::new(&endpoint, None).unwrap();
        let reference: Reference = "team/pkg@1".parse().unwrap();
        let err = client.resolve(&reference).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "got {err:?}");
        join.join().unwrap();

        // 2. Hostile server drops every download after 1 byte; fetch_release must
        // stop after ATTEMPTS instead of spinning for artifact.bytes requests.
        let total = 100_000u64;
        let (endpoint, hits, join) = mock_server(
            move |_, idx| {
                if idx == 0 {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\nX"
                    )
                    .into_bytes()
                } else {
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {idx}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\nX",
                        total - 1,
                        total - idx as u64
                    )
                    .into_bytes()
                }
            },
            ATTEMPTS as usize,
        );
        let client = Client::new(&endpoint, None).unwrap();
        let release = Release {
            reference: "team/trickle@1".into(),
            artifact: Artifact {
                sha256: "a".repeat(64),
                bytes: total,
                commit_id: "b".repeat(64),
                snapshot_id: "c".repeat(64),
                profiles: Vec::new(),
                annotations: std::collections::BTreeMap::new(),
            },
            profile: None,
            signatures: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let err = client
            .fetch_release(&release, &dir.path().join("out.sac"))
            .unwrap_err();
        assert!(matches!(err, Error::Transport(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::Relaxed), ATTEMPTS as usize);
        join.join().unwrap();
    }
}
