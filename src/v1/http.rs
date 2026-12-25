//! Version-pinned, bounded HTTP byte ranges. Discovery is counted separately
//! from the two core admission reads. A changed representation invalidates the
//! source; an ignored Range never silently downloads the complete container.
use super::{Error, ReadAt, Result, corrupt};
use reqwest::{StatusCode, blocking::Client, header};
use std::{
    collections::VecDeque,
    io::Read,
    sync::Mutex,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

/// Bounds on what an [`HttpSource`] requests and keeps.
#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    /// Largest single range.
    pub max_range_bytes: usize,
    /// Time limit for one request, including its body.
    pub request_timeout: Duration,
    /// Resident raw payload plus allocated LRU entry slots (not decoded objects).
    pub max_cache_bytes: usize,
    /// Maximum backward coalescing for small reads; zero issues exact ranges.
    pub read_ahead_bytes: usize,
    /// Aggregate requested response-body bytes, including the overflow probe.
    pub max_wire_bytes: u64,
}
impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_range_bytes: 9 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            max_cache_bytes: 1024 * 1024,
            read_ahead_bytes: 0,
            max_wire_bytes: 256 * 1024 * 1024 * 1024,
        }
    }
}
impl HttpLimits {
    /// Coalesce the earlier bytes/frame adjacent to a small extent page. Large
    /// control reads remain exact so admission does not grow by a read-ahead.
    pub fn interactive() -> Self {
        Self {
            read_ahead_bytes: 32 * 1024,
            ..Self::default()
        }
    }
}
struct CacheEntry {
    offset: u64,
    bytes: Box<[u8]>,
}
struct RawCache {
    entries: VecDeque<CacheEntry>,
    payload_bytes: usize,
    in_flight_bytes: usize,
    metadata_bytes: usize,
    budget: usize,
}
impl RawCache {
    fn new(budget: usize) -> Self {
        // Fixed entry-count ceiling also bounds bookkeeping for one-byte reads.
        // Reserve slots up front and charge their actual allocated capacity.
        let slots = (budget / (std::mem::size_of::<CacheEntry>() + 128)).min(256);
        let entries = VecDeque::with_capacity(slots);
        let metadata_bytes = entries.capacity() * std::mem::size_of::<CacheEntry>();
        if metadata_bytes > budget {
            return Self {
                entries: VecDeque::new(),
                payload_bytes: 0,
                in_flight_bytes: 0,
                metadata_bytes: 0,
                budget,
            };
        }
        Self {
            entries,
            payload_bytes: 0,
            in_flight_bytes: 0,
            metadata_bytes,
            budget,
        }
    }
    fn capacity(&self) -> usize {
        self.budget.saturating_sub(self.metadata_bytes)
    }
    fn clear(&mut self) {
        self.entries.clear();
        self.payload_bytes = 0;
    }
    fn copy(&mut self, offset: u64, bytes: &mut [u8]) -> bool {
        let end = offset + bytes.len() as u64;
        if let Some(index) = self
            .entries
            .iter()
            .position(|e| offset >= e.offset && end <= e.offset + e.bytes.len() as u64)
        {
            let entry = self.entries.remove(index).unwrap();
            let start = (offset - entry.offset) as usize;
            bytes.copy_from_slice(&entry.bytes[start..start + bytes.len()]);
            self.entries.push_back(entry);
            true
        } else {
            false
        }
    }
    fn prepare(&mut self, length: usize) {
        while !self.entries.is_empty()
            && (self.entries.len() == self.entries.capacity()
                || self
                    .payload_bytes
                    .saturating_add(self.in_flight_bytes)
                    .saturating_add(length)
                    > self.capacity())
        {
            if let Some(old) = self.entries.pop_front() {
                self.payload_bytes -= old.bytes.len();
            }
        }
    }
    fn insert(&mut self, offset: u64, bytes: Box<[u8]>) {
        if self.entries.capacity() == 0
            || bytes.len().saturating_add(self.in_flight_bytes) > self.capacity()
        {
            return;
        }
        self.prepare(bytes.len());
        self.payload_bytes += bytes.len();
        self.entries.push_back(CacheEntry { offset, bytes });
    }
}

struct InFlightGuard<'a> {
    cache: &'a Mutex<RawCache>,
    reserved: usize,
}
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.in_flight_bytes = cache.in_flight_bytes.saturating_sub(self.reserved);
        }
    }
}
/// What an [`HttpSource`] has requested so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpStatistics {
    /// Requests that learned the length and version of the archive.
    pub discovery_requests: u64,
    /// Range requests, including repeated ones.
    pub range_requests: u64,
    /// Bytes that those ranges cover.
    pub requested_bytes: u64,
    /// Actual response-body bytes consumed, excluding HTTP/TLS headers.
    pub response_bytes: u64,
    /// Caller-requested raw bytes, including cache hits, before read-ahead.
    pub logical_bytes: u64,
    /// Reads that the cache answered.
    pub cache_hits: u64,
    /// Bytes that the cache holds.
    pub cache_payload_bytes: usize,
    /// Memory that the cache holds, with its bookkeeping.
    pub cache_resident_bytes: usize,
}
/// One exact representation selected by a strong ETag and Content-Length.
/// The client disables redirects and automatic content decoding. HTTPS uses
/// the system's certificate trust through rustls-platform-verifier.
pub struct HttpSource {
    client: Client,
    url: reqwest::Url,
    etag: header::HeaderValue,
    length: u64,
    limits: HttpLimits,
    requests: AtomicU64,
    requested: AtomicU64,
    reserved: AtomicU64,
    returned: AtomicU64,
    invalidated: AtomicBool,
    logical: AtomicU64,
    hits: AtomicU64,
    cache: Mutex<RawCache>,
}
/// Attempts for one request. Every attempt pins the same representation.
const ATTEMPTS: u32 = 5;

fn network(error: reqwest::Error) -> Error {
    let kind = if error.is_timeout() {
        std::io::ErrorKind::TimedOut
    } else {
        std::io::ErrorKind::Other
    };
    // Do not include a URL that might carry credentials or a secret query.
    Error::Io(std::io::Error::new(kind, error.without_url()))
}
/// Whether a server that restarts or is busy explains this response.
fn temporary(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}
/// Why one attempt failed, and whether another one can succeed.
enum Failure {
    Temporary(Error),
    Final(Error),
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Final(error)
    }
}
/// Send a read-only request once.
fn send(request: reqwest::blocking::RequestBuilder) -> Attempt<reqwest::blocking::Response> {
    match request.send() {
        Ok(response) if temporary(response.status()) => Err(Failure::Temporary(
            Error::Unsupported(format!("HTTP status {}", response.status())),
        )),
        Ok(response) => Ok(response),
        // Another attempt could use the whole time limit again.
        Err(error) if error.is_timeout() => Err(Failure::Final(network(error))),
        Err(error) => Err(Failure::Temporary(network(error))),
    }
}
type Attempt<T> = std::result::Result<T, Failure>;

/// Repeat an attempt after a temporary failure, with growing pauses.
fn retry<T>(mut attempt: impl FnMut(u32) -> Attempt<T>) -> Result<T> {
    let mut count = 1;
    loop {
        match attempt(count) {
            Ok(value) => return Ok(value),
            Err(Failure::Temporary(_)) if count < ATTEMPTS => {
                std::thread::sleep(Duration::from_millis(125 << count));
                count += 1;
            }
            Err(Failure::Temporary(error) | Failure::Final(error)) => return Err(error),
        }
    }
}
fn identity(headers: &header::HeaderMap) -> Result<()> {
    if headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|h| h.as_bytes() != b"identity")
    {
        return Err(corrupt("HTTP response changes the byte representation"));
    }
    Ok(())
}
fn decimal(value: Option<&header::HeaderValue>) -> Result<u64> {
    let value = value
        .ok_or_else(|| corrupt("HTTP length is missing"))?
        .to_str()
        .map_err(|_| corrupt("HTTP length is not ASCII"))?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(corrupt("HTTP length is not an unsigned decimal"));
    }
    value.parse().map_err(|_| Error::Limit("HTTP length"))
}
impl HttpSource {
    /// Learn the length and version of an archive at `url`, for later ranges.
    /// Needs a strong entity tag. Plain HTTP and redirects are refused where
    /// they could expose or replace data.
    pub fn open(url: &str, limits: HttpLimits) -> Result<Self> {
        Self::open_with_token(url, limits, None)
    }
    /// Like `open`, and send a bearer token with every request. The token goes
    /// only to this URL's origin, because the client follows no redirects.
    /// Sending one requires HTTPS or a loopback host.
    pub fn open_with_token(url: &str, limits: HttpLimits, token: Option<&str>) -> Result<Self> {
        if limits.max_range_bytes == 0 || limits.request_timeout.is_zero() {
            return Err(Error::Limit("HTTP source policy"));
        }
        let url = reqwest::Url::parse(url).map_err(|_| corrupt("invalid HTTP source URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.fragment().is_some() {
            return Err(Error::Unsupported("HTTP source scheme or fragment".into()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::Unsupported(
                "HTTP source URL must not contain embedded credentials".into(),
            ));
        }
        let mut headers = header::HeaderMap::new();
        if let Some(token) = token {
            let loopback = url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            });
            if url.scheme() != "https" && !loopback {
                return Err(Error::Unsupported(
                    "sending a bearer token requires HTTPS or a loopback host".into(),
                ));
            }
            if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(Error::Unsupported("invalid bearer token".into()));
            }
            let mut value = header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| Error::Unsupported("invalid bearer token".into()))?;
            value.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, value);
        }
        let client = Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(limits.request_timeout.min(Duration::from_secs(10)))
            .timeout(limits.request_timeout)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()
            .map_err(network)?;
        let response = retry(|_| {
            send(
                client
                    .head(url.clone())
                    .header(header::ACCEPT_ENCODING, "identity")
                    .header(header::CACHE_CONTROL, "no-transform"),
            )
        })?;
        if response.status() != StatusCode::OK {
            return Err(Error::Unsupported(format!(
                "HTTP version discovery status {}",
                response.status()
            )));
        }
        for name in [
            header::ETAG,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
        ] {
            if response.headers().get_all(name).iter().count() > 1 {
                return Err(corrupt("ambiguous HTTP discovery headers"));
            }
        }
        identity(response.headers())?;
        let length = decimal(response.headers().get(header::CONTENT_LENGTH))?;
        let etag = response
            .headers()
            .get(header::ETAG)
            .cloned()
            .ok_or_else(|| Error::Unsupported("HTTP source requires a strong ETag".into()))?;
        let value = etag.as_bytes();
        if value.len() < 2
            || value.first() != Some(&b'"')
            || value.last() != Some(&b'"')
            || value[1..value.len() - 1]
                .iter()
                .any(|b| *b == b'"' || *b < 0x21 || *b == 0x7f)
        {
            return Err(Error::Unsupported(
                "HTTP source requires a strong ETag".into(),
            ));
        }
        Ok(Self {
            client,
            url,
            etag,
            length,
            limits,
            requests: AtomicU64::new(0),
            requested: AtomicU64::new(0),
            reserved: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            invalidated: AtomicBool::new(false),
            logical: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            cache: Mutex::new(RawCache::new(limits.max_cache_bytes)),
        })
    }
    /// Requests and bytes so far.
    pub fn statistics(&self) -> HttpStatistics {
        let cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        HttpStatistics {
            discovery_requests: 1,
            range_requests: self.requests.load(Ordering::Relaxed),
            requested_bytes: self.requested.load(Ordering::Relaxed),
            response_bytes: self.returned.load(Ordering::Relaxed),
            logical_bytes: self.logical.load(Ordering::Relaxed),
            cache_hits: self.hits.load(Ordering::Relaxed),
            cache_payload_bytes: cache.payload_bytes,
            cache_resident_bytes: cache.metadata_bytes + cache.payload_bytes,
        }
    }
    /// The entity tag that every request names, so that a changed archive is
    /// noticed.
    pub fn etag(&self) -> &[u8] {
        self.etag.as_bytes()
    }
    fn changed(&self, message: &str) -> Error {
        self.invalidated.store(true, Ordering::Release);
        corrupt(message)
    }
}
impl ReadAt for HttpSource {
    fn len(&self) -> Result<u64> {
        if self.invalidated.load(Ordering::Acquire) {
            return Err(corrupt("HTTP source view has been invalidated"));
        }
        Ok(self.length)
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        self.len()?;
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(Error::Limit("HTTP range extent"))?;
        if bytes.len() > self.limits.max_range_bytes {
            return Err(Error::Limit("HTTP range bytes"));
        }
        if end > self.length {
            return Err(corrupt("HTTP range outside pinned representation"));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        self.logical
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        // Check cache under the lock, then release the lock before network I/O
        // so concurrent readers and `statistics()` never stall on retries.
        let (start, span, cacheable) = {
            let mut cache = self.cache.lock().map_err(|_| Error::Poisoned)?;
            self.len()?;
            if cache.copy(offset, bytes) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                self.len()?;
                return Ok(());
            }
            let extra =
                if bytes.len() <= self.limits.read_ahead_bytes && cache.entries.capacity() != 0 {
                    self.limits
                        .read_ahead_bytes
                        .min(self.limits.max_range_bytes.saturating_sub(bytes.len()))
                        .min(
                            cache
                                .capacity()
                                .saturating_sub(cache.in_flight_bytes)
                                .saturating_sub(bytes.len()),
                        )
                } else {
                    0
                };
            let start = offset.saturating_sub(extra as u64);
            let span =
                usize::try_from(end - start).map_err(|_| Error::Limit("HTTP range extent"))?;
            // Bound concurrent in-flight cache allocations against `max_cache_bytes`.
            // If peers already fill the cache budget, stream directly into the
            // caller's slice without allocating an extra cache buffer.
            let cacheable = cache.entries.capacity() != 0
                && cache.in_flight_bytes.saturating_add(span) <= cache.capacity();
            if cacheable {
                // Evict before allocating the fetch buffer so resident + in-flight
                // bytes stay strictly within budget.
                cache.prepare(span);
                cache.in_flight_bytes += span;
            }
            (start, span, cacheable)
        };
        let mut flight = InFlightGuard {
            cache: &self.cache,
            reserved: if cacheable { span } else { 0 },
        };
        self.account(if cacheable { span } else { bytes.len() } as u64)?;
        let (result, fetched) = if cacheable {
            let mut fetched = vec![0; span];
            let result = self.fetch(start, &mut fetched);
            (result, Some(fetched))
        } else {
            (self.fetch(offset, bytes), None)
        };
        let mut cache = self.cache.lock().map_err(|_| Error::Poisoned)?;
        if flight.reserved > 0 {
            cache.in_flight_bytes = cache.in_flight_bytes.saturating_sub(flight.reserved);
            flight.reserved = 0;
        }
        if self.invalidated.load(Ordering::Acquire) {
            cache.clear();
            return match result {
                Err(error) => Err(error),
                Ok(()) => Err(corrupt("HTTP source view has been invalidated")),
            };
        }
        if result.is_ok()
            && let Some(fetched) = fetched
        {
            bytes.copy_from_slice(&fetched[(offset - start) as usize..]);
            cache.insert(start, fetched.into_boxed_slice());
        }
        result
    }
}
impl HttpSource {
    /// Charge one request before it is sent, including the single byte that
    /// detects an oversized response.
    fn account(&self, span: u64) -> Result<()> {
        let limit = Error::Limit("HTTP wire bytes");
        let Some(reservation) = span.checked_add(1) else {
            return Err(limit);
        };
        let mut current = self.reserved.load(Ordering::Acquire);
        loop {
            if reservation > self.limits.max_wire_bytes.saturating_sub(current) {
                return Err(limit);
            }
            match self.reserved.compare_exchange_weak(
                current,
                current + reservation,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.requested.fetch_add(span, Ordering::Relaxed);
        Ok(())
    }
    /// Every attempt pins the same version, so a server that stops within a
    /// response cannot make a later attempt mix two versions.
    fn fetch(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let mut interrupted = false;
        let result = retry(|count| {
            if count > 1 {
                self.account(bytes.len() as u64)?;
            }
            self.fetch_once(offset, bytes, &mut interrupted)
        });
        if result.is_err() && interrupted {
            self.invalidated.store(true, Ordering::Release);
        }
        result
    }
    fn fetch_once(&self, offset: u64, bytes: &mut [u8], interrupted: &mut bool) -> Attempt<()> {
        let end = offset + bytes.len() as u64;
        let response = send(
            self.client
                .get(self.url.clone())
                .header(header::ACCEPT_ENCODING, "identity")
                .header(header::CACHE_CONTROL, "no-transform")
                .header(header::IF_MATCH, self.etag.clone())
                .header(header::RANGE, format!("bytes={offset}-{}", end - 1)),
        )?;
        if response.status() == StatusCode::OK {
            self.invalidated.store(true, Ordering::Release);
            return Err(Failure::Final(Error::Unsupported(
                "HTTP server ignored Range; a full download was not authorized".into(),
            )));
        }
        if response.status() == StatusCode::PRECONDITION_FAILED {
            return Err(self.changed("HTTP source version changed").into());
        }
        if response.status() != StatusCode::PARTIAL_CONTENT {
            return Err(Failure::Final(Error::Unsupported(format!(
                "HTTP range status {}",
                response.status()
            ))));
        }
        for name in [
            header::ETAG,
            header::CONTENT_RANGE,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
        ] {
            if response.headers().get_all(name).iter().count() > 1 {
                return Err(self.changed("ambiguous HTTP range headers").into());
            }
        }
        if identity(response.headers()).is_err() {
            return Err(self.changed("HTTP range changed content encoding").into());
        }
        if response.headers().get(header::ETAG) != Some(&self.etag) {
            return Err(self.changed("HTTP source ETag changed or missing").into());
        }
        let expected = format!("bytes {offset}-{}/{length}", end - 1, length = self.length);
        if response
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            != Some(expected.as_str())
        {
            return Err(self
                .changed("HTTP Content-Range does not match pinned request")
                .into());
        }
        if response.headers().contains_key(header::CONTENT_LENGTH)
            && decimal(response.headers().get(header::CONTENT_LENGTH))? != bytes.len() as u64
        {
            return Err(self
                .changed("HTTP response length differs from requested range")
                .into());
        }
        // The destination already has the caller's bounded allocation. Stream
        // directly into it and probe exactly one additional byte for overflow.
        let mut response = response;
        let mut broken = |error: std::io::Error| {
            *interrupted = true;
            if error.kind() == std::io::ErrorKind::TimedOut {
                Failure::Final(Error::Io(error))
            } else {
                Failure::Temporary(Error::Io(error))
            }
        };
        let mut done = 0;
        while done < bytes.len() {
            let n = response.read(&mut bytes[done..]).map_err(&mut broken)?;
            self.returned.fetch_add(n as u64, Ordering::Relaxed);
            if n == 0 {
                return Err(self.changed("short HTTP range response").into());
            }
            done += n;
        }
        let mut extra = [0];
        let n = response.read(&mut extra).map_err(&mut broken)?;
        self.returned.fetch_add(n as u64, Ordering::Relaxed);
        if n != 0 {
            return Err(self.changed("oversized HTTP range response").into());
        }
        self.len()?;
        Ok(())
    }
}

/// First window of a sequential reader.
const FIRST_WINDOW: usize = 64 << 10;
/// Frames that a sequential reader skips, such as an extent page.
const SKIP: u64 = 64 << 10;

/// Fetches larger and larger windows for a sequential reader.
///
/// Reading a large resource takes one read for each stored part. At a distance
/// each would cost a round trip. When reads follow each other, this source
/// fetches twice as much each time, up to a limit. Other reads pass through and
/// do not disturb the window, so a reader can visit index pages in between.
pub struct ReadAhead<S> {
    source: S,
    length: u64,
    largest: usize,
    stream: Mutex<Stream>,
}
#[derive(Default)]
struct Stream {
    start: u64,
    window: Vec<u8>,
    size: usize,
    /// Where the last read that passed through ended.
    last: Option<u64>,
}
impl Stream {
    /// Copy what the window holds of a read, and return its length.
    fn copy(&self, offset: u64, bytes: &mut [u8]) -> usize {
        let Some(from) = offset.checked_sub(self.start) else {
            return 0;
        };
        let held = usize::try_from(from)
            .ok()
            .and_then(|from| self.window.get(from..))
            .unwrap_or_default();
        let count = held.len().min(bytes.len());
        bytes[..count].copy_from_slice(&held[..count]);
        count
    }
    fn end(&self) -> u64 {
        self.start + self.window.len() as u64
    }
}
impl<S: ReadAt> ReadAhead<S> {
    /// `largest` bounds the window, and with it the memory of this source.
    pub fn new(source: S, largest: usize) -> Result<Self> {
        Ok(Self {
            length: source.len()?,
            source,
            largest,
            stream: Mutex::default(),
        })
    }
    /// The source that is read ahead.
    pub fn source(&self) -> &S {
        &self.source
    }
}
impl<S: ReadAt> ReadAt for ReadAhead<S> {
    fn len(&self) -> Result<u64> {
        let current = self.source.len()?;
        if current != self.length {
            return Err(corrupt("underlying source length changed"));
        }
        Ok(self.length)
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(error) = self.len() {
            stream.window.clear();
            return Err(error);
        }
        let done = stream.copy(offset, bytes);
        let (offset, bytes) = (offset.saturating_add(done as u64), &mut bytes[done..]);
        if bytes.is_empty() {
            return Ok(());
        }
        let end = stream.end();
        let resumes = !stream.window.is_empty() && (end..=end + SKIP).contains(&offset);
        if !resumes && stream.last != Some(offset) {
            self.source.read_exact_at(offset, bytes)?;
            stream.last = offset.checked_add(bytes.len() as u64);
            return Ok(());
        }
        let first = bytes.len().max(FIRST_WINDOW);
        let size = if resumes { stream.size } else { first };
        stream.size = size.saturating_mul(2).min(self.largest);
        let rest = self.length.saturating_sub(offset);
        let count = stream.size.min(usize::try_from(rest).unwrap_or(usize::MAX));
        if count <= bytes.len() {
            self.source.read_exact_at(offset, bytes)?;
            stream.last = offset.checked_add(bytes.len() as u64);
            return Ok(());
        }
        // A failed read leaves an empty window, never a stale one.
        let mut window = std::mem::take(&mut stream.window);
        window.resize(count, 0);
        self.source.read_exact_at(offset, &mut window)?;
        bytes.copy_from_slice(&window[..bytes.len()]);
        stream.start = offset;
        stream.window = window;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    fn server<T: AsRef<[u8]> + Send + 'static>(
        responses: Vec<T>,
    ) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/archive.sac", listener.local_addr().unwrap());
        let join = thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                        assert!(request.len() < 16384);
                    }
                    stream.write_all(response.as_ref()).unwrap();
                    String::from_utf8(request).unwrap().to_ascii_lowercase()
                })
                .collect()
        });
        (url, join)
    }
    fn head() -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n".into()
    }
    fn range(extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 206 Partial Content\r\nETag: \"v1\"\r\nContent-Range: bytes 2-5/8\r\nConnection: close\r\n{extra}\r\n{body}"
        )
    }
    #[test]
    fn exact_conditional_ranges_and_budgets() {
        let (url, join) = server(vec![head(), range("Content-Length: 4\r\n", "cdef")]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        let mut data = [0; 4];
        source.read_exact_at(2, &mut data).unwrap();
        assert_eq!(&data, b"cdef");
        assert!(source.read_exact_at(7, &mut data).is_err());
        let stats = source.statistics();
        assert_eq!(
            (
                stats.discovery_requests,
                stats.range_requests,
                stats.requested_bytes,
                stats.response_bytes,
                stats.logical_bytes
            ),
            (1, 1, 4, 4, 4)
        );
        assert!(stats.cache_resident_bytes <= source.limits.max_cache_bytes);
        let requests = join.join().unwrap();
        assert!(requests[0].starts_with("head "));
        assert!(requests[1].contains("if-match: \"v1\""));
        assert!(requests[1].contains("range: bytes=2-5"));
    }
    #[test]
    fn reject_changed_ignored_mismatched_encoded_and_oversized_responses() {
        for response in [
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nabcdefgh".into(),
            range("Content-Length: 4\r\n", "cdef").replace("\"v1\"", "\"v2\""),
            range("Content-Length: 4\r\n", "cdef").replace("bytes 2-5/8", "bytes 2-5/9"),
            range("Content-Length: 4\r\nContent-Encoding: gzip\r\n", "cdef"),
            range("", "cdefg"),
            range("Content-Length: 4\r\n", "cde"),
        ] {
            let (url, join) = server(vec![head(), response]);
            let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
            assert!(source.read_exact_at(2, &mut [0; 4]).is_err());
            join.join().unwrap();
        }
    }
    const UNAVAILABLE: &str =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    /// A server that restarts closes connections before and within responses.
    #[test]
    fn interrupted_and_temporary_responses_are_requested_again() {
        let whole = range("Content-Length: 4\r\n", "cdef");
        let cut = range("Content-Length: 4\r\n", "cd");
        let (url, join) = server(vec![
            String::new(),
            UNAVAILABLE.into(),
            head(),
            String::new(),
            UNAVAILABLE.into(),
            cut,
            whole,
        ]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        let mut data = [0; 4];
        source.read_exact_at(2, &mut data).unwrap();
        assert_eq!(&data, b"cdef");
        let statistics = source.statistics();
        assert_eq!(statistics.range_requests, 4);
        assert_eq!(statistics.requested_bytes, 16);
        for request in &join.join().unwrap()[3..] {
            assert!(request.contains("if-match: \"v1\""));
            assert!(request.contains("range: bytes=2-5"));
        }
    }
    #[test]
    fn retries_respect_the_transfer_budget_and_the_pinned_version() {
        let limits = HttpLimits {
            max_wire_bytes: 9,
            ..HttpLimits::default()
        };
        let (url, join) = server(vec![head(), UNAVAILABLE.into()]);
        let source = HttpSource::open(&url, limits).unwrap();
        assert!(matches!(
            source.read_exact_at(2, &mut [0; 4]),
            Err(Error::Limit("HTTP wire bytes"))
        ));
        join.join().unwrap();
        // The archive was replaced while the server restarted.
        let replaced = range("Content-Length: 4\r\n", "CDEF").replace("\"v1\"", "\"v2\"");
        let (url, join) = server(vec![head(), String::new(), replaced]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        let mut data = [0; 4];
        assert!(source.read_exact_at(2, &mut data).is_err());
        assert_eq!(data, [0; 4]);
        assert!(source.read_exact_at(2, &mut data).is_err());
        join.join().unwrap();
    }
    #[test]
    fn a_server_that_stays_away_is_an_error_and_not_an_endless_wait() {
        let (url, join) = server(vec![UNAVAILABLE; ATTEMPTS as usize]);
        assert!(matches!(
            HttpSource::open(&url, HttpLimits::default()),
            Err(Error::Unsupported(reason)) if reason.contains("503")
        ));
        assert_eq!(join.join().unwrap().len(), ATTEMPTS as usize);
    }
    #[test]
    fn reject_weak_versions_and_budget_before_range_request() {
        let (url, join) = server(vec![head().replace("ETag: \"v1\"", "ETag: W/\"v1\"")]);
        assert!(HttpSource::open(&url, HttpLimits::default()).is_err());
        join.join().unwrap();
        let (url, join) = server(vec![head()]);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_range_bytes: 3,
                ..HttpLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            source.read_exact_at(2, &mut [0; 4]),
            Err(Error::Limit(_))
        ));
        assert_eq!(source.statistics().range_requests, 0);
        join.join().unwrap();
    }

    #[test]
    fn actual_live_admission_uses_one_discovery_and_two_conditional_ranges() {
        use crate::v1::{Header, MemoryStore, Reader, resources::ArchiveBuilder};
        let mut memory = MemoryStore::new(Header::new([1; 16], [2; 16]));
        let snapshot = ArchiveBuilder::new(&mut memory).finish().unwrap();
        memory.publish(snapshot).unwrap();
        let bytes = memory.as_bytes();
        let first = crate::v1::BOOTSTRAP_SIZE;
        let control_start =
            crate::v1::wire::control_start(12288, bytes.len() as u64).unwrap() as usize;
        let mut responses=vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"live-v1\"\r\nConnection: close\r\n\r\n",bytes.len()).into_bytes()];
        for (start, end) in [(0, first), (control_start, bytes.len())] {
            let mut response=format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: \"live-v1\"\r\nConnection: close\r\n\r\n",end-start,start,end-1,bytes.len()).into_bytes();
            response.extend_from_slice(&bytes[start..end]);
            responses.push(response);
        }
        let (url, join) = server(responses);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        let reader = Reader::open_at(&source).unwrap();
        assert_eq!(reader.snapshot().unwrap().hash, snapshot.hash);
        let stats = source.statistics();
        assert_eq!(stats.discovery_requests, 1);
        assert_eq!(stats.range_requests, 2);
        assert!(stats.response_bytes <= 76 * 1024);
        reader.get_at(&source, reader.snapshot().unwrap()).unwrap();
        let mut wrong = reader.snapshot().unwrap();
        wrong.hash.0[0] ^= 1;
        assert!(reader.get_at(&source, wrong).is_err());
        assert_eq!(source.statistics().range_requests, 2);
        assert_eq!(source.statistics().cache_hits, 2);
        let requests = join.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(
            requests[1..]
                .iter()
                .all(|r| r.contains("if-match: \"live-v1\""))
        );
    }

    #[test]
    fn version_change_permanently_invalidates_view() {
        let (url, join) = server(vec![
            head(),
            range("Content-Length: 4\r\n", "cdef").replace("\"v1\"", "\"v2\""),
        ]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        assert!(source.read_exact_at(2, &mut [0; 4]).is_err());
        assert!(source.len().is_err());
        assert!(source.read_exact_at(2, &mut [0; 4]).is_err());
        assert_eq!(source.statistics().range_requests, 1);
        join.join().unwrap();
    }
    fn range_at(start: usize, end: usize, body: &str) -> String {
        format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nETag: \"v1\"\r\nContent-Range: bytes {}-{}/8\r\nConnection: close\r\n\r\n{body}",
            end - start,
            start,
            end - 1
        )
    }
    #[test]
    fn raw_cache_hits_subranges_and_repeated_reads_without_new_requests() {
        let (url, join) = server(vec![head(), range_at(2, 6, "cdef")]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        source.read_exact_at(2, &mut [0; 4]).unwrap();
        let mut part = [0; 2];
        source.read_exact_at(3, &mut part).unwrap();
        assert_eq!(&part, b"de");
        source.read_exact_at(2, &mut [0; 4]).unwrap();
        let stats = source.statistics();
        assert_eq!(
            (
                stats.range_requests,
                stats.requested_bytes,
                stats.response_bytes,
                stats.logical_bytes,
                stats.cache_hits
            ),
            (1, 4, 4, 10, 2)
        );
        assert_eq!(stats.cache_payload_bytes, 4);
        assert!(stats.cache_resident_bytes <= source.limits.max_cache_bytes);
        assert_eq!(join.join().unwrap().len(), 2);
    }
    #[test]
    fn lru_eviction_and_disabled_cache_never_exceed_the_budget() {
        let (url, join) = server(vec![
            head(),
            range_at(0, 2, "ab"),
            range_at(2, 4, "cd"),
            range_at(4, 6, "ef"),
            range_at(2, 4, "cd"),
        ]);
        let budget = 2 * (std::mem::size_of::<CacheEntry>() + 128);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_cache_bytes: budget,
                ..HttpLimits::default()
            },
        )
        .unwrap();
        for offset in [0, 2, 0, 4, 0, 2] {
            source.read_exact_at(offset, &mut [0; 2]).unwrap();
            assert!(source.statistics().cache_resident_bytes <= budget);
        }
        assert_eq!(source.statistics().range_requests, 4);
        assert_eq!(source.statistics().cache_hits, 2);
        join.join().unwrap();
        let (url, join) = server(vec![head(), range_at(2, 6, "cdef"), range_at(2, 6, "cdef")]);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_cache_bytes: 0,
                ..HttpLimits::interactive()
            },
        )
        .unwrap();
        for _ in 0..2 {
            source.read_exact_at(2, &mut [0; 4]).unwrap();
        }
        assert_eq!(source.statistics().cache_resident_bytes, 0);
        assert_eq!(source.statistics().range_requests, 2);
        join.join().unwrap();
        let mut cache = RawCache::new(1024);
        let capacity = cache.capacity();
        cache.insert(0, vec![0; capacity].into_boxed_slice());
        cache.prepare(capacity);
        assert_eq!(cache.payload_bytes, 0);
        assert!(cache.metadata_bytes + capacity <= 1024);
    }
    #[test]
    fn backward_coalescing_is_bounded_and_accounts_wire_and_logical_bytes() {
        let (url, join) = server(vec![head(), range_at(2, 6, "cdef")]);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_range_bytes: 4,
                ..HttpLimits::interactive()
            },
        )
        .unwrap();
        let mut data = [0; 2];
        source.read_exact_at(4, &mut data).unwrap();
        assert_eq!(&data, b"ef");
        assert_eq!(
            (
                source.statistics().logical_bytes,
                source.statistics().response_bytes
            ),
            (2, 4)
        );
        source.read_exact_at(2, &mut data).unwrap();
        assert_eq!(&data, b"cd");
        let stats = source.statistics();
        assert_eq!(
            (
                stats.range_requests,
                stats.requested_bytes,
                stats.response_bytes,
                stats.logical_bytes,
                stats.cache_hits
            ),
            (1, 4, 4, 4, 1)
        );
        assert!(join.join().unwrap()[1].contains("range: bytes=2-5"));
    }
    #[test]
    fn aggregate_wire_budget_rejects_before_get() {
        let (url, join) = server(vec![head()]);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_wire_bytes: 4,
                ..HttpLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            source.read_exact_at(2, &mut [0; 4]),
            Err(Error::Limit(_))
        ));
        assert_eq!(source.statistics().range_requests, 0);
        join.join().unwrap();
        let (url, join) = server(vec![head(), range_at(2, 6, "cdef")]);
        let source = HttpSource::open(
            &url,
            HttpLimits {
                max_wire_bytes: 7,
                ..HttpLimits::default()
            },
        )
        .unwrap();
        source.read_exact_at(2, &mut [0; 4]).unwrap();
        assert!(matches!(
            source.read_exact_at(0, &mut [0; 2]),
            Err(Error::Limit(_))
        ));
        source.read_exact_at(2, &mut [0; 4]).unwrap();
        assert_eq!(source.statistics().range_requests, 1);
        assert_eq!(source.statistics().cache_hits, 1);
        join.join().unwrap();
    }
    #[test]
    fn observed_version_change_invalidates_even_previously_cached_bytes() {
        let (url, join) = server(vec![
            head(),
            range_at(2, 6, "cdef"),
            range_at(0, 2, "ab").replace("\"v1\"", "\"v2\""),
        ]);
        let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
        source.read_exact_at(2, &mut [0; 4]).unwrap();
        assert!(source.read_exact_at(0, &mut [0; 2]).is_err());
        assert!(source.read_exact_at(2, &mut [0; 4]).is_err());
        assert_eq!(source.statistics().range_requests, 2);
        assert_eq!(source.statistics().cache_payload_bytes, 0);
        join.join().unwrap();
    }
    #[test]
    fn redirects_and_ambiguous_pin_headers_are_rejected() {
        let redirect="HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        for discovery in [
            redirect.clone(),
            head().replace("ETag: \"v1\"", "ETag: \"v1\"\r\nETag: \"v2\""),
        ] {
            let (url, join) = server(vec![discovery]);
            assert!(HttpSource::open(&url, HttpLimits::default()).is_err());
            assert_eq!(join.join().unwrap().len(), 1);
        }
        for response in [
            redirect,
            range_at(2, 6, "cdef").replace("ETag: \"v1\"", "ETag: \"v1\"\r\nETag: \"v2\""),
        ] {
            let (url, join) = server(vec![head(), response]);
            let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
            assert!(source.read_exact_at(2, &mut [0; 4]).is_err());
            assert_eq!(join.join().unwrap().len(), 2);
        }
    }
    #[test]
    fn interactive_actual_extent_and_sixteen_kib_shard_share_one_get() {
        use crate::v1::{
            MemoryStore, Reader,
            resources::{ArchiveBuilder, path_from_str},
        };
        let mut memory = MemoryStore::sealed();
        let mut hot = vec![0; 16384];
        let mut padding = vec![0; 131072];
        blake3::Hasher::new()
            .update(b"HTTP hot shard")
            .finalize_xof()
            .fill(&mut hot);
        blake3::Hasher::new()
            .update(b"HTTP trailing payload")
            .finalize_xof()
            .fill(&mut padding);
        let mut builder = ArchiveBuilder::new(&mut memory);
        builder.set_page_limit(8192).unwrap();
        builder
            .add_file(&path_from_str("hot").unwrap(), &hot)
            .unwrap();
        builder
            .add_file(&path_from_str("padding").unwrap(), &padding)
            .unwrap();
        let snapshot = builder.finish().unwrap();
        memory.publish(snapshot).unwrap();
        let bytes = memory.as_bytes();
        let local = Reader::open_at(&bytes).unwrap();
        let root = local.get_at(&bytes, local.snapshot().unwrap()).unwrap();
        let directory = local.get_at(&bytes, root.children[0]).unwrap();
        let extent = directory.children[0];
        let shard = local.get_at(&bytes, extent).unwrap().children[0];
        let control = crate::v1::wire::control_start(128, bytes.len() as u64).unwrap() as usize;
        assert!(extent.address.offset + u64::from(extent.address.length) < control as u64);
        let start = extent.address.offset.saturating_sub(32768) as usize;
        let end = extent.address.offset as usize + extent.address.length as usize;
        let mut responses=vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",bytes.len()).into_bytes()];
        for (start, end) in [
            (0, crate::v1::BOOTSTRAP_SIZE),
            (control, bytes.len()),
            (start, end),
        ] {
            let mut response=format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",end-start,start,end-1,bytes.len()).into_bytes();
            response.extend_from_slice(&bytes[start..end]);
            responses.push(response);
        }
        let (url, join) = server(responses);
        let source = HttpSource::open(&url, HttpLimits::interactive()).unwrap();
        let reader = Reader::open_at(&source).unwrap();
        assert_eq!(source.statistics().range_requests, 2);
        assert!(source.statistics().response_bytes <= 76 * 1024);
        reader.get_at(&source, extent).unwrap();
        let after_extent = source.statistics();
        assert_eq!(after_extent.range_requests, 3);
        let object = reader.get_at(&source, shard).unwrap();
        assert_eq!(object.bytes, hot);
        assert_eq!(source.statistics().range_requests, 3);
        assert_eq!(
            source.statistics().response_bytes,
            after_extent.response_bytes
        );
        assert_eq!(join.join().unwrap().len(), 4);
    }

    /// Records the reads that reach the source, and can fail the next one.
    struct Recorded {
        data: Vec<u8>,
        reads: std::cell::RefCell<Vec<(u64, usize)>>,
        fail: std::cell::Cell<bool>,
    }
    impl ReadAt for Recorded {
        fn len(&self) -> Result<u64> {
            Ok(self.data.len() as u64)
        }
        fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
            if self.fail.take() {
                return Err(std::io::Error::other("interrupted").into());
            }
            self.reads.borrow_mut().push((offset, bytes.len()));
            self.data.read_exact_at(offset, bytes)
        }
    }
    fn ahead(length: usize, largest: usize) -> ReadAhead<Recorded> {
        let data = (0..length).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8);
        ReadAhead::new(
            Recorded {
                data: data.collect(),
                reads: Default::default(),
                fail: Default::default(),
            },
            largest,
        )
        .unwrap()
    }
    #[test]
    fn sequential_reads_need_few_requests_despite_index_pages_in_between() {
        let part = 100_000;
        let source = ahead(20 << 20, 4 << 20);
        let mut bytes = vec![0; part];
        for (index, offset) in (0..(20 << 20) - part).step_by(part).enumerate() {
            source.read_exact_at(offset as u64, &mut bytes).unwrap();
            assert!(bytes == source.source.data[offset..offset + part]);
            if index % 16 == 0 {
                source.read_exact_at(19 << 20, &mut [0; 700]).unwrap();
            }
        }
        let reads = source.source.reads.borrow();
        let large = reads.iter().filter(|read| read.1 > 700).count();
        assert!(large <= 12, "{large} for 209 parts");
        // Nothing but the window's growth is read twice.
        let total: usize = reads.iter().map(|read| read.1).sum();
        assert!(total <= 21 << 20, "{total}");
    }
    #[test]
    fn scattered_reads_pass_through_and_the_window_keeps_its_bound() {
        let source = ahead(8 << 20, 256 << 10);
        let mut random = 7usize;
        for _ in 0..2000 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let size = (random >> 24) % 9000;
            let offset = (random >> 34) % ((8 << 20) - size);
            let mut bytes = vec![0; size];
            source.read_exact_at(offset as u64, &mut bytes).unwrap();
            assert!(bytes == source.source.data[offset..offset + size]);
        }
        let reads = source.source.reads.borrow();
        assert!(reads.iter().all(|read| read.1 <= 256 << 10));
    }
    #[test]
    fn read_ahead_stops_at_the_end_and_recovers_from_failures() {
        let source = ahead(300_000, 1 << 20);
        let mut bytes = [0; 1000];
        source.read_exact_at(0, &mut bytes).unwrap();
        source.source.fail.set(true);
        assert!(source.read_exact_at(1000, &mut bytes).is_err());
        for offset in (1000..300_000).step_by(1000) {
            source.read_exact_at(offset, &mut bytes).unwrap();
            assert!(bytes == source.source.data[offset as usize..][..1000]);
        }
        assert!(source.read_exact_at(299_500, &mut bytes).is_err());
        assert!(source.read_exact_at(300_000, &mut [0]).is_err());
        assert!(source.read_exact_at(u64::MAX, &mut [0]).is_err());
        source.read_exact_at(300_000, &mut []).unwrap();
    }
    #[test]
    fn rejects_embedded_url_credentials_and_propagates_read_ahead_invalidation() {
        assert!(matches!(
            HttpSource::open("http://user:pass@127.0.0.1:9/a.sac", HttpLimits::default()),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            HttpSource::open("https://user@example.com/a.sac", HttpLimits::default()),
            Err(Error::Unsupported(_))
        ));
        // Populate ReadAhead window, then invalidate the underlying source.
        struct Toggle {
            data: Vec<u8>,
            invalid: std::cell::Cell<bool>,
        }
        impl ReadAt for Toggle {
            fn len(&self) -> Result<u64> {
                if self.invalid.get() {
                    return Err(corrupt("invalidated"));
                }
                Ok(self.data.len() as u64)
            }
            fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
                self.len()?;
                self.data.read_exact_at(offset, bytes)
            }
        }
        let ra = ReadAhead::new(
            Toggle {
                data: vec![0x5a; 200_000],
                invalid: std::cell::Cell::new(false),
            },
            1 << 20,
        )
        .unwrap();
        let mut buf = [0u8; 1024];
        ra.read_exact_at(0, &mut buf).unwrap();
        ra.read_exact_at(1024, &mut buf).unwrap(); // triggers read-ahead window fill
        ra.source().invalid.set(true);
        assert!(ra.len().is_err());
        // Must fail even for offsets inside the previously populated window.
        assert!(ra.read_exact_at(2048, &mut buf).is_err());
    }
    #[test]
    fn concurrent_cache_misses_never_exceed_cache_budget() {
        use std::io::Write as _;
        let payload = std::sync::Arc::new(
            (0..(512 * 1024))
                .map(|i| ((i * 37 + 11) & 0xff) as u8)
                .collect::<Vec<u8>>(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let data_bg = payload.clone();
        let server_join = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let data = data_bg.clone();
                workers.push(std::thread::spawn(move || {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") && stream.read_exact(&mut b).is_ok() {
                        req.push(b[0]);
                    }
                    let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                    if text.starts_with("head ") {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                    } else if let Some(r) = text.lines().find_map(|l| l.strip_prefix("range: bytes="))
                        && let Some((s, e)) = r.split_once('-')
                        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                    {
                        // Small pause ensures all 8 range GETs genuinely overlap in flight.
                        std::thread::sleep(Duration::from_millis(15));
                        let _ = write!(
                            stream,
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            end - start + 1,
                            data.len()
                        );
                        let _ = stream.write_all(&data[start..=end]);
                    }
                }));
            }
            for w in workers {
                let _ = w.join();
            }
        });
        let url = format!("http://{addr}/archive.sac");
        let budget = 96 * 1024;
        let source = std::sync::Arc::new(
            HttpSource::open(
                &url,
                HttpLimits {
                    max_cache_bytes: budget,
                    read_ahead_bytes: 0,
                    ..HttpLimits::default()
                },
            )
            .unwrap(),
        );
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            for t in 0..8usize {
                let source = &source;
                let barrier = &barrier;
                let payload = &payload;
                scope.spawn(move || {
                    barrier.wait();
                    let offset = t * 64 * 1024;
                    let mut buf = vec![0u8; 64 * 1024];
                    source.read_exact_at(offset as u64, &mut buf).unwrap();
                    assert_eq!(buf, &payload[offset..offset + 64 * 1024]);
                    let cache = source.cache.lock().unwrap();
                    assert!(
                        cache.payload_bytes + cache.in_flight_bytes + cache.metadata_bytes
                            <= budget
                    );
                });
            }
        });
        stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(addr);
        server_join.join().unwrap();
        let stats = source.statistics();
        assert!(stats.cache_resident_bytes <= budget);
        assert_eq!(source.cache.lock().unwrap().in_flight_bytes, 0);
    }
}
