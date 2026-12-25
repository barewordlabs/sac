//! The HTTP service in front of a filesystem registry.
//!
//! A slow or stalled client never holds a worker or a transfer slot. Response
//! bodies take a slot only while one piece is read from disk, uploads go
//! straight to a staging file, and connections that stop moving are closed.
use crate::{
    Error, MAX_BLOB_BYTES, MAX_LAYOUT_BYTES, MAX_RECORD_BYTES, Query, Reference, Registry, Release,
    Result,
    http::{PUBLICATION_MEDIA, Publication, valid_token},
    layout::Blob,
    metrics::Metrics,
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{MatchedPath, Path as Route, Query as Parameters, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http_body_util::BodyExt as _;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::GracefulShutdown,
    service::TowerToHyperService,
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    future::Future,
    io::{self, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq as _;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task,
    time::{Sleep, sleep, timeout},
};
use zeroize::Zeroizing;

const MAX_PUBLICATION_BYTES: u64 = MAX_LAYOUT_BYTES + MAX_RECORD_BYTES + 64;
/// Disk reads that run at the same time.
const READS: usize = 32;
/// Headroom above one maximum-sized archive for concurrent blob uploads in
/// staging. Bounds total disk usage across all simultaneous uploads without
/// head-of-line blocking stalled small requests.
const STAGING_HEADROOM_BYTES: u64 = 512 << 20;
/// Archives that are validated at the same time. Validation is CPU bound.
const ADMISSIONS: usize = 4;
/// Publications that are currently running or waiting for an admission slot.
const MAX_JOBS: usize = 64;
/// Completed publication outcomes cached briefly for clients returning after 202.
const MAX_COMPLETED_JOBS: usize = 256;
const PIECE: usize = 256 << 10;
const BODY_IDLE: Duration = Duration::from_secs(30);
/// Hard cap on total request body receive duration.
const BODY_TOTAL: Duration = Duration::from_secs(600);
/// Minimum average upload rate enforced after `BODY_IDLE` to stop slow-body trickling.
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 16 * 1024;
/// Answer before common proxy timeouts, then let the client ask again.
const PUBLICATION_WAIT: Duration = Duration::from_secs(20);
const COMPLETED_JOB_LIFETIME: Duration = Duration::from_secs(60);

/// Who may use the service. Without any token and without `public_read`, the
/// service is open and answers only requests that name a loopback host.
#[derive(Clone, Default)]
pub struct Access {
    /// Permits reading and writing.
    pub token: Option<String>,
    /// Permits reading.
    pub read_token: Option<String>,
    /// Permits anonymous reading.
    pub public_read: bool,
}

struct SecretAccess {
    token: Option<Zeroizing<String>>,
    read_token: Option<Zeroizing<String>>,
    public_read: bool,
}

impl From<Access> for SecretAccess {
    fn from(access: Access) -> Self {
        Self {
            token: access.token.map(Zeroizing::new),
            read_token: access.read_token.map(Zeroizing::new),
            public_read: access.public_read,
        }
    }
}

impl SecretAccess {
    fn is_open(&self) -> bool {
        self.token.is_none() && self.read_token.is_none() && !self.public_read
    }
}

impl Access {
    fn validate(&self) -> Result<()> {
        for token in [&self.token, &self.read_token].into_iter().flatten() {
            valid_token(token)?;
        }
        if self.token.is_some() && self.token == self.read_token {
            return Err(Error::Invalid(
                "the read token must differ from the write token".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Jobs {
    in_flight: HashMap<String, watch::Receiver<Option<Outcome>>>,
    completed: HashMap<String, (Outcome, Instant)>,
}

impl Jobs {
    fn prune_completed(&mut self, now: Instant) {
        self.completed
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < COMPLETED_JOB_LIFETIME);
    }

    fn record_completed(&mut self, key: String, outcome: Outcome) {
        let now = Instant::now();
        self.prune_completed(now);
        while self.completed.len() >= MAX_COMPLETED_JOBS {
            let Some(oldest) = self
                .completed
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.completed.remove(&oldest);
        }
        self.completed.insert(key, (outcome, now));
    }
}

struct Shared {
    registry: Registry,
    writable: bool,
    access: SecretAccess,
    reads: Semaphore,
    staged_bytes: Arc<AtomicU64>,
    max_staged_bytes: u64,
    admissions: Arc<Semaphore>,
    jobs: Mutex<Jobs>,
    publication_wait: Duration,
    metrics: Arc<Metrics>,
}

struct StagingQuota {
    counter: Arc<AtomicU64>,
    limit: u64,
    reserved: u64,
}

impl StagingQuota {
    fn new(server: &Shared) -> Self {
        Self {
            counter: server.staged_bytes.clone(),
            limit: server.max_staged_bytes,
            reserved: 0,
        }
    }

    fn reserve(&mut self, bytes: u64) -> HttpResult<()> {
        if bytes == 0 {
            return Ok(());
        }
        let mut current = self.counter.load(Ordering::Acquire);
        loop {
            let Some(next) = current
                .checked_add(bytes)
                .filter(|next| *next <= self.limit)
            else {
                return Err(Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "busy",
                    "too many upload bytes are in progress",
                ));
            };
            match self.counter.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        self.reserved += bytes;
        Ok(())
    }
}

impl Drop for StagingQuota {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.counter.fetch_sub(self.reserved, Ordering::Release);
        }
    }
}

type Server = Arc<Shared>;
type Outcome = Arc<std::result::Result<Release, Failure>>;

/// Build the service. Writes also need `writable` and a writable registry.
pub fn router(registry: Registry, writable: bool, access: Access) -> Result<Router> {
    build(registry, writable, access, PUBLICATION_WAIT)
}

fn build(
    registry: Registry,
    writable: bool,
    access: Access,
    publication_wait: Duration,
) -> Result<Router> {
    access.validate()?;
    if writable && !registry.writable() {
        return Err(Error::Invalid("the registry is open for reading".into()));
    }
    let max_staged_bytes = registry.maximum().saturating_add(STAGING_HEADROOM_BYTES);
    let metrics = Arc::new(Metrics::default());
    Ok(Router::new()
        .route("/v1/releases", get(list))
        .route(
            "/v1/releases/{namespace}/{name}/{version}",
            get(resolve).put(publish),
        )
        .route("/v1/blobs/missing", post(missing_blobs))
        .route("/v1/blobs/{digest}", get(get_blob).put(put_blob))
        .route("/v1/layouts/{digest}", get(layout))
        .route("/v1/archives/{digest}", get(archive))
        .route("/healthz", get(health))
        .route("/metrics", get(render_metrics))
        .fallback(async || Failure::new(StatusCode::NOT_FOUND, "not_found", "no such route"))
        .with_state(Arc::new(Shared {
            registry,
            writable,
            access: SecretAccess::from(access),
            reads: Semaphore::new(READS),
            staged_bytes: Arc::new(AtomicU64::new(0)),
            max_staged_bytes,
            admissions: Arc::new(Semaphore::new(ADMISSIONS)),
            jobs: Mutex::new(Jobs::default()),
            publication_wait,
            metrics: metrics.clone(),
        }))
        .layer(middleware::from_fn_with_state(metrics, count)))
}

async fn count(State(metrics): State<Arc<Metrics>>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let _active = metrics.begin();
    let method = request.method().clone();
    let route = request.extensions().get::<MatchedPath>().cloned();
    let response = next.run(request).await;
    let route = route.as_ref().map_or("other", MatchedPath::as_str);
    metrics.record(route, &method, response.status(), started.elapsed());
    response
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Action {
    Read,
    Write,
    /// See how the service is used. Public reading does not include this.
    Observe,
}

fn bearer(headers: &HeaderMap) -> Option<&[u8]> {
    let value = headers.get(header::AUTHORIZATION)?.as_bytes();
    let (scheme, token) = value.split_at_checked(7)?;
    scheme
        .eq_ignore_ascii_case(b"bearer ")
        .then_some(token.trim_ascii())
}

fn loopback_host(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST) else {
        return false;
    };
    let Some(host) = host
        .to_str()
        .ok()
        .and_then(|host| format!("http://{host}/").parse::<Uri>().ok())
        .and_then(|uri| uri.host().map(str::to_ascii_lowercase))
    else {
        return false;
    };
    host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

impl Shared {
    fn authorize(&self, headers: &HeaderMap, action: Action) -> HttpResult<()> {
        let denied = |message| Err(Failure::new(StatusCode::FORBIDDEN, "denied", message));
        let supplied = bearer(headers);
        let holds = |token: &Option<Zeroizing<String>>| {
            token.as_ref().is_some_and(|token| {
                supplied.is_some_and(|given| bool::from(token.as_bytes().ct_eq(given)))
            })
        };
        if self.access.is_open() {
            // A web page can point a name it controls at this address. Its
            // requests still carry that name.
            if !loopback_host(headers) {
                return denied(
                    "a service without tokens answers only loopback hosts; set a token or --public-read",
                );
            }
        } else if !holds(&self.access.token) {
            let reader = holds(&self.access.read_token);
            if action == Action::Write && reader {
                return denied("this token permits reading only");
            }
            let permitted = match action {
                Action::Read => reader || self.access.public_read,
                Action::Observe => reader,
                Action::Write => false,
            };
            if !permitted {
                return Err(Failure::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "a valid bearer token is required",
                ));
            }
        }
        if action == Action::Write && !self.writable {
            return denied("this service is read-only");
        }
        Ok(())
    }

    /// Run blocking work that reads the store.
    async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Registry) -> Result<T> + Send + 'static,
    ) -> HttpResult<T> {
        let _permit = self.reads.acquire().await.map_err(Failure::internal)?;
        let registry = self.registry.clone();
        blocking(move || work(&registry)).await
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> HttpResult<T> {
    Ok(task::spawn_blocking(work)
        .await
        .map_err(Failure::internal)??)
}

type HttpResult<T> = std::result::Result<T, Failure>;

#[derive(Clone, Debug)]
struct Failure {
    status: StatusCode,
    code: &'static str,
    message: String,
    missing: Option<usize>,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            missing: None,
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid", message)
    }

    /// Internal details go to the operator's log, not to the client.
    fn internal(error: impl std::fmt::Display) -> Self {
        eprintln!("sac-registry: internal error: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal registry error",
        )
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let (status, code, message) = match error {
            Error::NotFound(name) => (StatusCode::NOT_FOUND, "not_found", name),
            Error::Deleted(name) => (StatusCode::GONE, "deleted", name),
            Error::Conflict(name) => (StatusCode::CONFLICT, "conflict", name),
            Error::Untrusted(what) => (StatusCode::FORBIDDEN, "untrusted", what),
            Error::Limit(what) => (StatusCode::PAYLOAD_TOO_LARGE, "limit", what.into()),
            Error::Sac(sac::Error::Limit(what)) => {
                (StatusCode::PAYLOAD_TOO_LARGE, "limit", what.into())
            }
            Error::Invalid(what) => (StatusCode::BAD_REQUEST, "invalid", what),
            Error::Integrity(what) => (StatusCode::BAD_REQUEST, "integrity", what.into()),
            Error::Missing(count) => {
                return Self {
                    missing: Some(count),
                    ..Self::new(
                        StatusCode::CONFLICT,
                        "missing_blobs",
                        "send the missing blobs, then publish again",
                    )
                };
            }
            Error::Sac(sac::Error::Io(error)) => return Self::internal(error),
            Error::Sac(error) => (StatusCode::BAD_REQUEST, "integrity", error.to_string()),
            error => return Self::internal(error),
        };
        Self::new(status, code, message)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut error = serde_json::json!({"code": self.code, "message": self.message});
        if let Some(count) = self.missing {
            error["missing"] = count.into();
        }
        let body = serde_json::json!({"error": error}).to_string();
        let mut response = (
            self.status,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
        let headers = response.headers_mut();
        match self.status {
            StatusCode::UNAUTHORIZED => {
                headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            }
            _ => (),
        }
        response
    }
}

fn json(value: &impl serde::Serialize, status: StatusCode) -> HttpResult<Response> {
    let bytes = serde_json::to_vec(value).map_err(Failure::internal)?;
    Ok((status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn health(State(server): State<Server>) -> HttpResult<Response> {
    let unavailable = |_| {
        Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "the registry directory cannot be read",
        )
    };
    let path = server.registry.directory("releases");
    task::spawn_blocking(move || std::fs::read_dir(path).map(|_| ()))
        .await
        .map_err(Failure::internal)?
        .map_err(unavailable)?;
    json(&serde_json::json!({"status": "ok"}), StatusCode::OK)
}

async fn render_metrics(
    State(server): State<Server>,
    headers: HeaderMap,
) -> HttpResult<impl IntoResponse> {
    server.authorize(&headers, Action::Observe)?;
    let media = "text/plain; version=0.0.4; charset=utf-8";
    Ok(([(header::CONTENT_TYPE, media)], server.metrics.render()))
}

async fn list(
    State(server): State<Server>,
    headers: HeaderMap,
    query: std::result::Result<Parameters<Query>, axum::extract::rejection::QueryRejection>,
) -> HttpResult<Response> {
    server.authorize(&headers, Action::Read)?;
    let Parameters(query) = query.map_err(|error| Failure::invalid(error.body_text()))?;
    let page = server.read(move |registry| registry.list(&query)).await?;
    json(&page, StatusCode::OK)
}

type Coordinate = Route<(String, String, String)>;

async fn resolve(
    State(server): State<Server>,
    Route((namespace, name, version)): Coordinate,
    headers: HeaderMap,
) -> HttpResult<Response> {
    server.authorize(&headers, Action::Read)?;
    let reference = Reference::new(&namespace, &name, &version)?;
    let release = server
        .read(move |registry| registry.resolve(&reference))
        .await?;
    json(&release, StatusCode::OK)
}

fn declared_length(headers: &HeaderMap, maximum: u64) -> HttpResult<()> {
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    if length.is_some_and(|length| length > maximum) {
        return Err(Error::Limit("request body size").into());
    }
    Ok(())
}

async fn next_piece(body: &mut Body, wait: Duration) -> HttpResult<Option<Bytes>> {
    if wait.is_zero() {
        return Err(Failure::new(
            StatusCode::REQUEST_TIMEOUT,
            "timeout",
            "the request body took too long",
        ));
    }
    loop {
        let frame = timeout(wait, body.frame()).await.map_err(|_| {
            Failure::new(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                "the request body stalled",
            )
        })?;
        match frame {
            None => return Ok(None),
            Some(Err(_)) => return Err(Failure::invalid("the request body ended early")),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    return Ok(Some(data));
                }
            }
        }
    }
}

/// Refuse an upload so that its client can read why. Closing a connection
/// with unread input would reset it and lose the response, so a bounded part
/// of the body is read and dropped first.
async fn refuse<T>(mut body: Body, failure: Failure) -> HttpResult<T> {
    let drain = async {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut remaining = 2 * MAX_BLOB_BYTES;
        while let Some(wait) = deadline.checked_duration_since(Instant::now())
            && !wait.is_zero()
            && let Ok(Some(piece)) = next_piece(&mut body, wait).await
        {
            remaining = remaining.saturating_sub(piece.len() as u64);
            if remaining == 0 {
                break;
            }
        }
    };
    let _ = timeout(Duration::from_secs(10), drain).await;
    Err(failure)
}

async fn collect(mut body: Body, maximum: u64) -> HttpResult<Vec<u8>> {
    let deadline = Instant::now() + BODY_IDLE;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(piece) = next_piece(&mut body, remaining).await? else {
            return Ok(bytes);
        };
        if (bytes.len() + piece.len()) as u64 > maximum {
            return Err(Error::Limit("request body size").into());
        }
        bytes.extend_from_slice(&piece);
    }
}

/// Write a request body to a file and return its length and SHA-256.
async fn receive(
    mut body: Body,
    file: File,
    maximum: u64,
    quota: &mut StagingQuota,
) -> HttpResult<(u64, String)> {
    let started = Instant::now();
    let hard_deadline = started + BODY_TOTAL;
    let mut state = (file, Sha256::new());
    let mut buffer = Vec::with_capacity(PIECE);
    let mut length = 0u64;
    loop {
        let wait = BODY_IDLE.min(hard_deadline.saturating_duration_since(Instant::now()));
        let piece = next_piece(&mut body, wait).await?;
        let done = piece.is_none();
        if let Some(piece) = piece {
            let chunk_len = piece.len() as u64;
            length += chunk_len;
            if length > maximum {
                return Err(Error::Limit("request body size").into());
            }
            quota.reserve(chunk_len)?;
            let elapsed = started.elapsed();
            if elapsed > BODY_TOTAL
                || (elapsed > BODY_IDLE
                    && length < elapsed.as_secs().saturating_mul(MIN_UPLOAD_BYTES_PER_SEC))
            {
                return Err(Failure::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "timeout",
                    "the request body took too long",
                ));
            }
            buffer.extend_from_slice(&piece);
        }
        if done || buffer.len() >= PIECE {
            (state, buffer) = blocking(move || {
                let (mut file, mut digest) = state;
                file.write_all(&buffer)?;
                digest.update(&buffer);
                buffer.clear();
                Ok(((file, digest), buffer))
            })
            .await?;
        }
        if done {
            return Ok((length, hex::encode(state.1.finalize())));
        }
    }
}

async fn missing_blobs(
    State(server): State<Server>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<Response> {
    let permitted = server
        .authorize(&headers, Action::Write)
        .and_then(|()| declared_length(&headers, MAX_LAYOUT_BYTES));
    if let Err(failure) = permitted {
        return refuse(body, failure).await;
    }
    let body = collect(body, MAX_LAYOUT_BYTES).await?;
    let wanted: Vec<Blob> =
        serde_json::from_slice(&body).map_err(|error| Failure::invalid(error.to_string()))?;
    let missing = server
        .read(move |registry| registry.missing_blobs(wanted))
        .await?;
    json(&missing, StatusCode::OK)
}

/// How an archive is stored, for a client that wants only some of its blobs.
async fn layout(
    State(server): State<Server>,
    Route(digest): Route<String>,
    headers: HeaderMap,
) -> HttpResult<Response> {
    server.authorize(&headers, Action::Read)?;
    crate::check_digest(&digest)?;
    let plan = server.read(move |registry| registry.plan(&digest)).await?;
    json(&plan.layout, StatusCode::OK)
}

async fn get_blob(
    State(server): State<Server>,
    Route(digest): Route<String>,
    headers: HeaderMap,
) -> HttpResult<Response> {
    server.authorize(&headers, Action::Read)?;
    crate::check_digest(&digest)?;
    let data = server
        .read(move |registry| registry.stored_blob(&digest))
        .await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

async fn put_blob(
    State(server): State<Server>,
    Route(digest): Route<String>,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<StatusCode> {
    let permitted = server
        .authorize(&headers, Action::Write)
        .and_then(|()| Ok(crate::check_digest(&digest)?))
        .and_then(|()| declared_length(&headers, MAX_BLOB_BYTES));
    if let Err(failure) = permitted {
        return refuse(body, failure).await;
    }
    let mut quota = StagingQuota::new(&server);
    let registry = server.registry.clone();
    let staged = blocking(move || registry.stage(&registry.share()?)).await?;
    let file = staged.file.reopen().map_err(Failure::internal)?;
    let (bytes, received) = receive(body, file, MAX_BLOB_BYTES, &mut quota).await?;
    if bytes == 0 || received != digest {
        return Err(Error::Integrity("received blob digest").into());
    }
    server
        .read(move |registry| {
            let blob = Blob {
                sha256: digest,
                bytes,
            };
            registry.install_staged(&blob, staged)
        })
        .await?;
    Ok(StatusCode::CREATED)
}

/// Everything that a publication's request line and headers decide.
struct Intent {
    reference: Reference,
    /// The body is a layout, whose blobs were sent before.
    layout: bool,
    profile: Option<String>,
}

fn intent(
    server: &Server,
    (namespace, name, version): &(String, String, String),
    headers: &HeaderMap,
) -> HttpResult<Intent> {
    server.authorize(headers, Action::Write)?;
    if headers
        .get(header::IF_NONE_MATCH)
        .is_none_or(|value| value != "*")
    {
        return Err(Failure::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "releases are immutable; send If-None-Match: *",
        ));
    }
    let layout = headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|media| media == PUBLICATION_MEDIA);
    let maximum = if layout {
        MAX_PUBLICATION_BYTES
    } else {
        server.registry.maximum()
    };
    declared_length(headers, maximum)?;
    Ok(Intent {
        reference: Reference::new(namespace, name, version)?,
        layout,
        profile: headers
            .get("sac-profile")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| Failure::invalid("Sac-Profile must be ASCII"))?,
    })
}

async fn publish(
    State(server): State<Server>,
    Route(coordinate): Coordinate,
    headers: HeaderMap,
    body: Body,
) -> HttpResult<Response> {
    let Intent {
        reference,
        layout,
        profile,
    } = match intent(&server, &coordinate, &headers) {
        Ok(intent) => intent,
        Err(failure) => return refuse(body, failure).await,
    };
    if layout {
        let body = collect(body, MAX_PUBLICATION_BYTES).await?;
        return publish_layout(server, reference, body).await;
    }
    let mut quota = StagingQuota::new(&server);
    let registry = server.registry.clone();
    let staged = blocking(move || registry.stage(&registry.share()?)).await?;
    let file = staged.file.reopen().map_err(Failure::internal)?;
    receive(body, file, server.registry.maximum(), &mut quota).await?;
    let _permit = server
        .admissions
        .acquire()
        .await
        .map_err(Failure::internal)?;
    let registry = server.registry.clone();
    let release = blocking(move || {
        registry.publish_staged(
            &reference,
            profile.as_deref(),
            staged,
            None,
            crate::store::Author::Keys(&[]),
        )
    })
    .await?;
    json(&release, StatusCode::CREATED)
}

/// Validate a publication outside the request. A client that gets 202 sends
/// the same request again and receives the outcome of the same work.
async fn publish_layout(
    server: Server,
    reference: Reference,
    body: Vec<u8>,
) -> HttpResult<Response> {
    let key = format!("{reference} {}", crate::sha256(&body));
    let mut job = {
        let mut jobs = server
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.prune_completed(Instant::now());
        if let Some((outcome, _)) = jobs.completed.remove(&key) {
            return match outcome.as_ref() {
                Ok(release) => json(release, StatusCode::CREATED),
                Err(failure) => Err(failure.clone()),
            };
        }
        match jobs.in_flight.get(&key) {
            Some(job) => job.clone(),
            None if jobs.in_flight.len() >= MAX_JOBS => {
                return Err(Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "busy",
                    "too many publications are in progress",
                ));
            }
            None => {
                let publication: Publication = serde_json::from_slice(&body)
                    .map_err(|error| Failure::invalid(error.to_string()))?;
                let (sender, receiver) = watch::channel(None);
                jobs.in_flight.insert(key.clone(), receiver.clone());
                tokio::spawn(run_publication(
                    server.clone(),
                    reference,
                    publication,
                    key.clone(),
                    sender,
                ));
                receiver
            }
        }
    };
    let outcome = match timeout(server.publication_wait, job.wait_for(Option::is_some)).await {
        Ok(outcome) => outcome.map_err(Failure::internal)?.clone(),
        Err(_) => {
            let mut response = json(
                &serde_json::json!({"status": "processing"}),
                StatusCode::ACCEPTED,
            )?;
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return Ok(response);
        }
    };
    server
        .jobs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .completed
        .remove(&key);
    match outcome.as_deref() {
        Some(Ok(release)) => json(release, StatusCode::CREATED),
        Some(Err(failure)) => Err(failure.clone()),
        None => Err(Failure::internal("a publication ended without an outcome")),
    }
}

async fn run_publication(
    server: Server,
    reference: Reference,
    publication: Publication,
    key: String,
    sender: watch::Sender<Option<Outcome>>,
) {
    let permit = server.admissions.clone().acquire_owned().await;
    let registry = server.registry.clone();
    let outcome = Arc::new(
        blocking(move || {
            let _permit = permit;
            registry.receive(&reference, &publication.release, publication.layout, |_| {
                Err(Error::Missing(1))
            })
        })
        .await,
    );
    {
        let mut jobs = server
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        jobs.in_flight.remove(&key);
        jobs.record_completed(key, outcome.clone());
    }
    let _ = sender.send(Some(outcome));
}

/// Whether an entity-tag list names this strong tag. `weak` permits the
/// comparison that `If-None-Match` uses.
fn names_etag(value: &HeaderValue, etag: &str, weak: bool) -> bool {
    value.to_str().is_ok_and(|value| {
        value.split(',').map(str::trim).any(|item| {
            let item = if weak {
                item.strip_prefix("W/").unwrap_or(item)
            } else {
                item
            };
            item == "*" || item == etag
        })
    })
}

async fn archive(
    State(server): State<Server>,
    Route(digest): Route<String>,
    method: Method,
    headers: HeaderMap,
) -> HttpResult<Response> {
    server.authorize(&headers, Action::Read)?;
    crate::check_digest(&digest)?;
    let mut source = server
        .read(move |registry| registry.archive(&digest))
        .await?;
    let size = source.artifact().bytes;
    let etag = format!("\"sha256:{}\"", source.artifact().sha256);
    if let Some(value) = headers.get(header::IF_MATCH)
        && !names_etag(value, &etag, false)
    {
        return Err(Failure::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "the archive has a different entity tag",
        ));
    }
    if let Some(value) = headers.get(header::IF_NONE_MATCH)
        && names_etag(value, &etag, true)
    {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
    }
    let mut response = Response::builder()
        .header(header::ETAG, etag.as_str())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "private, no-transform")
        .header(header::CONTENT_TYPE, "application/octet-stream");
    let range = headers
        .get(header::RANGE)
        .filter(|_| method == Method::GET)
        .filter(|_| {
            headers
                .get(header::IF_RANGE)
                .is_none_or(|value| value.as_bytes() == etag.as_bytes())
        });
    let (start, end) = match range {
        None => (0, size),
        Some(range) => {
            let Some((start, end)) = range
                .to_str()
                .ok()
                .and_then(|range| parse_range(range, size))
            else {
                let mut response = Failure::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range",
                    "request one satisfiable byte range",
                )
                .into_response();
                response.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{size}")).map_err(Failure::internal)?,
                );
                return Ok(response);
            };
            response = response.status(StatusCode::PARTIAL_CONTENT).header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{}/{size}", end - 1),
            );
            (start, end)
        }
    };
    let length = end - start;
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        source.seek(SeekFrom::Start(start)).map_err(Error::from)?;
        let pieces = futures_util::stream::try_unfold(
            (server, source, length),
            |(server, mut source, remaining)| async move {
                if remaining == 0 {
                    return Ok(None);
                }
                // An error here ends the response before its declared length,
                // which every client treats as a failed transfer.
                let (source, piece) = server
                    .read(move |_| {
                        let mut piece = vec![0; remaining.min(PIECE as u64) as usize];
                        source.read_exact(&mut piece)?;
                        Ok((source, piece))
                    })
                    .await
                    .map_err(|failure| io::Error::other(failure.message))?;
                let remaining = remaining - piece.len() as u64;
                Ok::<_, io::Error>(Some((Bytes::from(piece), (server, source, remaining))))
            },
        );
        Body::from_stream(pieces)
    };
    response
        .header(header::CONTENT_LENGTH, length)
        .body(body)
        .map_err(Failure::internal)
}

fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    if start.is_empty() {
        let suffix = decimal(end)?.min(size);
        return (suffix > 0).then_some((size - suffix, size));
    }
    let start = decimal(start)?;
    let end = if end.is_empty() {
        size
    } else {
        decimal(end)?.saturating_add(1).min(size)
    };
    (start < end).then_some((start, end))
}

fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Write one JSON line per request to standard error. Lines hold the method,
/// path, status and time to the response headers, never tokens or queries.
pub fn with_request_log(app: Router) -> Router {
    app.layer(middleware::from_fn(
        async |request: Request, next: Next| -> Response {
            let started = Instant::now();
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            let response = next.run(request).await;
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.as_secs());
            let line = serde_json::json!({
                "time": time,
                "method": method.as_str(),
                "path": path,
                "status": response.status().as_u16(),
                "milliseconds": started.elapsed().as_millis() as u64,
            });
            let _ = writeln!(io::stderr().lock(), "{line}");
            response
        },
    ))
}

/// Connection limits for `serve`.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Connections that are open at the same time. Others wait.
    pub max_connections: usize,
    /// Time to receive a request's headers, and to keep an idle connection.
    pub header_timeout: Duration,
    /// Time that a client may leave a response unread.
    pub write_timeout: Duration,
    /// Time for active requests to finish after a shutdown request.
    pub drain: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            header_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(60),
            drain: Duration::from_secs(30),
        }
    }
}

/// Serve until `shutdown` completes, then finish the active requests.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    options: Options,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let connections = Arc::new(Semaphore::new(options.max_connections));
    let graceful = GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (permit, stream) = tokio::select! {
            () = &mut shutdown => break,
            accepted = async {
                let permit = connections.clone().acquire_owned().await;
                (permit, listener.accept().await)
            } => accepted,
        };
        let stream = match stream {
            Ok((stream, _)) => stream,
            Err(error) => {
                // Descriptor exhaustion and aborted connections pass with time.
                eprintln!("sac-registry: accept: {error}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(options.header_timeout)
            .serve_connection(
                TokioIo::new(Connection {
                    stream,
                    limit: options.write_timeout,
                    stalled: None,
                }),
                TowerToHyperService::new(app.clone()),
            );
        let connection = graceful.watch(connection);
        tokio::spawn(async move {
            let _permit = permit;
            // Broken connections are routine and carry no server error.
            let _ = connection.await;
        });
    }
    drop(listener);
    if timeout(options.drain, graceful.shutdown()).await.is_err() {
        eprintln!("sac-registry: closed connections that did not finish in time");
    }
    Ok(())
}

/// A TCP stream that fails when its peer stops reading for too long.
struct Connection {
    stream: TcpStream,
    limit: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl Connection {
    fn watch(
        &mut self,
        context: &mut Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let limit = self.limit;
        let timer = self.stalled.get_or_insert_with(|| Box::pin(sleep(limit)));
        match timer.as_mut().poll(context) {
            Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.watch(context, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(context, slices);
        self.watch(context, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Parse one header value in every way that requests need.
#[cfg(fuzzing)]
pub(crate) fn fuzz_headers(text: &str) {
    for size in [0, 1, 10, u64::MAX] {
        if let Some((start, end)) = parse_range(text, size) {
            assert!(start < end && end <= size);
        }
    }
    let Ok(value) = HeaderValue::from_str(text) else {
        return;
    };
    let etag = "\"sha256:ab\"";
    // Weak comparison accepts everything that strong comparison does.
    assert!(!names_etag(&value, etag, false) || names_etag(&value, etag, true));
    let headers = HeaderMap::from_iter([
        (header::HOST, value.clone()),
        (header::AUTHORIZATION, value),
    ]);
    let _ = (loopback_host(&headers), bearer(&headers));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Backend as _;

    /// With no waiting time, every unfinished publication answers 202 first.
    #[test]
    fn a_client_collects_the_outcome_of_a_long_publication() {
        let root = tempfile::TempDir::new().unwrap();
        let registry = Registry::create(root.path().join("registry"), 1 << 30).unwrap();
        let app = build(registry.clone(), true, Access::default(), Duration::ZERO).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(serve(
            listener,
            app,
            Options::default(),
            std::future::pending(),
        ));
        let client = crate::http::Client::new(&url, None).unwrap();
        let good = root.path().join("good.sac");
        std::fs::write(&good, crate::fixture::Archive::default().build()).unwrap();
        let reference = Reference::new("team", "sample", "1").unwrap();
        let release = client.publish_file(&reference, None, &good, &[]).unwrap();
        assert_eq!(registry.resolve(&reference).unwrap(), release);
        // A rejected archive reports its error the same way, not forever.
        let mut damaged = std::fs::read(&good).unwrap();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 1;
        let bad = root.path().join("bad.sac");
        std::fs::write(&bad, damaged).unwrap();
        let reference = Reference::new("team", "sample", "2").unwrap();
        assert!(client.publish_file(&reference, None, &bad, &[]).is_err());
        assert!(matches!(
            registry.resolve(&reference),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn abandoned_202_publications_never_exhaust_the_in_flight_job_cap() {
        let root = tempfile::TempDir::new().unwrap();
        let registry = Registry::create(root.path().join("registry"), 1 << 30).unwrap();
        let app = build(registry.clone(), true, Access::default(), Duration::ZERO).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(serve(
            listener,
            app,
            Options::default(),
            std::future::pending(),
        ));
        let http = crate::http::client().unwrap();
        let bytes = crate::fixture::Archive::default().build();
        let good = root.path().join("good.sac");
        std::fs::write(&good, &bytes).unwrap();
        let layout = crate::archive::admit(
            || Ok(File::open(&good)?),
            1 << 30,
            crate::archive::Check::Full,
            |_, _, _| Ok(()),
        )
        .unwrap();
        // Send > MAX_JOBS (64) layout publications that immediately get 202 and
        // are abandoned without ever polling again.
        for i in 0..(MAX_JOBS + 16) {
            let reference = Reference::new("team", "flood", &format!("{i}")).unwrap();
            let publication = Publication {
                release: Release {
                    reference: reference.to_string(),
                    artifact: layout.artifact.clone(),
                    profile: None,
                    signatures: vec![],
                },
                layout: layout.clone(),
            };
            let body = serde_json::to_vec(&publication).unwrap();
            let response = http
                .put(format!("{url}/v1/releases/team/flood/{i}"))
                .header(header::IF_NONE_MATCH, "*")
                .header(header::CONTENT_TYPE, PUBLICATION_MEDIA)
                .body(body)
                .send()
                .unwrap();
            assert_ne!(
                response.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "abandoned 202 jobs caused 503 on publication {i}"
            );
        }
        // A legitimate publication still succeeds afterward.
        let client = crate::http::Client::new(&url, None).unwrap();
        let reference = Reference::new("team", "after", "1").unwrap();
        let release = client.publish_file(&reference, None, &good, &[]).unwrap();
        assert_eq!(registry.resolve(&reference).unwrap(), release);
    }

    #[test]
    fn ranges_select_one_satisfiable_extent() {
        for (value, expected) in [
            ("bytes=0-7", Some((0, 8))),
            ("bytes=5-", Some((5, 10))),
            ("bytes=-3", Some((7, 10))),
            ("bytes=-30", Some((0, 10))),
            ("bytes=2-99999999999999999999", None),
            ("bytes=2-18446744073709551615", Some((2, 10))),
            ("bytes=10-", None),
            ("bytes=-0", None),
            ("bytes=4-3", None),
            ("bytes=0-1,4-5", None),
            ("bytes=+1-2", None),
            ("items=0-1", None),
        ] {
            assert_eq!(parse_range(value, 10), expected, "{value}");
        }
    }

    #[test]
    fn entity_tag_lists_follow_their_comparison_rules() {
        let etag = "\"sha256:ab\"";
        let value = |text| HeaderValue::from_static(text);
        assert!(names_etag(&value("\"x\", \"sha256:ab\""), etag, false));
        assert!(names_etag(&value("*"), etag, false));
        assert!(!names_etag(&value("W/\"sha256:ab\""), etag, false));
        assert!(names_etag(&value("W/\"sha256:ab\""), etag, true));
        assert!(!names_etag(&value("\"sha256:a\""), etag, true));
    }

    #[test]
    fn only_loopback_names_reach_an_open_service() {
        let accepts = |host: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static(host));
            loopback_host(&headers)
        };
        for host in ["localhost", "LOCALHOST:8788", "127.0.0.1:1", "[::1]:8788"] {
            assert!(accepts(host), "{host}");
        }
        for host in ["evil.example", "127.0.0.1.evil.example", "10.0.0.1", ""] {
            assert!(!accepts(host), "{host}");
        }
        // Missing Host header must also fail closed on an open loopback server.
        assert!(!loopback_host(&HeaderMap::new()));
    }

    #[test]
    fn malformed_archive_with_overlapping_frame_returns_400_never_500() {
        let root = tempfile::TempDir::new().unwrap();
        let registry = Registry::create(root.path().join("registry"), 1 << 30).unwrap();
        let app = build(registry, true, Access::default(), Duration::from_secs(5)).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(serve(
            listener,
            app,
            Options::default(),
            std::future::pending(),
        ));
        let http = crate::http::client().unwrap();
        // Take a valid sealed archive and splice 8 junk bytes just before the trailer
        // so the last record span cannot hold a 56-byte frame header.
        let mut bad = crate::fixture::Archive::default().build();
        let split_at = bad.len() - 160;
        bad.splice(split_at..split_at, [0u8; 8]);
        let response = http
            .put(format!("{url}/v1/releases/team/bad/1"))
            .header(header::IF_NONE_MATCH, "*")
            .body(bad)
            .send()
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn staging_quota_caps_concurrent_bytes_and_releases_on_drop() {
        let counter = Arc::new(AtomicU64::new(0));
        let mut a = StagingQuota {
            counter: counter.clone(),
            limit: 100,
            reserved: 0,
        };
        let mut b = StagingQuota {
            counter: counter.clone(),
            limit: 100,
            reserved: 0,
        };
        assert!(a.reserve(60).is_ok());
        assert!(b.reserve(40).is_ok());
        assert_eq!(counter.load(Ordering::Acquire), 100);
        let err = b.reserve(1).unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        drop(a);
        assert_eq!(counter.load(Ordering::Acquire), 40);
        assert!(b.reserve(60).is_ok());
        drop(b);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn next_piece_rejects_expired_deadline_immediately() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut body = Body::from("hello");
            let err = next_piece(&mut body, Duration::ZERO).await.unwrap_err();
            assert_eq!(err.status, StatusCode::REQUEST_TIMEOUT);
        });
    }
}
