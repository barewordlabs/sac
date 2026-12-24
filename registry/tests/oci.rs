mod common;

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use common::{PROFILE, Server, create, large, reference, titled};
use sac_registry::{
    Error, Registry,
    oci::{self, Credentials, Naming},
    trust::{Policy as TrustPolicy, SigningKey},
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    sync::{Arc, Mutex},
};
use tempfile::TempDir;

/// Behavior that differs between public registries.
#[derive(Clone, Copy, Default)]
struct Policy {
    /// Tags honor `If-None-Match: *`.
    create_only: bool,
    /// Require a token from the token service, as GHCR and Docker Hub do.
    tokens: bool,
    /// Require Basic authentication, as ECR does.
    basic: bool,
    /// Requests that one token permits before it expires.
    token_uses: Option<u32>,
    /// Serve and accept blobs at a storage host on another origin.
    storage: bool,
}

#[derive(Default)]
struct Remote {
    policy: Policy,
    address: String,
    storage: String,
    blobs: BTreeMap<String, Vec<u8>>,
    manifests: BTreeMap<String, Vec<u8>>,
    uploads: usize,
    tokens: u32,
    uses: u32,
    redirects: usize,
    /// Replaces the `Location` of an upload.
    location: Option<String>,
}

type Shared = Arc<Mutex<Remote>>;

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// `user:pass:word` in Base64.
const BASIC: &str = "Basic dXNlcjpwYXNzOndvcmQ=";

fn login() -> Credentials {
    Credentials::Login {
        username: "user".into(),
        password: "pass:word".into(),
    }
}

async fn body(request: Request) -> Vec<u8> {
    axum::body::to_bytes(request.into_body(), 64 << 20)
        .await
        .unwrap()
        .to_vec()
}

fn store_upload(state: &mut Remote, query: &str, body: Vec<u8>) -> Response {
    assert!(query.starts_with("state=a%2Fb&"), "{query}");
    let expected = digest(&body);
    if !query
        .replace("%3A", ":")
        .ends_with(&format!("digest={expected}"))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    state.uploads += 1;
    state.blobs.insert(expected, body);
    StatusCode::CREATED.into_response()
}

/// Blob storage beside the registry. It must never see registry credentials.
async fn storage(State(state): State<Shared>, request: Request) -> Response {
    assert!(!request.headers().contains_key(header::AUTHORIZATION));
    let path = request.uri().path().to_owned();
    if request.method() == Method::PUT {
        let query = request.uri().query().unwrap().to_owned();
        let body = body(request).await;
        return store_upload(&mut state.lock().unwrap(), &query, body);
    }
    let state = state.lock().unwrap();
    state.blobs[path.trim_start_matches('/')]
        .clone()
        .into_response()
}

fn challenge(state: &Remote) -> Response {
    let value = if state.policy.basic {
        "Basic realm=\"test\"".into()
    } else {
        format!(
            "Bearer realm=\"http://{}/token\",service=\"test\",scope=\"repository:test/archive:pull,push\"",
            state.address
        )
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, value)],
    )
        .into_response()
}

async fn registry(State(shared): State<Shared>, request: Request) -> Response {
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .map(|value| value.to_str().unwrap().to_owned());
    let uri = request.uri().clone();
    let method = request.method().clone();
    let conditional = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .is_some_and(|value| value == "*");
    let body = body(request).await;
    let mut state = shared.lock().unwrap();
    let state = &mut *state;
    if uri.path() == "/token" {
        assert_eq!(
            uri.query().unwrap(),
            "service=test&scope=repository%3Atest%2Farchive%3Apull%2Cpush"
        );
        if authorization.as_deref() != Some(BASIC) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        state.tokens += 1;
        state.uses = 0;
        return format!(
            "{{\"token\":\"token-{}\",\"expires_in\":300}}",
            state.tokens
        )
        .into_response();
    }
    if state.policy.basic && authorization.as_deref() != Some(BASIC) {
        return challenge(state);
    }
    if state.policy.tokens {
        state.uses += 1;
        let current = format!("Bearer token-{}", state.tokens);
        let expired = state
            .policy
            .token_uses
            .is_some_and(|uses| state.uses > uses);
        if state.tokens == 0 || expired || authorization != Some(current) {
            return challenge(state);
        }
    }
    let path = uri.path().strip_prefix("/v2/test/archive/").unwrap();
    if let Some(tag) = path.strip_prefix("manifests/") {
        if method == Method::GET {
            return match state.manifests.get(tag) {
                Some(data) => data.clone().into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        if state.policy.create_only && conditional && state.manifests.contains_key(tag) {
            return StatusCode::PRECONDITION_FAILED.into_response();
        }
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for layer in value["layers"].as_array().unwrap() {
            assert!(state.blobs.contains_key(layer["digest"].as_str().unwrap()));
        }
        if tag.starts_with("sha256:") && tag != digest(&body) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        state.manifests.insert(digest(&body), body.clone());
        state.manifests.insert(tag.into(), body);
        return StatusCode::CREATED.into_response();
    }
    if path == "blobs/uploads/" {
        assert_eq!(method, Method::POST);
        let location = state.location.clone().unwrap_or_else(|| {
            if state.policy.storage {
                format!("http://{}/upload?state=a%2Fb", state.storage)
            } else {
                "/v2/test/archive/blobs/uploads/session?state=a%2Fb".into()
            }
        });
        return (StatusCode::ACCEPTED, [(header::LOCATION, location)]).into_response();
    }
    if path == "blobs/uploads/session" {
        return store_upload(state, uri.query().unwrap(), body);
    }
    let name = path.strip_prefix("blobs/").unwrap();
    let Some(bytes) = state.blobs.get(name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method == Method::HEAD {
        return StatusCode::OK.into_response();
    }
    if state.policy.storage {
        state.redirects += 1;
        let location = format!("http://{}/{name}", state.storage);
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, location)],
        )
            .into_response();
    }
    bytes.clone().into_response()
}

struct Oci {
    state: Shared,
    locator: String,
    _servers: [Server; 2],
}

impl Oci {
    fn start(policy: Policy) -> Self {
        let state = Shared::default();
        let storage = Server::start(
            axum::Router::new()
                .fallback(storage)
                .with_state(state.clone()),
        );
        let registry = Server::start(
            axum::Router::new()
                .fallback(registry)
                .with_state(state.clone()),
        );
        {
            let mut state = state.lock().unwrap();
            state.policy = policy;
            state.address = registry.address.clone();
            state.storage = storage.address.clone();
        }
        Self {
            locator: format!("oci+http://{}/test/archive", registry.address),
            state,
            _servers: [registry, storage],
        }
    }

    fn client(&self, credentials: Credentials) -> oci::Client {
        oci::Client::new(&self.locator, credentials).unwrap()
    }

    fn uploads(&self) -> usize {
        self.state.lock().unwrap().uploads
    }
}

fn round_trip(client: &oci::Client, source: &Registry, exact: &[u8]) {
    let published = client.push(source, &reference("1")).unwrap();
    let root = TempDir::new().unwrap();
    let destination = create(root.path());
    let release = client
        .pull_manifest(
            &destination,
            &reference("1"),
            Some(&published.manifest_digest),
            Some(&published.release.artifact.sha256),
        )
        .unwrap();
    assert_eq!(release, published.release);
    let output = root.path().join("pulled.sac");
    destination.fetch(&reference("1"), &output).unwrap();
    assert!(fs::read(output).unwrap() == exact);
}

#[test]
fn versions_share_layers_and_pulls_are_exact() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    let (first, second) = (large(0), large(1));
    source
        .publish(&reference("1"), Some(PROFILE), first.as_slice())
        .unwrap();
    let release = source
        .publish(&reference("2"), Some(PROFILE), second.as_slice())
        .unwrap();
    let remote = Oci::start(Policy {
        create_only: true,
        ..Policy::default()
    });
    let client = remote.client(Credentials::Anonymous);
    client.push(&source, &reference("1")).unwrap();
    let initial = remote.uploads();
    let published = client.push(&source, &reference("2")).unwrap();
    assert!(published.named && published.tag.is_some());
    let after = remote.uploads();
    assert!((after - initial) * 2 < initial, "{initial}, then {after}");
    client.push(&source, &reference("2")).unwrap();
    assert_eq!(remote.uploads(), after);

    let received = TempDir::new().unwrap();
    let destination = create(received.path());
    let pin = release.artifact.sha256.as_str();
    assert_eq!(
        client
            .pull(&destination, &reference("2"), Some(pin))
            .unwrap(),
        release
    );
    let output = received.path().join("download.sac");
    destination.fetch(&reference("2"), &output).unwrap();
    assert!(fs::read(output).unwrap() == second);
    let wrong = "0".repeat(64);
    assert!(matches!(
        client.pull(&destination, &reference("1"), Some(&wrong)),
        Err(Error::Integrity(_))
    ));

    // One damaged layer must not reach a registry.
    {
        let mut state = remote.state.lock().unwrap();
        let largest = state.blobs.values_mut().max_by_key(|blob| blob.len());
        largest.unwrap()[1000] ^= 1;
    }
    let fresh_root = TempDir::new().unwrap();
    let fresh = create(fresh_root.path());
    assert!(matches!(
        client.pull(&fresh, &reference("2"), None),
        Err(Error::Integrity(_))
    ));
    assert!(matches!(
        fresh.resolve(&reference("2")),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn naming_policies_match_what_the_registry_enforces() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    source
        .publish(&reference("1"), None, titled("Named").as_slice())
        .unwrap();
    let remote = Oci::start(Policy::default());
    let client = remote.client(Credentials::Anonymous);
    let published = client.push(&source, &reference("1")).unwrap();
    assert!(!published.named && published.tag.is_none());
    let uploads = remote.uploads();
    let retry = client.push(&source, &reference("1")).unwrap();
    assert_eq!(retry.manifest_digest, published.manifest_digest);
    assert_eq!(remote.uploads(), uploads);
    assert!(matches!(
        client.push_with_naming(&source, &reference("1"), Naming::RequireName),
        Err(Error::Invalid(_))
    ));
    let named = |state: &Shared| {
        let state = state.lock().unwrap();
        state
            .manifests
            .keys()
            .filter(|key| key.starts_with("sac-release-"))
            .count()
    };
    assert_eq!(named(&remote.state), 0);

    let mutable = client
        .push_with_naming(&source, &reference("1"), Naming::MutableName)
        .unwrap();
    assert!(mutable.named);
    assert_eq!(named(&remote.state), 1);
    let other_root = TempDir::new().unwrap();
    let other = create(other_root.path());
    client.pull(&other, &reference("1"), None).unwrap();
    // This client still refuses to move the name to other bytes.
    let third_root = TempDir::new().unwrap();
    let third = create(third_root.path());
    third
        .publish(&reference("1"), None, titled("Different").as_slice())
        .unwrap();
    assert!(matches!(
        client.push_with_naming(&third, &reference("1"), Naming::MutableName),
        Err(Error::Conflict(_))
    ));

    let clean = Oci::start(Policy::default());
    clean
        .client(Credentials::Anonymous)
        .push_with_naming(&source, &reference("1"), Naming::DigestOnly)
        .unwrap();
    let state = clean.state.lock().unwrap();
    assert!(state.manifests.keys().all(|key| key.starts_with("sha256:")));
}

#[test]
fn logins_redirects_and_expiring_tokens_work_together() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    let exact = large(0);
    source
        .publish(&reference("1"), None, exact.as_slice())
        .unwrap();
    let hosted = Oci::start(Policy {
        tokens: true,
        token_uses: Some(25),
        storage: true,
        ..Policy::default()
    });
    round_trip(&hosted.client(login()), &source, &exact);
    {
        let state = hosted.state.lock().unwrap();
        assert!(state.tokens > 1, "the first token should have expired");
        assert!(state.redirects > 5);
    }
    let basic = Oci::start(Policy {
        basic: true,
        storage: true,
        ..Policy::default()
    });
    round_trip(&basic.client(login()), &source, &exact);

    for (remote, credentials) in [
        (&hosted, Credentials::Anonymous),
        (&hosted, Credentials::Token("stale".into())),
        (&basic, Credentials::Anonymous),
        (
            &basic,
            Credentials::Login {
                username: "user".into(),
                password: "wrong".into(),
            },
        ),
    ] {
        let result = remote.client(credentials).push(&source, &reference("1"));
        assert!(matches!(result, Err(Error::Denied(_))), "{result:?}");
    }
}

#[test]
fn pulls_follow_the_reader_and_the_receiving_registry() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    let (publisher, stranger) = (
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
    );
    let bytes = titled("Signed");
    for (version, keys) in [
        ("1", std::slice::from_ref(&publisher)),
        ("2", std::slice::from_ref(&stranger)),
        ("3", &[]),
    ] {
        source
            .publish_signed(&reference(version), None, bytes.as_slice(), keys)
            .unwrap();
    }
    let remote = Oci::start(Policy::default());
    let push = remote.client(Credentials::Anonymous);
    for version in ["1", "2", "3"] {
        push.push_with_naming(&source, &reference(version), Naming::MutableName)
            .unwrap();
    }
    let policy = TrustPolicy::for_keys([publisher.public()]);
    let careful_root = TempDir::new().unwrap();
    let careful = create(careful_root.path());
    let guarded_root = TempDir::new().unwrap();
    let guarded = create(guarded_root.path());
    guarded
        .set_publishers(|rules| {
            *rules = policy.clone();
            Ok(())
        })
        .unwrap();
    let trusting = remote
        .client(Credentials::Anonymous)
        .with_trust(Some(policy));
    for (version, accepted) in [("1", true), ("2", false), ("3", false)] {
        // The reader's policy protects any registry, and a registry's own
        // policy protects it from any reader.
        for result in [
            trusting.pull(&careful, &reference(version), None),
            push.pull(&guarded, &reference(version), None),
        ] {
            if accepted {
                let signers = result.unwrap().signers().unwrap();
                assert_eq!(signers.first(), Some(&publisher.public()));
            } else {
                assert!(matches!(result, Err(Error::Untrusted(_))), "{result:?}");
            }
        }
    }
}

#[test]
fn hostile_locations_are_refused() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    source
        .publish(&reference("1"), None, titled("Hostile").as_slice())
        .unwrap();
    let remote = Oci::start(Policy::default());
    for location in [
        "blob:".repeat(3000) + "http://x/",
        "blob:".repeat(20_000) + "http://x/",
        "file:///etc/passwd".into(),
        "ftp://127.0.0.1/x".into(),
        "http://192.0.2.1/upload".into(),
        "https://user:key@127.0.0.1/upload".into(),
        "//192.0.2.1/upload".into(),
        "javascript:alert(1)".into(),
    ] {
        remote.state.lock().unwrap().location = Some(location.clone());
        let result = remote.client(Credentials::Anonymous).push_with_naming(
            &source,
            &reference("1"),
            Naming::DigestOnly,
        );
        assert!(
            matches!(result, Err(Error::Integrity(_))),
            "{}: {result:?}",
            &location[..location.len().min(40)]
        );
    }
}
