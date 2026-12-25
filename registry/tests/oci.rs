mod common;

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use common::{PROFILE, Server, blobs, connect, create, fetch, large, reference, titled};
use sac::v1::ReadAt as _;
use sac_registry::{
    Connection, Credentials, Error, Locator, Query, Settings,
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
    /// Blobs that were sent to clients.
    downloads: usize,
    /// Another client's manifest, which arrives just before the next one.
    rival: Option<Vec<u8>>,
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
    if path == "tags/list" {
        // Two tags at a time, so that every listing needs several pages.
        let tags: Vec<_> = state
            .manifests
            .keys()
            .filter(|tag| !tag.starts_with("sha256:"))
            .collect();
        let last = uri
            .query()
            .unwrap()
            .split_once("last=")
            .map(|(_, last)| last.to_owned());
        let from = last.map_or(0, |last| tags.partition_point(|tag| **tag <= last));
        let page: Vec<_> = tags[from..].iter().take(2).collect();
        let body = serde_json::json!({"name": "test/archive", "tags": page}).to_string();
        let mut response = body.into_response();
        if from + 2 < tags.len() {
            let next = format!(
                "</v2/test/archive/tags/list?n=2&last={}>; rel=\"next\"",
                page[1]
            );
            let next = state.location.clone().unwrap_or(next);
            response
                .headers_mut()
                .insert(header::LINK, next.parse().unwrap());
        }
        return response;
    }
    if let Some(tag) = path.strip_prefix("manifests/") {
        if method == Method::GET {
            return match state.manifests.get(tag) {
                Some(data) => data.clone().into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        if let Some(rival) = state.rival.take() {
            state.manifests.insert(tag.into(), rival);
        }
        if state.policy.create_only && conditional && state.manifests.contains_key(tag) {
            return StatusCode::PRECONDITION_FAILED.into_response();
        }
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for layer in value["layers"].as_array().unwrap() {
            assert!(state.blobs.contains_key(layer["digest"].as_str().unwrap()));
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
    state.downloads += 1;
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

    fn connect(&self, credentials: Credentials) -> Connection {
        let locator = self.locator.parse::<Locator>().unwrap();
        Connection::open(&locator, credentials, Settings::default()).unwrap()
    }

    fn uploads(&self) -> usize {
        self.state.lock().unwrap().uploads
    }
}

/// Every way to use a repository, against the bytes of one archive.
fn round_trip(registry: &Connection, exact: &[u8]) {
    let root = TempDir::new().unwrap();
    let input = root.path().join("input.sac");
    fs::write(&input, exact).unwrap();
    let release = registry
        .publish(&reference("1"), Some(PROFILE), &input, &[])
        .unwrap();
    let output = root.path().join("output.sac");
    assert_eq!(fetch(registry, &reference("1"), &output).unwrap(), release);
    assert!(fs::read(output).unwrap() == exact);
    let archive = registry.read(&release).unwrap();
    let everything = registry.read_all(&release).unwrap();
    for (offset, length) in [
        (0, 1),
        (100, 300_000),
        (exact.len() - 700, 700),
        (0, exact.len()),
    ] {
        let mut bytes = vec![0; length];
        for source in [&archive.source, &everything.source] {
            source.read_exact_at(offset as u64, &mut bytes).unwrap();
            assert!(bytes == exact[offset..offset + length]);
        }
    }
    let local = create(root.path());
    let copied = registry
        .copy_to(&Connection::new(local.clone()), &reference("1"))
        .unwrap();
    assert_eq!(copied, release);
    assert!(local.verify().unwrap().problems.is_empty());
}

#[test]
fn versions_share_layers_and_copies_are_exact() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    let (first, second) = (large(0), large(1));
    source
        .publish(&reference("1"), Some(PROFILE), first.as_slice())
        .unwrap();
    let release = source
        .publish(&reference("2"), Some(PROFILE), second.as_slice())
        .unwrap();
    let source = Connection::new(source);
    let remote = Oci::start(Policy {
        create_only: true,
        ..Policy::default()
    });
    let registry = remote.connect(Credentials::Anonymous);
    source.copy_to(&registry, &reference("1")).unwrap();
    let initial = remote.uploads();
    source.copy_to(&registry, &reference("2")).unwrap();
    let after = remote.uploads();
    assert!((after - initial) * 2 < initial, "{initial}, then {after}");
    source.copy_to(&registry, &reference("2")).unwrap();
    assert_eq!(remote.uploads(), after);

    // Another client that has the first version receives only the difference.
    let received = TempDir::new().unwrap();
    let destination = create(received.path());
    let copy = Connection::new(destination.clone());
    registry.copy_to(&copy, &reference("1")).unwrap();
    let before = blobs(received.path()).len();
    remote.state.lock().unwrap().downloads = 0;
    assert_eq!(registry.copy_to(&copy, &reference("2")).unwrap(), release);
    let gained = blobs(received.path()).len() - before;
    // The release and its layout are not blobs of the archive.
    assert_eq!(remote.state.lock().unwrap().downloads, gained + 2);
    let output = received.path().join("download.sac");
    destination.fetch(&reference("2"), &output).unwrap();
    assert!(fs::read(output).unwrap() == second);

    // One damaged layer must not reach a registry or a file.
    {
        let mut state = remote.state.lock().unwrap();
        let largest = state.blobs.values_mut().max_by_key(|blob| blob.len());
        largest.unwrap()[1000] ^= 1;
    }
    let fresh_root = TempDir::new().unwrap();
    let fresh = create(fresh_root.path());
    assert!(matches!(
        registry.copy_to(&Connection::new(fresh.clone()), &reference("2")),
        Err(Error::Integrity(_))
    ));
    assert!(matches!(
        fresh.resolve(&reference("2")),
        Err(Error::NotFound(_))
    ));
    let output = fresh_root.path().join("damaged.sac");
    assert!(registry.fetch(&release, &output).is_err());
    assert!(!output.exists());
}

#[test]
fn a_name_never_changes_its_archive() {
    let root = TempDir::new().unwrap();
    let save = |name: &str, title: &str| {
        let path = root.path().join(name);
        fs::write(&path, titled(title)).unwrap();
        path
    };
    let (first, other) = (save("first.sac", "First"), save("other.sac", "Other"));
    let (one, two) = (
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
    );
    for create_only in [false, true] {
        let remote = Oci::start(Policy {
            create_only,
            ..Policy::default()
        });
        let registry = remote.connect(Credentials::Anonymous);
        assert!(matches!(
            registry.resolve(&reference("1")),
            Err(Error::NotFound(name)) if name == reference("1").to_string()
        ));
        let publish =
            |path, key| registry.publish(&reference("1"), None, path, std::slice::from_ref(key));
        publish(&first, &one).unwrap();
        assert!(matches!(publish(&other, &one), Err(Error::Conflict(_))));
        // The same archive gains a signature and keeps the one that it has.
        let signed = publish(&first, &two).unwrap();
        assert_eq!(signed.signers().unwrap().len(), 2);
        assert_eq!(registry.resolve(&reference("1")).unwrap(), signed);
        // Only releases have tags, and nothing else was written.
        let state = remote.state.lock().unwrap();
        let tags = state
            .manifests
            .keys()
            .filter(|tag| !tag.starts_with("sha256:"));
        assert_eq!(tags.count(), 1);
    }
}

#[test]
fn repositories_list_their_releases_in_order() {
    let root = TempDir::new().unwrap();
    let source = create(root.path());
    let bytes = titled("Listed");
    let names = [
        "b/x@2", "a/y@1", "b/x@10", "a/x@1", "c/z@1", "b/w@1", "b/x@1",
    ];
    for name in names {
        let profile = (name != "c/z@1").then_some(PROFILE);
        source
            .publish(&name.parse().unwrap(), profile, bytes.as_slice())
            .unwrap();
    }
    let local = Connection::new(source);
    let remote = Oci::start(Policy::default());
    let registry = remote.connect(Credentials::Anonymous);
    assert!(
        registry
            .list(&Query::default())
            .unwrap()
            .releases
            .is_empty()
    );
    for name in names {
        local.copy_to(&registry, &name.parse().unwrap()).unwrap();
    }
    // A tag that this program did not write, and one that lies about its name.
    {
        let mut state = remote.state.lock().unwrap();
        state.manifests.insert("latest".into(), b"{}".to_vec());
        let own = state
            .manifests
            .keys()
            .find(|tag| tag.starts_with("sac-release-"))
            .unwrap()
            .clone();
        let copy = state.manifests[&own].clone();
        state
            .manifests
            .insert(format!("sac-release-{}", "0".repeat(64)), copy);
    }
    let walk = |registry: &Connection, query: &Query| {
        let (mut found, mut query) = (Vec::new(), query.clone());
        loop {
            let page = registry.list(&query).unwrap();
            assert!(page.damaged.is_empty() && page.untrusted.is_empty());
            found.extend(page.releases);
            match page.next {
                Some(next) => query.after = Some(next),
                None => return found,
            }
        }
    };
    for query in [
        Query::default(),
        Query {
            limit: Some(1),
            ..Query::default()
        },
        Query {
            limit: Some(3),
            ..Query::default()
        },
        Query {
            prefix: Some("b/x".into()),
            limit: Some(2),
            ..Query::default()
        },
        Query {
            after: Some("b/w@1".into()),
            ..Query::default()
        },
        Query {
            profile: Some(PROFILE.into()),
            version: Some(1),
            limit: Some(4),
            ..Query::default()
        },
        Query {
            tag: Some("none".into()),
            ..Query::default()
        },
    ] {
        let expected = walk(&local, &query);
        let found = walk(&registry, &query);
        assert_eq!(found, expected, "{query:?}");
    }
    // Pagination must not lead credentials away or run forever.
    for next in [
        "<http://192.0.2.1/v2/test/archive/tags/list?n=2>; rel=\"next\"",
        "</v2/test/archive/tags/list?n=1000>; rel=\"next\"",
        "nonsense",
    ] {
        remote.state.lock().unwrap().location = Some(next.into());
        let fresh = remote.connect(Credentials::Token("secret".into()));
        assert!(
            matches!(fresh.list(&Query::default()), Err(Error::Integrity(_))),
            "{next}"
        );
    }
}

#[test]
fn logins_redirects_and_expiring_tokens_work_together() {
    let exact = large(0);
    let hosted = Oci::start(Policy {
        tokens: true,
        token_uses: Some(25),
        storage: true,
        ..Policy::default()
    });
    round_trip(&hosted.connect(login()), &exact);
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
    round_trip(&basic.connect(login()), &exact);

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
        let registry = remote.connect(credentials);
        assert!(matches!(
            registry.resolve(&reference("1")),
            Err(Error::Denied(_))
        ));
        assert!(matches!(
            registry.list(&Query::default()),
            Err(Error::Denied(_))
        ));
    }
}

#[test]
fn copies_follow_the_reader_and_the_receiving_registry() {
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
    let source = Connection::new(source);
    let remote = Oci::start(Policy::default());
    let open = remote.connect(Credentials::Anonymous);
    for version in ["1", "2", "3"] {
        source.copy_to(&open, &reference(version)).unwrap();
    }
    let policy = TrustPolicy::for_keys([publisher.public()]);
    let careful_root = TempDir::new().unwrap();
    let careful = Connection::new(create(careful_root.path()));
    let guarded_root = TempDir::new().unwrap();
    let guarded = create(guarded_root.path());
    guarded
        .set_publishers(|rules| {
            *rules = policy.clone();
            Ok(())
        })
        .unwrap();
    let guarded = Connection::new(guarded);
    let trusting = remote
        .connect(Credentials::Anonymous)
        .with_trust(Some(policy));
    for (version, accepted) in [("1", true), ("2", false), ("3", false)] {
        // The reader's policy protects any registry, and a registry's own
        // policy protects it from any reader.
        for result in [
            trusting.copy_to(&careful, &reference(version)),
            open.copy_to(&guarded, &reference(version)),
        ] {
            if accepted {
                let signers = result.unwrap().signers().unwrap();
                assert_eq!(signers.first(), Some(&publisher.public()));
            } else {
                assert!(matches!(result, Err(Error::Untrusted(_))), "{result:?}");
            }
        }
    }
    let page = trusting.list(&Query::default()).unwrap();
    assert_eq!((page.releases.len(), page.untrusted.len()), (1, 2));
}

/// Two clients publish different archives under one name at the same time.
#[test]
fn a_lost_race_is_a_conflict_and_not_a_success() {
    let root = TempDir::new().unwrap();
    let remote = Oci::start(Policy {
        create_only: true,
        ..Policy::default()
    });
    let registry = remote.connect(Credentials::Anonymous);
    let publish = |version: &str, title: &str| {
        let path = root.path().join("input.sac");
        fs::write(&path, titled(title)).unwrap();
        registry.publish(&reference(version), None, path, &[])
    };
    publish("other", "Rival").unwrap();
    {
        let mut state = remote.state.lock().unwrap();
        let rival = state.manifests.values().next().unwrap().clone();
        state.rival = Some(rival);
    }
    let result = publish("1", "Mine");
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
}

/// A registry in every place, and copies between all of them.
#[test]
fn releases_move_between_every_kind_of_registry() {
    let roots = [
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    ];
    let served = create(roots[1].path());
    let server = Server::registry(&served, Default::default());
    let remote = Oci::start(Policy::default());
    let key = SigningKey::generate().unwrap();
    let exact = large(0);
    let input = roots[0].path().join("input.sac");
    fs::write(&input, &exact).unwrap();
    type Open<'a> = Box<dyn Fn() -> Connection + 'a>;
    let kinds: [(&str, Open<'_>); 3] = [
        (
            "directory",
            Box::new(|| Connection::new(create(roots[0].path()))),
        ),
        ("server", Box::new(|| connect(&server.url(), None))),
        ("oci", Box::new(|| remote.connect(Credentials::Anonymous))),
    ];
    for (index, (from, source)) in kinds.iter().enumerate() {
        let version = format!("from-{from}");
        let release = source()
            .publish(
                &reference(&version),
                Some(PROFILE),
                &input,
                std::slice::from_ref(&key),
            )
            .unwrap();
        for (to, target) in &kinds {
            let copied = source().copy_to(&target(), &reference(&version)).unwrap();
            assert_eq!(copied, release, "{from} to {to}");
            let output = roots[2].path().join(format!("{index}-{to}.sac"));
            assert_eq!(
                fetch(&target(), &reference(&version), &output).unwrap(),
                release
            );
            assert!(fs::read(&output).unwrap() == exact, "{from} to {to}");
        }
    }
    let listed = kinds.map(|(_, kind)| kind().list(&Query::default()).unwrap().releases);
    assert_eq!(listed[0].len(), 3);
    assert!(listed[0] == listed[1] && listed[1] == listed[2]);
}

#[test]
fn hostile_locations_are_refused() {
    let root = TempDir::new().unwrap();
    let input = root.path().join("input.sac");
    fs::write(&input, titled("Hostile")).unwrap();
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
        let registry = remote.connect(Credentials::Anonymous);
        let result = registry.publish(&reference("1"), None, &input, &[]);
        assert!(
            matches!(result, Err(Error::Integrity(_))),
            "{}: {result:?}",
            &location[..location.len().min(40)]
        );
    }
}
