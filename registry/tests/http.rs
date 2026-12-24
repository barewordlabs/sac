mod common;

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{Method, StatusCode},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
};
use common::{Archive, PROFILE, Server, blobs, create, damage, large, reference, titled};
use reqwest::blocking;
use sac::v1::{PositionalStore, http::HttpLimits, http::HttpSource};
use sac_registry::{
    DEFAULT_MAX_BYTES, Error, Query, Registry, http,
    server::{self, Access},
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn save(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn publication_sends_missing_blobs_and_downloads_are_exact() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let sent = Arc::new(AtomicU64::new(0));
    let counter = sent.clone();
    let app = server::router(registry.clone(), true, Access::default())
        .unwrap()
        .layer(from_fn(move |request: Request, next: Next| {
            if request.method() == Method::PUT {
                let length = request.headers()["content-length"].to_str().unwrap();
                counter.fetch_add(length.parse().unwrap(), Ordering::Relaxed);
            }
            next.run(request)
        }));
    let server = Server::start(app);
    let client = http::Client::new(&server.url(), None).unwrap();
    let first = large(0);
    let input = save(root.path(), "first.sac", &first);
    let publish = |version: &str, path: &Path| {
        let before = sent.load(Ordering::Relaxed);
        let release = client
            .publish(&reference(version), Some(PROFILE), path, DEFAULT_MAX_BYTES)
            .unwrap();
        (release, sent.load(Ordering::Relaxed) - before)
    };
    let (release, initial) = publish("1", &input);
    assert!(initial > first.len() as u64);
    // An identical retry sends its layout, but no part of the archive.
    let (same, repeated) = publish("1", &input);
    assert_eq!(same, release);
    assert!(repeated * 20 < initial, "{repeated} of {initial} bytes");
    let edited = save(root.path(), "second.sac", &large(1));
    let (edit, changed) = publish("2", &edited);
    assert!(changed * 2 < initial, "{changed} of {initial} bytes");
    assert_eq!(registry.resolve(&reference("2")).unwrap(), edit);
    assert!(matches!(
        client.publish(&reference("1"), None, &edited, DEFAULT_MAX_BYTES),
        Err(Error::Conflict(_))
    ));

    let output = root.path().join("output.sac");
    let pin = release.artifact.sha256.as_str();
    let wrong_pin = edit.artifact.sha256.as_str();
    assert!(matches!(
        client.fetch(&reference("1"), &output, DEFAULT_MAX_BYTES, Some(wrong_pin)),
        Err(Error::Integrity(_))
    ));
    assert!(matches!(
        client.fetch(&reference("1"), &output, 1000, None),
        Err(Error::Limit(_))
    ));
    assert!(!output.exists());
    client
        .fetch(&reference("1"), &output, DEFAULT_MAX_BYTES, Some(pin))
        .unwrap();
    assert!(fs::read(&output).unwrap() == first);

    // A single request can also carry the whole archive.
    let http = blocking::Client::new();
    let url = format!("{}/v1/releases/tests/investigation/3", server.url());
    let whole = || http.put(&url).body(first.clone());
    assert_eq!(whole().send().unwrap().status(), 428);
    let response = whole()
        .header("If-None-Match", "*")
        .header("Sac-Profile", PROFILE)
        .send()
        .unwrap();
    assert_eq!(response.status(), 201);
    assert_eq!(
        client.resolve(&reference("3")).unwrap().artifact,
        release.artifact
    );

    // Pages reach the client with their filters applied.
    let query = Query {
        profile: Some(PROFILE.into()),
        version: Some(1),
        tag: Some("arm64".into()),
        prefix: Some("tests/".into()),
        limit: Some(2),
        ..Query::default()
    };
    let page = client.list(&query).unwrap();
    assert_eq!(page.releases, [release, edit]);
    let rest = client
        .list(&Query {
            after: page.next,
            ..query
        })
        .unwrap();
    assert_eq!((rest.releases.len(), rest.next), (1, None));

    registry.delete(&reference("3")).unwrap();
    assert!(matches!(
        client.resolve(&reference("3")),
        Err(Error::Deleted(_))
    ));
    assert!(matches!(
        client.resolve(&reference("4")),
        Err(Error::NotFound(name)) if name == "tests/investigation@4"
    ));
}

#[test]
fn archive_ranges_follow_their_conditions() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = titled("Ranges");
    let release = registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let server = Server::registry(&registry, Access::default());
    let url = format!("{}/v1/archives/{}", server.url(), release.artifact.sha256);
    let etag = format!("\"sha256:{}\"", release.artifact.sha256);
    let http = blocking::Client::new();
    let get = |headers: &[(&str, &str)]| {
        let mut request = http.get(&url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.send().unwrap();
        (response.status().as_u16(), response.bytes().unwrap())
    };
    let part = |range| get(&[("Range", range)]);
    assert_eq!(
        part("bytes=0-7"),
        (206, Bytes::copy_from_slice(&bytes[..8]))
    );
    let tail = &bytes[bytes.len() - 5..];
    assert_eq!(part("bytes=-5"), (206, Bytes::copy_from_slice(tail)));
    assert_eq!(part("bytes=999999999-").0, 416);
    assert!(get(&[]) == (200, Bytes::from(bytes.clone())));
    let first = ("Range", "bytes=0-0");
    assert_eq!(get(&[first, ("If-Match", "\"other\"")]).0, 412);
    assert_eq!(get(&[first, ("If-Match", &etag)]).0, 206);
    assert_eq!(get(&[first, ("If-Range", "\"other\"")]).0, 200);
    assert_eq!(
        get(&[("If-None-Match", &format!("\"x\", W/{etag}"))]).0,
        304
    );
    let head = http.head(&url).send().unwrap();
    assert_eq!(head.headers()["content-length"], bytes.len().to_string());
    assert_eq!(head.headers()["etag"], etag);
    let absent = format!("{}/v1/archives/{}", server.url(), "0".repeat(64));
    assert_eq!(http.get(absent).send().unwrap().status(), 404);

    let source = HttpSource::open(&url, HttpLimits::default()).unwrap();
    let store = PositionalStore::open(source).unwrap();
    assert_eq!(read_payload(&store, 262_144, 256), vec![139; 256]);
}

fn read_payload(store: &PositionalStore<HttpSource>, offset: u64, length: usize) -> Vec<u8> {
    use sac::resources::{ArchiveReader, Limits, path_from_str};
    let snapshot = store.reader().snapshot().unwrap();
    ArchiveReader::open(store, snapshot, Limits::default())
        .unwrap()
        .read_range(&path_from_str("payload.bin").unwrap(), offset, length)
        .unwrap()
}

#[test]
fn tokens_separate_readers_from_writers() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let input = save(root.path(), "input.sac", &titled("Guarded"));
    registry
        .publish(&reference("1"), None, fs::File::open(&input).unwrap())
        .unwrap();
    let guarded = |public_read| {
        let access = Access {
            token: Some("writer".into()),
            read_token: Some("reader".into()),
            public_read,
        };
        Server::registry(&registry, access)
    };
    let private = guarded(false);
    let public = guarded(true);
    let attempt = |server: &Server, token, version: &str| {
        let client = http::Client::new(&server.url(), token).unwrap();
        let read = client.resolve(&reference("1")).is_ok();
        let write = client.publish(&reference(version), None, &input, DEFAULT_MAX_BYTES);
        let denied = matches!(write, Err(Error::Denied(_)));
        assert!(write.is_ok() || denied, "{write:?}");
        (read, write.is_ok())
    };
    assert_eq!(attempt(&private, None, "2"), (false, false));
    assert_eq!(attempt(&private, Some("wrong"), "2"), (false, false));
    assert_eq!(attempt(&private, Some("reader"), "2"), (true, false));
    assert_eq!(attempt(&private, Some("writer"), "2"), (true, true));
    assert_eq!(attempt(&public, None, "3"), (true, false));
    assert_eq!(attempt(&public, Some("reader"), "3"), (true, false));
    assert_eq!(attempt(&public, Some("writer"), "3"), (true, true));

    // Every data route asks for a token, and the scheme ignores case.
    let http = blocking::Client::new();
    for (method, path) in [
        ("GET", "/v1/releases"),
        ("GET", "/v1/releases/tests/investigation/1"),
        ("PUT", "/v1/releases/tests/investigation/9"),
        ("POST", "/v1/blobs/missing"),
        ("PUT", &format!("/v1/blobs/{}", "0".repeat(64))),
        ("GET", &format!("/v1/archives/{}", "0".repeat(64))),
        ("HEAD", &format!("/v1/archives/{}", "0".repeat(64))),
    ] {
        let url = format!("{}{path}", private.url());
        let mut request = http.request(method.parse().unwrap(), url);
        if matches!(method, "PUT" | "POST") {
            // The reason must arrive although the server ignores the body.
            request = request.body(vec![0; 8 << 20]);
        }
        let response = request.send().unwrap();
        assert_eq!(response.status(), 401, "{method} {path}");
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
    let reader = http
        .post(format!("{}/v1/blobs/missing", private.url()))
        .bearer_auth("reader")
        .body("[]")
        .send()
        .unwrap();
    assert_eq!(reader.status(), 403);
    let listed = http
        .get(format!("{}/v1/releases", private.url()))
        .header("Authorization", "bearer reader")
        .send()
        .unwrap();
    assert_eq!(listed.status(), 200);
    let health = http
        .get(format!("{}/healthz", private.url()))
        .send()
        .unwrap();
    assert_eq!(health.status(), 200);

    // Resource ranges work with a token, and only with one.
    let client = http::Client::new(&private.url(), Some("reader")).unwrap();
    let release = client.resolve(&reference("1")).unwrap();
    let store = client.open(&release).unwrap();
    assert_eq!(read_payload(&store, 1000, 8), vec![139; 8]);
    let anonymous = http::Client::new(&private.url(), None).unwrap();
    assert!(anonymous.open(&release).is_err());
    assert!(
        HttpSource::open_with_token("http://192.0.2.1/x", HttpLimits::default(), Some("reader"))
            .is_err_and(|error| error.to_string().contains("HTTPS"))
    );
}

#[test]
fn unsafe_configurations_and_requests_are_refused() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let token = |text: &str| Some(text.to_owned());
    for access in [
        Access {
            token: token(""),
            ..Access::default()
        },
        Access {
            token: token("two words"),
            ..Access::default()
        },
        Access {
            token: token("same"),
            read_token: token("same"),
            ..Access::default()
        },
    ] {
        assert!(server::router(registry.clone(), true, access).is_err());
    }
    let reader = Registry::open(root.path().join("registry"), DEFAULT_MAX_BYTES).unwrap();
    assert!(server::router(reader.clone(), true, Access::default()).is_err());

    let read_only = Server::registry(&reader, Access::default());
    let input = save(root.path(), "input.sac", &titled("Refused"));
    let client = http::Client::new(&read_only.url(), None).unwrap();
    assert!(matches!(
        client.publish(&reference("1"), None, &input, DEFAULT_MAX_BYTES),
        Err(Error::Denied(_))
    ));

    let server = Server::registry(&registry, Access::default());
    let http = blocking::Client::new();
    // A web page that rebinds its name to loopback still sends that name.
    let rebound = http
        .get(format!("{}/v1/releases", server.url()))
        .header("Host", "attacker.example")
        .send()
        .unwrap();
    assert_eq!(rebound.status(), 403);
    let digest = "0".repeat(64);
    let blob = format!("{}/v1/blobs/{digest}", server.url());
    assert_eq!(http.put(&blob).body("x").send().unwrap().status(), 400);
    let oversized = vec![0; (16 << 20) + 1];
    assert_eq!(
        http.put(&blob).body(oversized).send().unwrap().status(),
        413
    );
    let traversal = format!("{}/v1/blobs/..%2F..%2Fformat", server.url());
    assert_eq!(http.put(traversal).body("x").send().unwrap().status(), 400);
    // Deeply nested input must not exhaust the stack.
    let nested = "[".repeat(200_000);
    let inventory = format!("{}/v1/blobs/missing", server.url());
    assert_eq!(
        http.post(inventory).body(nested).send().unwrap().status(),
        400
    );
    let response = http
        .get(format!("{}/v1/releases?unknown=1", server.url()))
        .send()
        .unwrap();
    assert_eq!(response.status(), 400);
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "invalid");
    assert!(blobs(root.path()).is_empty());
}

#[test]
fn stalled_clients_do_not_block_others_and_are_closed() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    // Large enough that socket buffers cannot absorb a response.
    let bytes = Archive {
        nodes: 40_000,
        ..Archive::default()
    }
    .build();
    assert!(bytes.len() > 24 << 20);
    let release = registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let options = server::Options {
        write_timeout: Duration::from_secs(3),
        header_timeout: Duration::from_secs(3),
        ..server::Options::default()
    };
    let app = server::router(registry.clone(), true, Access::default()).unwrap();
    let server = Server::with_options(app, options);
    let open = |request: String| {
        let mut stream = TcpStream::connect(&server.address).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream
    };
    let archive = format!("/v1/archives/{}", release.artifact.sha256);
    let mut stalled: Vec<_> = (0..100)
        .map(|_| open(format!("GET {archive} HTTP/1.1\r\nHost: localhost\r\n\r\n")))
        .collect();
    let upload = format!("PUT /v1/blobs/{} HTTP/1.1", "0".repeat(64));
    let uploads: Vec<_> = (0..40)
        .map(|_| {
            open(format!(
                "{upload}\r\nHost: localhost\r\nContent-Length: 99\r\n\r\nx"
            ))
        })
        .collect();
    let headers: Vec<_> = (0..40)
        .map(|_| open("GET /v1/releases HTTP/1.1\r\nHost:".into()))
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let client = http::Client::new(&server.url(), None).unwrap();
    let started = Instant::now();
    client.resolve(&reference("1")).unwrap();
    client.list(&Query::default()).unwrap();
    let small = save(root.path(), "small.sac", &titled("Small"));
    client
        .publish(&reference("2"), None, &small, DEFAULT_MAX_BYTES)
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));

    // The server closes connections that do not move.
    std::thread::sleep(Duration::from_secs(4));
    let mut received = Vec::new();
    let result = stalled[0].read_to_end(&mut received);
    assert!(result.is_err() || received.len() < bytes.len());
    drop((uploads, headers));
}

#[test]
fn interrupted_downloads_resume_and_temporary_failures_are_retried() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = large(0);
    registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let ranges = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::new(AtomicUsize::new(0));
    let (seen, count) = (ranges.clone(), requests.clone());
    let cut = bytes.len() / 3;
    let app = server::router(registry.clone(), true, Access::default())
        .unwrap()
        .layer(from_fn(move |request: Request, next: Next| {
            let (seen, count) = (seen.clone(), count.clone());
            async move {
                // Every other request fails before it reaches the registry.
                if count.fetch_add(1, Ordering::Relaxed) % 2 == 0 {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                let archive = request.uri().path().starts_with("/v1/archives/");
                let range = request.headers().get("range").cloned();
                let response = next.run(request).await;
                if !archive {
                    return response;
                }
                seen.lock()
                    .unwrap()
                    .push(range.map(|range| range.to_str().unwrap().to_owned()));
                // Break the connection after a third of the archive.
                let (parts, body) = response.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                if body.len() <= cut {
                    return Response::from_parts(parts, Body::from(body));
                }
                let pieces = [
                    Ok(body.slice(..cut)),
                    Err(std::io::Error::other("connection lost")),
                ];
                Response::from_parts(parts, Body::from_stream(futures_util::stream::iter(pieces)))
            }
        }));
    let server = Server::start(app);
    let client = http::Client::new(&server.url(), None).unwrap();
    let output = root.path().join("output.sac");
    client
        .fetch(&reference("1"), &output, DEFAULT_MAX_BYTES, None)
        .unwrap();
    assert!(fs::read(&output).unwrap() == bytes);
    let ranges = ranges.lock().unwrap().clone();
    assert!(ranges.len() >= 3, "{ranges:?}");
    assert_eq!(ranges[0], None);
    let starts: Vec<u64> = ranges[1..]
        .iter()
        .map(|range| {
            let range = range.as_deref().unwrap();
            range["bytes=".len()..range.len() - 1].parse().unwrap()
        })
        .collect();
    assert!(starts[0] > 0 && starts.is_sorted(), "{starts:?}");
    let input = save(root.path(), "input.sac", &titled("Retried"));
    client
        .publish(&reference("2"), None, &input, DEFAULT_MAX_BYTES)
        .unwrap();
}

#[test]
fn remote_publication_repairs_damaged_storage() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = large(0);
    let input = save(root.path(), "input.sac", &bytes);
    let release = registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let server = Server::registry(&registry, Access::default());
    let client = http::Client::new(&server.url(), None).unwrap();
    let layout = root
        .path()
        .join("registry/archives")
        .join(&release.artifact.sha256);
    // The same name repairs its own release, and a new name repairs both.
    for version in ["1", "2"] {
        let stored = blobs(root.path());
        damage(&stored[0]);
        fs::remove_file(&stored[1]).unwrap();
        fs::write(&stored[2], b"short").unwrap();
        fs::write(&layout, b"{}").unwrap();
        assert!(!registry.verify().unwrap().problems.is_empty());
        client
            .publish(&reference(version), None, &input, DEFAULT_MAX_BYTES)
            .unwrap();
        assert!(registry.verify().unwrap().problems.is_empty());
        assert_eq!(blobs(root.path()), stored);
    }
}

#[test]
fn a_damaged_blob_never_reaches_a_client() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let release = registry
        .publish(&reference("1"), None, large(0).as_slice())
        .unwrap();
    for path in blobs(root.path()) {
        damage(&path);
    }
    let server = Server::registry(&registry, Access::default());
    let url = format!("{}/v1/archives/{}", server.url(), release.artifact.sha256);
    let response = blocking::get(url).unwrap();
    assert!(response.bytes().is_err());
    let client = http::Client::new(&server.url(), None).unwrap();
    let output = root.path().join("output.sac");
    assert!(
        client
            .fetch(&reference("1"), &output, DEFAULT_MAX_BYTES, None)
            .is_err()
    );
    assert!(!output.exists());
}

#[test]
fn shutdown_finishes_active_requests() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = large(0);
    let release = registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let app = server::router(registry, true, Access::default())
        .unwrap()
        .layer(from_fn(|request: Request, next: Next| async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            next.run(request).await
        }));
    let server = Server::start(app);
    let url = format!("{}/v1/archives/{}", server.url(), release.artifact.sha256);
    let download = std::thread::spawn(move || blocking::get(url).unwrap().bytes().unwrap());
    std::thread::sleep(Duration::from_millis(200));
    let address = server.address.clone();
    drop(server);
    assert!(download.join().unwrap() == bytes);
    assert!(TcpStream::connect(address).is_err());
}
