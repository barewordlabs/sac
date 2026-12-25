//! Who may publish a name, and what a reader accepts from a hostile service.
mod common;

use axum::{
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use common::{PROFILE, Server, blobs, connect, create, damage, fetch, large, titled};
use sac_registry::{
    Annotation, Connection, Error, Query, Reference, Release,
    server::Access,
    trust::{Policy, SigningKey},
};
use std::{collections::BTreeSet, fs, path::Path, sync::Arc};
use tempfile::TempDir;

fn key() -> SigningKey {
    SigningKey::generate().unwrap()
}

fn name(text: &str) -> Reference {
    text.parse().unwrap()
}

fn untrusted<T: std::fmt::Debug>(result: Result<T, Error>, reason: &str) {
    match result {
        Err(Error::Untrusted(text)) => assert!(text.contains(reason), "{text}"),
        other => panic!("expected an untrusted release: {other:?}"),
    }
}

fn save(root: &Path, file: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = root.join(file);
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn a_write_token_does_not_give_away_names() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let (owner, stranger) = (key(), key());
    registry
        .set_publishers(|policy| {
            policy.allow("team".parse()?, [owner.public()]);
            policy.accept_unsigned("scratch".parse()?);
            Ok(())
        })
        .unwrap();
    let access = Access {
        token: Some("writer".into()),
        ..Access::default()
    };
    let server = Server::registry(&registry, access);
    let client = connect(&server.url(), Some("writer"));
    let bytes = titled("Owned");
    let input = save(root.path(), "input.sac", &bytes);
    let publish = |reference: &str, keys: &[&SigningKey]| {
        let keys: Vec<_> = keys.iter().map(|key| clone(key)).collect();
        let remote = client.publish(&name(reference), None, &input, &keys);
        let local = registry.publish_signed(&name(reference), None, bytes.as_slice(), &keys);
        assert_eq!(remote.is_ok(), local.is_ok(), "{reference}");
        remote
    };
    untrusted(publish("team/a@1", &[]), "not signed");
    untrusted(publish("team/a@1", &[&stranger]), "not by a publisher");
    untrusted(publish("other/a@1", &[&owner]), "no trusted publisher");
    // The form without a release record cannot carry a signature.
    let whole = reqwest::blocking::Client::new()
        .put(format!("{}/v1/releases/team/a/1", server.url()))
        .bearer_auth("writer")
        .header("If-None-Match", "*")
        .body(bytes.clone())
        .send()
        .unwrap();
    assert_eq!(whole.status(), 403);
    assert!(
        registry
            .list(&Query::default())
            .unwrap()
            .releases
            .is_empty()
    );

    let release = publish("team/a@1", &[&owner]).unwrap();
    assert_eq!(release.signers().unwrap(), BTreeSet::from([owner.public()]));
    publish("scratch/a@1", &[]).unwrap();
    // Several signers may vouch, if one of them owns the name.
    assert_eq!(
        publish("team/a@2", &[&owner, &stranger])
            .unwrap()
            .signatures
            .len(),
        2
    );
}

/// Keys have no `Clone`, so that a program copies them only on purpose.
fn clone(key: &SigningKey) -> SigningKey {
    let root = TempDir::new().unwrap();
    let path = root.path().join("key");
    key.save(&path).unwrap();
    SigningKey::load(&path).unwrap()
}

#[test]
fn signatures_accumulate_and_repairs_need_none() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = large(0);
    let input = save(root.path(), "input.sac", &bytes);
    let server = Server::registry(&registry, Access::default());
    let client = connect(&server.url(), None);
    let (first, second, third) = (key(), key(), key());
    let reference = name("team/a@1");
    let sign = |keys| client.publish(&reference, None, &input, keys);
    assert!(sign(&[]).unwrap().signatures.is_empty());
    sign(std::slice::from_ref(&first)).unwrap();
    let both = registry
        .publish_signed(
            &reference,
            None,
            bytes.as_slice(),
            std::slice::from_ref(&second),
        )
        .unwrap();
    assert_eq!(
        both.signers().unwrap(),
        BTreeSet::from([first.public(), second.public()])
    );
    // The same archive for another profile is another release.
    for result in [
        client.publish(&reference, Some(PROFILE), &input, &[]),
        registry.publish(&reference, Some(PROFILE), bytes.as_slice()),
    ] {
        let error = result.unwrap_err().to_string();
        assert!(error.contains("without --profile"), "{error}");
    }
    // Publishing without a key keeps what is there.
    assert_eq!(sign(&[]).unwrap(), both);

    registry
        .set_publishers(|policy| {
            policy.allow("team".parse()?, [first.public()]);
            Ok(())
        })
        .unwrap();
    untrusted(sign(std::slice::from_ref(&third)), "may not sign");
    damage(&blobs(root.path())[0]);
    assert_eq!(sign(&[]).unwrap(), both);
    assert!(registry.verify().unwrap().problems.is_empty());

    // Revoking a key does not rewrite history, but verification reports it.
    registry
        .set_publishers(|policy| {
            assert!(policy.remove(&"team".parse()?, Some(&first.public())));
            Ok(())
        })
        .unwrap();
    let report = registry.verify().unwrap();
    assert_eq!((report.releases, report.signed_releases), (1, 1));
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].kind, "publisher");
    untrusted(sign(&[]), "not by a publisher");
}

/// A service that answers every request with these two values.
fn hostile(release: &Release, archive: &[u8]) -> (Server, Connection) {
    let state = Arc::new((serde_json::to_vec(release).unwrap(), archive.to_vec()));
    let app = axum::Router::new().fallback(move |request: Request| {
        let state = state.clone();
        async move { answer(&state.0, &state.1, &request) }
    });
    let server = Server::start(app);
    let client = connect(&server.url(), None);
    (server, client)
}

fn answer(release: &[u8], archive: &[u8], request: &Request) -> Response {
    if request.uri().path().starts_with("/v1/releases/") {
        return release.to_vec().into_response();
    }
    if request.uri().path() == "/v1/releases" {
        let release = String::from_utf8(release.to_vec()).unwrap();
        return format!("{{\"releases\":[{release}]}}").into_response();
    }
    // Claim whatever entity tag the client asked for.
    let digest = request.uri().path().rsplit('/').next().unwrap();
    let etag = format!("\"sha256:{digest}\"");
    if request.method() == Method::HEAD {
        let length = archive.len().to_string();
        return [(header::ETAG, etag), (header::CONTENT_LENGTH, length)].into_response();
    }
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok()?.strip_prefix("bytes="))
        .and_then(|value| value.split_once('-'));
    let Some((start, end)) = range else {
        return archive.to_vec().into_response();
    };
    let start: usize = start.parse().unwrap();
    let end = end.parse::<usize>().map_or(archive.len(), |end| end + 1);
    (
        StatusCode::PARTIAL_CONTENT,
        [
            (header::ETAG, etag),
            (
                header::CONTENT_RANGE,
                format!("bytes {start}-{}/{}", end - 1, archive.len()),
            ),
        ],
        archive[start..end].to_vec(),
    )
        .into_response()
}

#[test]
fn a_hostile_service_cannot_pass_off_other_archives() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let (owner, attacker) = (key(), key());
    let old_bytes = titled("Old and vulnerable");
    let new_bytes = titled("New");
    let publish = |reference: &str, bytes: &[u8], key: &SigningKey| {
        registry
            .publish_signed(
                &name(reference),
                Some(PROFILE),
                bytes,
                std::slice::from_ref(key),
            )
            .unwrap()
    };
    let old = publish("team/a@1", &old_bytes, &owner);
    let new = publish("team/a@2", &new_bytes, &owner);
    let evil = publish("evil/a@2", &old_bytes, &attacker);
    let trust = || Some(Policy::for_keys([owner.public()]));
    let output = root.path().join("output.sac");
    let reference = name("team/a@2");
    let attempt = |release: &Release, archive: &[u8]| {
        let (_server, client) = hostile(release, archive);
        let client = client.with_trust(trust());
        let result = fetch(&client, &reference, &output);
        let page = client.list(&Query::default()).unwrap();
        (result, page.releases.len(), page.untrusted.len())
    };

    // The honest record works, also for a reader without a policy.
    let (result, listed, skipped) = attempt(&new, &new_bytes);
    assert_eq!((result.unwrap(), listed, skipped), (new.clone(), 1, 0));
    assert!(fs::read(&output).unwrap() == new_bytes);
    fs::remove_file(&output).unwrap();

    // The older signed archive under the newer name.
    let renamed = Release {
        reference: new.reference.clone(),
        ..old.clone()
    };
    // The attacker's own valid signature for this name.
    let mut resigned = Release {
        reference: new.reference.clone(),
        signatures: vec![],
        ..evil
    };
    resigned.signatures = vec![attacker.sign(&resigned).unwrap()];
    // The owner's key beside the attacker's signature.
    let mut claimed = resigned.clone();
    claimed.signatures[0].key = owner.public();
    let mut stripped = new.clone();
    stripped.signatures.clear();
    let mut retitled = new.clone();
    retitled.artifact.annotations.insert(
        "sac.registry.title".into(),
        Annotation::Text("Harmless".into()),
    );
    for (case, release, archive) in [
        ("renamed", &renamed, &old_bytes),
        ("resigned", &resigned, &old_bytes),
        ("claimed", &claimed, &old_bytes),
        ("stripped", &stripped, &new_bytes),
        ("retitled", &retitled, &new_bytes),
    ] {
        let (result, listed, skipped) = attempt(release, archive);
        assert!(
            matches!(result, Err(Error::Untrusted(_) | Error::Integrity(_))),
            "{case}: {result:?}"
        );
        assert_eq!((listed, skipped), (0, 1), "{case}");
        assert!(!output.exists(), "{case}");
    }

    // A record from elsewhere, such as a file, gets no further than one that
    // this connection resolved.
    let (_server, client) = hostile(&resigned, &old_bytes);
    let client = client.with_trust(trust());
    for release in [&resigned, &claimed, &stripped] {
        let refused = |result: Result<(), Error>| {
            assert!(
                matches!(result, Err(Error::Untrusted(_) | Error::Integrity(_))),
                "{result:?}"
            );
        };
        refused(client.fetch(release, &output));
        refused(client.read(release).map(|_| ()));
        refused(client.read_all(release).map(|_| ()));
        assert!(!output.exists());
    }

    // An honest record in front of another archive.
    let (result, ..) = attempt(&new, &old_bytes);
    assert!(result.is_err());
    assert!(!output.exists());
    let (_server, client) = hostile(&new, &old_bytes);
    let opened = client.with_trust(trust());
    assert!(matches!(opened.read(&new), Err(Error::Integrity(_))));

    // A policy is what makes the difference: without one, a reader accepts
    // any consistent record, although never a false signature.
    let (_server, client) = hostile(&resigned, &old_bytes);
    client.resolve(&reference).unwrap();
    let (_server, client) = hostile(&claimed, &old_bytes);
    assert!(client.resolve(&reference).is_err());
}
