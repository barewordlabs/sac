mod common;

use common::{Archive, PROFILE, blobs, create, damage, large, reference, titled};
use sac_registry::{
    Annotation, DEFAULT_MAX_BYTES, Error, Query, Reference, Registry, Release, upgrade,
};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, Barrier},
    time::Duration,
};
use tempfile::TempDir;

fn references(releases: &[Release]) -> Vec<&str> {
    releases.iter().map(|row| row.reference.as_str()).collect()
}

fn open(root: &Path) -> Registry {
    Registry::open(root.join("registry"), DEFAULT_MAX_BYTES).unwrap()
}

#[test]
fn exact_downloads_share_blobs_across_versions() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let first = large(0);
    let second = large(1);
    let a = registry
        .publish(&reference("1"), Some(PROFILE), first.as_slice())
        .unwrap();
    let before = blobs(root.path()).len();
    assert!(before > 8, "{before} blobs");
    let b = registry
        .publish(&reference("2"), None, second.as_slice())
        .unwrap();
    let added = blobs(root.path()).len() - before;
    assert!(added * 2 < before, "{added} new blobs after {before}");
    assert_ne!(a.artifact.snapshot_id, b.artifact.snapshot_id);
    assert_eq!(
        a.artifact.annotations["sac.registry.title"],
        Annotation::Text("Sample".into())
    );

    // The same objects in another encoding keep their identity and own bytes.
    let compressed = Archive {
        nodes: 3000,
        edit: 1,
        compression: 3,
        ..Archive::default()
    }
    .build();
    let c = registry
        .publish(&reference("3"), Some(PROFILE), compressed.as_slice())
        .unwrap();
    assert_eq!(b.artifact.snapshot_id, c.artifact.snapshot_id);
    assert_ne!(b.artifact.sha256, c.artifact.sha256);

    // Another process that only reads sees the same releases.
    let reader = open(root.path());
    for (version, bytes) in [("1", &first), ("2", &second), ("3", &compressed)] {
        let destination = root.path().join(format!("archive-{version}.sac"));
        let release = reader.fetch(&reference(version), &destination).unwrap();
        assert!(fs::read(&destination).unwrap() == **bytes);
        assert!(matches!(
            reader.fetch(&reference(version), &destination),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
        ));
        let mut source = reader.archive(&release.artifact.sha256).unwrap();
        for start in [0, 100, 122, bytes.len() / 2 + 3, bytes.len() - 700] {
            source.seek(SeekFrom::Start(start as u64)).unwrap();
            let mut range = vec![0; 700];
            source.read_exact(&mut range).unwrap();
            assert!(range == bytes[start..start + 700]);
        }
        assert_eq!(source.seek(SeekFrom::End(0)).unwrap(), bytes.len() as u64);
        assert_eq!(source.read(&mut [0; 8]).unwrap(), 0);
        assert!(source.seek(SeekFrom::Current(-1 << 40)).is_err());
    }
    assert!(matches!(
        reader.publish(&reference("4"), None, first.as_slice()),
        Err(Error::Invalid(_))
    ));
    let report = reader.verify().unwrap();
    assert!(report.problems.is_empty());
    assert_eq!((report.releases, report.archives), (3, 3));
}

#[test]
fn invalid_archives_and_profiles_leave_nothing_behind() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let valid = titled("Valid");
    let mut attempts: Vec<(Vec<u8>, Option<&str>)> = vec![
        (b"broken".to_vec(), None),
        (valid[..valid.len() - 8].to_vec(), None),
        ([&valid[..], &[0; 8]].concat(), None),
        (valid.clone(), Some("absent.profile")),
    ];
    // Damage in a frame header, in a payload and in the trailer.
    for at in [140, valid.len() / 2, valid.len() - 20] {
        let mut damaged = valid.clone();
        damaged[at] ^= 1;
        attempts.push((damaged, None));
    }
    for (bytes, profile) in attempts {
        assert!(
            registry
                .publish(&reference("1"), profile, bytes.as_slice())
                .is_err()
        );
    }
    assert!(blobs(root.path()).is_empty());
    let staging = root.path().join("registry/staging");
    assert_eq!(fs::read_dir(staging).unwrap().count(), 0);
    let small = Registry::create(root.path().join("registry"), 4096).unwrap();
    assert!(matches!(
        small.publish(&reference("1"), None, valid.as_slice()),
        Err(Error::Limit(_))
    ));
}

/// Frames that the snapshot does not reach are stored too, so they must be
/// valid, but they do not make an archive unacceptable.
#[test]
fn unreachable_frames_are_kept_and_checked() {
    use sac::{ObjectStore, v1::SealedWriter};
    let mut writer = SealedWriter::new(Vec::new()).unwrap();
    writer.set_compression_level(0);
    let spare = writer.put(7, 1, &common::noise(1, 5000), &[]).unwrap();
    let directory = writer.put(3, 1, &[0x80], &[]).unwrap();
    let snapshot = sac::resources::snapshot(&mut writer, directory, vec![], vec![]).unwrap();
    let bytes = writer.finish(snapshot).unwrap();
    assert!(bytes.len() > 5000);
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let path = root.path().join("spare.sac");
    fs::write(&path, &bytes).unwrap();
    registry
        .publish_file(&reference("1"), None, &path, &[])
        .unwrap();
    let output = root.path().join("output.sac");
    registry.fetch(&reference("1"), &output).unwrap();
    assert!(fs::read(output).unwrap() == bytes);
    let mut damaged = bytes;
    damaged[spare.address.offset as usize + 3000] ^= 1;
    fs::write(&path, damaged).unwrap();
    assert!(
        registry
            .publish_file(&reference("2"), None, &path, &[])
            .is_err()
    );
    // The original stays, and nothing remains in staging.
    assert!(path.exists());
    let staging = root.path().join("registry/staging");
    assert_eq!(fs::read_dir(staging).unwrap().count(), 0);
}

#[test]
fn concurrent_publishers_agree_on_one_release() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let version = reference("1");
    let barrier = Arc::new(Barrier::new(4));
    let candidates: Vec<_> = ["First", "Second", "First", "Second"]
        .map(|title| {
            let (registry, version, barrier) = (registry.clone(), version.clone(), barrier.clone());
            std::thread::spawn(move || {
                let bytes = titled(title);
                barrier.wait();
                registry.publish(&version, None, bytes.as_slice())
            })
        })
        .map(|thread| thread.join().unwrap())
        .into();
    let winner = registry.resolve(&version).unwrap();
    let won = candidates
        .iter()
        .filter(|row| matches!(row, Ok(release) if *release == winner))
        .count();
    let lost = candidates
        .iter()
        .filter(|row| matches!(row, Err(Error::Conflict(_))))
        .count();
    assert_eq!((won, lost), (2, 2));
    assert!(registry.verify().unwrap().problems.is_empty());
}

#[test]
fn reading_never_creates_a_registry() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("registry");
    assert!(matches!(
        Registry::open(&path, DEFAULT_MAX_BYTES),
        Err(Error::NoRegistry(_))
    ));
    assert!(!path.exists());
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        Registry::open(&path, DEFAULT_MAX_BYTES),
        Err(Error::NoRegistry(_))
    ));
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    create(root.path());
    assert!(
        open(root.path())
            .list(&Query::default())
            .unwrap()
            .releases
            .is_empty()
    );
    fs::write(path.join("format"), "sac.registry.store/v3\n").unwrap();
    assert!(matches!(
        Registry::open(&path, DEFAULT_MAX_BYTES),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn catalogs_page_filter_and_survive_damaged_records() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = titled("Listed");
    let other = Archive {
        tags: &["x64"],
        ..Archive::default()
    }
    .build();
    let mut all = Vec::new();
    for (namespace, name) in [("a", "one"), ("a", "two"), ("a-b", "one"), ("b", "con")] {
        for version in ["1", "1.", "2"] {
            let reference = Reference::new(namespace, name, version).unwrap();
            let bytes = if version == "2" { &other } else { &bytes };
            registry
                .publish(&reference, None, bytes.as_slice())
                .unwrap();
            all.push(reference.to_string());
        }
    }
    let collect = |query: Query| {
        let mut query = query;
        let mut found = Vec::new();
        let mut pages = 0;
        loop {
            let page = registry.list(&query).unwrap();
            assert!(page.damaged.is_empty());
            found.extend(references(&page.releases).into_iter().map(str::to_owned));
            pages += 1;
            match page.next {
                Some(next) => query.after = Some(next),
                None => return (found, pages),
            }
        }
    };
    assert_eq!(collect(Query::default()), (all.clone(), 1));
    for limit in [1, 5, 12] {
        let query = Query {
            limit: Some(limit),
            ..Query::default()
        };
        assert_eq!(collect(query), (all.clone(), 12usize.div_ceil(limit)));
    }
    for prefix in [
        "a", "a/", "a/t", "a/two@", "a/two@1", "a/two@1.", "b/con@2", "c", "@",
    ] {
        let expected: Vec<_> = all
            .iter()
            .filter(|row| row.starts_with(prefix))
            .cloned()
            .collect();
        let query = Query {
            prefix: Some(prefix.into()),
            limit: Some(2),
            ..Query::default()
        };
        assert_eq!(collect(query).0, expected, "{prefix}");
    }
    let tagged = Query {
        tag: Some("x64".into()),
        profile: Some(PROFILE.into()),
        version: Some(1),
        ..Query::default()
    };
    assert_eq!(collect(tagged.clone()).0.len(), 4);
    let absent = Query {
        version: Some(2),
        ..tagged
    };
    assert!(collect(absent).0.is_empty());
    for invalid in [
        Query {
            version: Some(1),
            ..Query::default()
        },
        Query {
            limit: Some(0),
            ..Query::default()
        },
        Query {
            after: Some("nonsense".into()),
            ..Query::default()
        },
    ] {
        assert!(matches!(registry.list(&invalid), Err(Error::Invalid(_))));
    }

    fs::write(
        root.path().join("registry/releases/+a+/+two+/+1+"),
        b"not a record",
    )
    .unwrap();
    let page = registry.list(&Query::default()).unwrap();
    assert_eq!(page.damaged, ["a/two@1"]);
    assert_eq!(page.releases.len(), 11);
    let report = registry.verify().unwrap();
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].kind, "release");
    // Collection refuses to guess which blobs a damaged record needs.
    assert!(registry.collect(Duration::ZERO, false).is_err());
}

#[test]
fn damaged_and_missing_blobs_are_reported_and_repaired() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = large(0);
    let release = registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    let stored = blobs(root.path());
    damage(&stored[0]);
    fs::remove_file(&stored[1]).unwrap();
    fs::write(&stored[2], b"short").unwrap();
    let reader = open(root.path());
    let report = reader.verify().unwrap();
    assert_eq!(report.problems.len(), 3);
    assert!(
        report
            .problems
            .iter()
            .all(|row| row.kind == "blob" && row.releases == ["tests/investigation@1"])
    );
    let output = root.path().join("output.sac");
    assert!(reader.fetch(&reference("1"), &output).is_err());
    assert!(!output.exists());

    assert_eq!(
        registry
            .publish(&reference("1"), None, bytes.as_slice())
            .unwrap(),
        release
    );
    assert!(reader.verify().unwrap().problems.is_empty());
    reader.fetch(&reference("1"), &output).unwrap();
    assert!(fs::read(output).unwrap() == bytes);

    // A lost layout is a problem of its own, and has the same remedy.
    let layout = root
        .path()
        .join("registry/archives")
        .join(&release.artifact.sha256);
    fs::write(&layout, b"{}").unwrap();
    assert_eq!(reader.verify().unwrap().problems[0].kind, "archive");
    registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    assert!(reader.verify().unwrap().problems.is_empty());
}

#[test]
fn deletion_reserves_the_name_and_collection_frees_the_space() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let (first, second) = (large(0), large(1));
    registry
        .publish(&reference("1"), None, first.as_slice())
        .unwrap();
    let only_first = blobs(root.path());
    registry
        .publish(&reference("2"), None, second.as_slice())
        .unwrap();
    let both = blobs(root.path());
    registry.delete(&reference("2")).unwrap();
    for result in [
        registry.resolve(&reference("2")),
        registry.delete(&reference("2")),
        registry.fetch(&reference("2"), root.path().join("gone.sac")),
    ] {
        assert!(matches!(result, Err(Error::Deleted(_))));
    }
    let page = registry.list(&Query::default()).unwrap();
    assert_eq!(references(&page.releases), ["tests/investigation@1"]);

    // Recent files stay, and a dry run changes nothing.
    let report = registry.collect(Duration::from_secs(3600), false).unwrap();
    assert_eq!((report.archives, report.blobs), (0, 0));
    let planned = registry.collect(Duration::ZERO, true).unwrap();
    assert_eq!(blobs(root.path()), both);
    let done = registry.collect(Duration::ZERO, false).unwrap();
    assert_eq!(done.archives, 1);
    assert_eq!(done.blobs as usize, both.len() - only_first.len());
    assert_eq!((planned.blobs, planned.bytes), (done.blobs, done.bytes));
    assert_eq!(blobs(root.path()), only_first);
    assert!(registry.verify().unwrap().problems.is_empty());

    // The deleted coordinate accepts its original bytes and no others.
    assert!(matches!(
        registry.publish(&reference("2"), None, titled("Other").as_slice()),
        Err(Error::Conflict(_))
    ));
    let restored = registry
        .publish(&reference("2"), None, second.as_slice())
        .unwrap();
    assert_eq!(registry.resolve(&reference("2")).unwrap(), restored);
    assert_eq!(blobs(root.path()), both);
}

#[test]
fn republishing_a_deleted_signed_release_preserves_prior_signatures() {
    use sac_registry::trust::{Policy, SigningKey};
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let key1 = SigningKey::generate().unwrap();
    let key2 = SigningKey::generate().unwrap();
    let pub1 = key1.public();
    let pub2 = key2.public();
    registry
        .set_publishers(|policy| {
            policy.allow("*".parse().unwrap(), [pub1, pub2]);
            Ok(())
        })
        .unwrap();
    let archive = titled("SignedDeleted");
    let coordinate = reference("9");
    let first = registry
        .publish_signed(&coordinate, None, archive.as_slice(), &[key1])
        .unwrap();
    assert_eq!(first.signatures.len(), 1);
    registry.delete(&coordinate).unwrap();
    assert!(matches!(
        registry.resolve(&coordinate),
        Err(Error::Deleted(_))
    ));
    // Re-publish with a second key: must restore the release AND preserve key1's signature.
    let restored = registry
        .publish_signed(&coordinate, None, archive.as_slice(), &[key2])
        .unwrap();
    let signers = restored.signers().unwrap();
    assert!(
        signers.contains(&pub1),
        "prior signature was lost on restore"
    );
    assert!(
        signers.contains(&pub2),
        "new signature was missing on restore"
    );
    assert_eq!(registry.resolve(&coordinate).unwrap(), restored);
    // Trust policy requiring ONLY key1 still accepts the restored release.
    let policy_k1 = Policy::for_keys([pub1]);
    assert_eq!(policy_k1.check(&restored).unwrap(), Some(pub1));
}

#[test]
fn a_new_writer_removes_what_an_interrupted_one_left() {
    let root = TempDir::new().unwrap();
    create(root.path());
    let left = root.path().join("registry/staging/.tmpAbandoned");
    fs::write(&left, vec![0; 4096]).unwrap();
    open(root.path());
    assert!(left.exists(), "a reader must not change the registry");
    // An active writer in another process keeps its files.
    let lock = File::open(root.path().join("registry/lock"));
    let lock = lock.or_else(|_| File::create(root.path().join("registry/lock")));
    let lock = lock.unwrap();
    lock.lock_shared().unwrap();
    create(root.path());
    assert!(left.exists());
    drop(lock);
    create(root.path());
    assert!(!left.exists());
}

/// Write a release as version 1 did: one file per frame body.
fn write_version_1(root: &Path, reference: &str, release: &Release, archive: &[u8]) {
    let le32 = |at: usize| u32::from_le_bytes(archive[at..at + 4].try_into().unwrap()) as usize;
    let digest = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    for name in ["objects", "archives", "releases", "staging"] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    let mut parts = Vec::new();
    let mut inline = archive[..128].to_vec();
    let mut at = 128;
    while at < archive.len() - 160 {
        let children = usize::from(u16::from_le_bytes([archive[at + 6], archive[at + 7]]));
        let stored = le32(at + 8);
        let span = (56 + stored + 12 * children + 7) & !7;
        inline.extend_from_slice(&archive[at..at + 56]);
        parts.push(serde_json::json!({"kind": "Inline", "hex": hex::encode(&inline)}));
        let object = hex::encode(&archive[at + 16..at + 48]);
        let body = &archive[at + 56..at + 56 + stored];
        let sha256 = digest(body);
        fs::create_dir_all(root.join("objects").join(&object)).unwrap();
        fs::write(root.join("objects").join(&object).join(&sha256), body).unwrap();
        parts.push(serde_json::json!({
            "kind": "Blob", "object": object, "sha256": sha256, "bytes": stored,
        }));
        inline = archive[at + 56 + stored..at + span].to_vec();
        at += span;
    }
    inline.extend_from_slice(&archive[at..]);
    parts.push(serde_json::json!({"kind": "Inline", "hex": hex::encode(&inline)}));
    let layout = serde_json::json!({
        "format": "sac.registry.layout/v1", "artifact": release.artifact, "parts": parts,
    });
    fs::write(
        root.join("archives").join(&release.artifact.sha256),
        layout.to_string(),
    )
    .unwrap();
    let release = Release {
        reference: reference.into(),
        ..release.clone()
    };
    let key = digest(format!("SAC registry release v1\0{reference}").as_bytes());
    fs::write(
        root.join("releases").join(key),
        serde_json::to_vec(&release).unwrap(),
    )
    .unwrap();
}

#[test]
fn version_1_registries_upgrade_in_place() {
    let scratch = TempDir::new().unwrap();
    let bytes = [titled("First"), titled("Second")];
    let described = create(scratch.path());
    let releases = [0, 1].map(|index: usize| {
        described
            .publish(
                &reference(&index.to_string()),
                Some(PROFILE),
                bytes[index].as_slice(),
            )
            .unwrap()
    });
    let root = TempDir::new().unwrap();
    let path = root.path().join("registry");
    // Two of the three releases share one archive.
    for (name, index) in [("old/a@1", 0), ("old/a@2", 1), ("old/b@1", 0)] {
        write_version_1(&path, name, &releases[index], &bytes[index]);
    }
    for result in [
        Registry::open(&path, DEFAULT_MAX_BYTES),
        Registry::create(&path, DEFAULT_MAX_BYTES),
    ] {
        assert!(matches!(result, Err(Error::Invalid(text)) if text.contains("upgrade")));
    }
    let report = upgrade(&path, DEFAULT_MAX_BYTES).unwrap();
    assert_eq!((report.upgraded, report.releases), (true, 3));
    let registry = open(root.path());
    let page = registry.list(&Query::default()).unwrap();
    assert_eq!(
        references(&page.releases),
        ["old/a@1", "old/a@2", "old/b@1"]
    );
    for (index, name) in [(0, "old/a@1"), (1, "old/a@2"), (0, "old/b@1")] {
        let output = root.path().join(format!("{}.sac", name.replace('/', "-")));
        registry.fetch(&name.parse().unwrap(), &output).unwrap();
        assert!(fs::read(output).unwrap() == bytes[index]);
    }
    assert!(registry.verify().unwrap().problems.is_empty());
    let report = create(root.path()).collect(Duration::ZERO, true).unwrap();
    assert_eq!((report.archives, report.blobs), (0, 0));
    assert!(
        fs::read_dir(path.join("objects"))
            .unwrap()
            .all(|entry| entry.unwrap().file_name().len() == 2)
    );
    assert!(!upgrade(&path, DEFAULT_MAX_BYTES).unwrap().upgraded);
}

#[test]
fn verify_reports_all_releases_sharing_a_damaged_blob_and_coordinates_with_collect() {
    let root = TempDir::new().unwrap();
    let registry = create(root.path());
    let bytes = titled("Shared archive payload");
    registry
        .publish(&reference("1"), None, bytes.as_slice())
        .unwrap();
    registry
        .publish(&reference("2"), None, bytes.as_slice())
        .unwrap();

    // Concurrent verify (read-only handle) and collect (exclusive lock) never race.
    let ro = open(root.path());
    let wr = create(root.path());
    std::thread::scope(|scope| {
        let v = scope.spawn(|| {
            for _ in 0..8 {
                assert!(ro.verify().unwrap().problems.is_empty());
            }
        });
        let c = scope.spawn(|| {
            for _ in 0..8 {
                wr.collect(Duration::ZERO, false).unwrap();
            }
        });
        v.join().unwrap();
        c.join().unwrap();
    });

    // Corrupt one blob file and confirm verify names both affected releases.
    let objects = root.path().join("registry/objects");
    let blob_path = fs::read_dir(&objects)
        .unwrap()
        .flat_map(|e| fs::read_dir(e.unwrap().path()).unwrap())
        .map(|e| e.unwrap().path())
        .find(|p| p.is_file())
        .expect("at least one stored blob");
    let mut data = fs::read(&blob_path).unwrap();
    data[0] ^= 0xff;
    fs::write(&blob_path, &data).unwrap();
    let report = ro.verify().unwrap();
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].kind, "blob");
    assert_eq!(
        report.problems[0].releases,
        [reference("1").to_string(), reference("2").to_string()]
    );
}
