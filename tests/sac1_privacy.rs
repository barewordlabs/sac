#![cfg(feature = "privacy-age")]
use age::secrecy::ExposeSecret;
use sac::v1::{
    Error, MemoryStore,
    privacy::{self, PrivacyLimits},
    resources::ArchiveBuilder,
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
fn inner(path: &Path) -> Vec<u8> {
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .add_file(
            &[b"notes.txt".to_vec()],
            b"names, comments and exact source",
        )
        .unwrap();
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
    let bytes = store.as_bytes().to_vec();
    fs::write(path, &bytes).unwrap();
    bytes
}
/// A well-formed wrapper around any ciphertext and capability version.
fn outer(ciphertext: &[u8], version: u32, extra: bool) -> Vec<u8> {
    use sac::v1::resources::{self, Feature};
    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .add_file(&[b"payload.age".to_vec()], ciphertext)
        .unwrap();
    if extra {
        builder
            .add_file(&[b"hidden".to_vec()], b"unexpected")
            .unwrap();
    }
    let root = builder.directory_root().unwrap();
    drop(builder);
    let feature = Feature {
        scope: None,
        id: "sac.privacy.age".into(),
        version,
        required: false,
    };
    let snapshot = resources::snapshot(&mut store, root, vec![], vec![feature]).unwrap();
    store.publish(snapshot).unwrap();
    store.as_bytes().to_vec()
}
fn write_private(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
fn identity(dir: &Path, name: &str) -> (String, PathBuf) {
    let key = age::pq::Identity::generate();
    let path = dir.join(name);
    write_private(
        &path,
        &format!(
            "# external test identity\n{}\n",
            key.to_string().expose_secret()
        ),
    );
    (key.to_public().to_string(), path)
}
#[test]
fn standard_age_roundtrip_preserves_entire_sealed_stream_and_no_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "identity");
    privacy::wrap_file(
        d.join("inner.sac"),
        d.join("private.sac"),
        std::slice::from_ref(&recipient),
        PrivacyLimits::default(),
    )
    .unwrap();
    let wrapped = fs::read(d.join("private.sac")).unwrap();
    assert!(!wrapped.windows(5).any(|w| w == b"names"));
    privacy::open_file(
        d.join("private.sac"),
        d.join("opened.sac"),
        std::slice::from_ref(&key),
        PrivacyLimits::default(),
    )
    .unwrap();
    assert_eq!(fs::read(d.join("opened.sac")).unwrap(), original);
    assert!(
        privacy::open_file(
            d.join("private.sac"),
            d.join("opened.sac"),
            &[key],
            PrivacyLimits::default()
        )
        .is_err()
    );
    assert!(
        privacy::wrap_file(
            d.join("inner.sac"),
            d.join("private.sac"),
            &[recipient],
            PrivacyLimits::default()
        )
        .is_err()
    );
    assert_eq!(fs::read(d.join("private.sac")).unwrap(), wrapped);
    assert_eq!(fs::read(d.join("inner.sac")).unwrap(), original);
    assert!(!fs::read_dir(d).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".sac1-private-")
    }));
}
#[test]
fn wrong_key_bad_shape_and_quotas_publish_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, _) = identity(d, "right");
    let (_, wrong) = identity(d, "wrong");
    privacy::wrap_file(
        d.join("inner.sac"),
        d.join("private.sac"),
        std::slice::from_ref(&recipient),
        PrivacyLimits::default(),
    )
    .unwrap();
    assert!(
        privacy::open_file(
            d.join("private.sac"),
            d.join("wrong.sac"),
            std::slice::from_ref(&wrong),
            PrivacyLimits::default()
        )
        .is_err()
    );
    assert!(
        privacy::open_file(
            d.join("inner.sac"),
            d.join("badshape.sac"),
            &[wrong],
            PrivacyLimits::default()
        )
        .is_err()
    );
    for (name, mut limits) in [
        ("input", PrivacyLimits::default()),
        ("output", PrivacyLimits::default()),
        ("temp", PrivacyLimits::default()),
        ("time", PrivacyLimits::default()),
        ("nesting", PrivacyLimits::default()),
    ] {
        match name {
            "input" => limits.max_input_bytes = 1,
            "output" => limits.max_output_bytes = 1,
            "temp" => limits.max_temp_bytes = 1,
            "time" => limits.resources.max_elapsed = Duration::ZERO,
            _ => limits.max_nesting = 0,
        }
        assert!(
            privacy::wrap_file(
                d.join("inner.sac"),
                d.join(name),
                std::slice::from_ref(&recipient),
                limits
            )
            .is_err(),
            "{name}"
        );
        assert!(!d.join(name).exists());
    }
    assert!(!d.join("wrong.sac").exists());
    assert!(!d.join("badshape.sac").exists());
    assert_eq!(fs::read(d.join("inner.sac")).unwrap(), original);
}
#[test]
fn age_ciphertext_is_independently_decryptable_and_nested_wrappers_rejected() {
    use sac::v1::{
        NativeReader,
        resources::{ArchiveReader, Limits},
    };
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "key");
    privacy::wrap_file(
        d.join("inner.sac"),
        d.join("private.sac"),
        std::slice::from_ref(&recipient),
        PrivacyLimits::default(),
    )
    .unwrap();
    let source = NativeReader::open(d.join("private.sac")).unwrap();
    let reader = ArchiveReader::open(
        &source,
        source.reader().snapshot().unwrap(),
        Limits::default(),
    )
    .unwrap();
    let (_, ciphertext) = reader
        .read_file_bounded(&[b"payload.age".to_vec()], 1 << 20)
        .unwrap()
        .unwrap();
    let identity = fs::read_to_string(key)
        .unwrap()
        .lines()
        .find(|l| !l.starts_with('#'))
        .unwrap()
        .parse::<age::pq::Identity>()
        .unwrap();
    assert_eq!(age::decrypt(&identity, &ciphertext).unwrap(), original);
    assert!(
        privacy::wrap_file(
            d.join("private.sac"),
            d.join("nested.sac"),
            &[recipient],
            PrivacyLimits::default()
        )
        .is_err()
    );
    assert!(!d.join("nested.sac").exists());
}

#[test]
fn multi_extent_payload_and_header_budget() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let mut store = MemoryStore::sealed();
    // Deterministic incompressible bytes force ciphertext across extent chunks.
    let mut bytes = vec![0u8; 700_000];
    for (i, chunk) in bytes.chunks_mut(32).enumerate() {
        let hash = blake3::hash(&(i as u64).to_le_bytes());
        chunk.copy_from_slice(&hash.as_bytes()[..chunk.len()]);
    }
    let mut builder = ArchiveBuilder::new(&mut store);
    builder.add_file(&[b"bytes".to_vec()], &bytes).unwrap();
    let snapshot = builder.finish().unwrap();
    store.publish(snapshot).unwrap();
    let expected = store.as_bytes();
    assert!(expected.len() > 512_000);
    fs::write(d.join("large.sac"), expected).unwrap();
    let (recipient, key) = identity(d, "key");
    privacy::wrap_file(
        d.join("large.sac"),
        d.join("wrapped.sac"),
        &[recipient],
        PrivacyLimits::default(),
    )
    .unwrap();
    let small_header = PrivacyLimits {
        max_age_header_bytes: 8,
        ..Default::default()
    };
    assert!(
        privacy::open_file(
            d.join("wrapped.sac"),
            d.join("bad.sac"),
            std::slice::from_ref(&key),
            small_header
        )
        .is_err()
    );
    assert!(!d.join("bad.sac").exists());
    privacy::open_file(
        d.join("wrapped.sac"),
        d.join("opened.sac"),
        &[key],
        PrivacyLimits::default(),
    )
    .unwrap();
    assert_eq!(fs::read(d.join("opened.sac")).unwrap(), expected);
}
#[test]
fn valid_outer_wrapper_cannot_publish_invalid_decrypted_inner_or_extra_resource() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (recipient, key) = identity(d, "key");
    let recipient = recipient.parse::<age::pq::Recipient>().unwrap();
    for extra in [false, true] {
        let ciphertext = age::encrypt(&recipient, b"not a sealed SAC1 stream").unwrap();
        fs::write(d.join("malformed.sac"), outer(&ciphertext, 2, extra)).unwrap();
        assert!(
            privacy::open_file(
                d.join("malformed.sac"),
                d.join("opened.sac"),
                std::slice::from_ref(&key),
                PrivacyLimits::default()
            )
            .is_err()
        );
        assert!(!d.join("opened.sac").exists());
    }
}

/// The helper above makes wrappers that open, so its other uses fail for the
/// reason that they test.
#[test]
fn wrapper_versions_are_exact() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "key");
    let recipient = recipient.parse::<age::pq::Recipient>().unwrap();
    let ciphertext = age::encrypt(&recipient, &original).unwrap();
    let open = |version: u32| {
        let name = d.join(format!("version-{version}.sac"));
        fs::write(&name, outer(&ciphertext, version, false)).unwrap();
        let output = d.join(format!("opened-{version}.sac"));
        let keys = std::slice::from_ref(&key);
        let result = privacy::open_file(name, &output, keys, PrivacyLimits::default());
        assert_eq!(result.is_ok(), output.exists());
        result.map(|()| fs::read(output).unwrap())
    };
    assert_eq!(open(2).unwrap(), original);
    let error = open(1).unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
    assert!(error.to_string().contains("version 1"), "{error}");
    assert!(matches!(open(3), Err(Error::Corrupt(_))));
}

#[test]
fn classic_and_malformed_keys_are_refused_without_being_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "key");
    let wrap = |recipient: &str, output: &str| {
        privacy::wrap_file(
            d.join("inner.sac"),
            d.join(output),
            &[recipient.to_owned()],
            PrivacyLimits::default(),
        )
    };
    wrap(&recipient, "private.sac").unwrap();
    let classic = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let error = wrap(classic, "classic.sac").unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
    assert!(error.to_string().contains("privacy-keygen"), "{error}");
    let truncated = &recipient[..recipient.len() - 1];
    for text in [
        "",
        "age1",
        truncated,
        "age1yubikey1qdata",
        "ssh-ed25519 AAAA",
    ] {
        let error = wrap(text, "bad.sac").unwrap_err();
        assert!(matches!(error, Error::Corrupt(_)), "{text}: {error}");
    }
    let long = "age1pq1".to_owned() + &"q".repeat(5000);
    assert!(matches!(wrap(&long, "bad.sac"), Err(Error::Limit(_))));

    let secret = "QQPQGQ5ZSXN8";
    let identity = d.join("bad-identity");
    let open = |line: String| {
        write_private(&identity, &line);
        privacy::open_file(
            d.join("private.sac"),
            d.join("opened.sac"),
            std::slice::from_ref(&identity),
            PrivacyLimits::default(),
        )
        .unwrap_err()
    };
    let error = open(format!("# old key\nAGE-SECRET-KEY-1{secret}\n"));
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
    assert!(!error.to_string().contains(secret), "{error}");
    let error = open(format!("AGE-SECRET-KEY-PQ-1{secret}\n"));
    assert!(matches!(error, Error::Corrupt(_)), "{error}");
    assert!(!error.to_string().contains(secret), "{error}");
    for name in ["classic.sac", "bad.sac", "opened.sac"] {
        assert!(!d.join(name).exists(), "{name}");
    }
    drop(key);
}

/// Post-quantum recipients make large headers. A wrapper that this program
/// writes must also open under the same limits.
#[test]
fn every_permitted_recipient_can_open_the_wrapper() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "key");
    let keys = std::slice::from_ref(&key);
    let wrap = |count: usize, limits: &PrivacyLimits| {
        // Every occurrence gets its own stanza, whether or not keys repeat.
        let recipients = vec![recipient.clone(); count];
        let output = d.join(format!("{count}.sac"));
        let result = privacy::wrap_file(d.join("inner.sac"), &output, &recipients, limits.clone());
        assert_eq!(result.is_ok(), output.exists());
        result.map(|()| output)
    };
    let limits = PrivacyLimits::default();
    let small = PrivacyLimits {
        max_age_header_bytes: 4 << 10,
        ..PrivacyLimits::default()
    };
    for (count, limits) in [(limits.max_keys, &limits), (2, &small)] {
        let output = d.join(format!("opened-{count}.sac"));
        privacy::open_file(wrap(count, limits).unwrap(), &output, keys, limits.clone()).unwrap();
        assert_eq!(fs::read(output).unwrap(), original);
    }
    assert!(matches!(
        wrap(3, &small),
        Err(Error::Limit("age header bytes"))
    ));
}

#[test]
fn created_identities_are_private_new_files() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let key = d.join("created.key");
    let recipient = privacy::create_identity(&key).unwrap();
    assert!(recipient.starts_with("age1pq1"));
    let text = fs::read_to_string(&key).unwrap();
    assert!(text.starts_with(&format!("# public key: {recipient}\nAGE-SECRET-KEY-PQ-1")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(privacy::create_identity(&key).is_err());
    assert_eq!(fs::read_to_string(&key).unwrap(), text);
    let limits = PrivacyLimits::default;
    privacy::wrap_file(d.join("inner.sac"), d.join("w.sac"), &[recipient], limits()).unwrap();
    privacy::open_file(d.join("w.sac"), d.join("o.sac"), &[key], limits()).unwrap();
    assert_eq!(fs::read(d.join("o.sac")).unwrap(), original);
}

#[test]
fn production_cli_pack_wrap_open_verify_and_read() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let key = d.join("external.key");
    fs::write(d.join("notes.txt"), b"portable saved note").unwrap();
    let cli = std::env::var_os("SAC_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_sac").into());
    let run = |args: Vec<std::ffi::OsString>| {
        let output = Command::new(&cli).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    run(vec![
        "pack".into(),
        d.join("notes.txt").into(),
        d.join("inner.sac").into(),
    ]);
    let created = run(vec!["privacy-keygen".into(), key.clone().into()]);
    let created: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    let recipient = created["recipient"].as_str().unwrap().to_owned();
    let secret = fs::read_to_string(&key).unwrap();
    let secret = secret.lines().last().unwrap();
    assert!(!created.to_string().contains(secret));
    run(vec![
        "privacy-wrap".into(),
        d.join("inner.sac").into(),
        d.join("private.sac").into(),
        "--recipient".into(),
        recipient.into(),
    ]);
    run(vec![
        "privacy-open".into(),
        d.join("private.sac").into(),
        d.join("opened.sac").into(),
        "--identity".into(),
        key.into(),
    ]);
    assert_eq!(
        fs::read(d.join("inner.sac")).unwrap(),
        fs::read(d.join("opened.sac")).unwrap()
    );
    run(vec!["verify".into(), d.join("opened.sac").into()]);
    let read = run(vec![
        "read".into(),
        d.join("opened.sac").into(),
        "notes.txt".into(),
    ]);
    assert_eq!(read.stdout, b"portable saved note");
}

#[test]
fn outer_unreachable_plaintext_is_rejected() {
    use sac::v1::{
        ObjectStore, SealedWriter,
        resources::{self, Feature, Limits},
    };
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (recipient, key) = identity(d, "key");
    let mut store = MemoryStore::sealed();
    let ciphertext = age::encrypt(
        &recipient.parse::<age::pq::Recipient>().unwrap(),
        b"badinner",
    )
    .unwrap();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .add_file(&[b"payload.age".to_vec()], &ciphertext)
        .unwrap();
    let directory = builder.directory_root().unwrap();
    drop(builder);
    let snapshot = resources::snapshot(
        &mut store,
        directory,
        vec![],
        vec![Feature {
            scope: None,
            id: "sac.privacy.age".into(),
            version: 2,
            required: false,
        }],
    )
    .unwrap();
    let mut writer = SealedWriter::new(Vec::new()).unwrap();
    writer
        .put(7, 1, b"unreachable unencrypted content", &[])
        .unwrap();
    let copied =
        resources::copy_snapshot(&store, &mut writer, snapshot, Limits::default()).unwrap();
    let bytes = writer.finish(copied).unwrap();
    fs::write(d.join("outer.sac"), bytes).unwrap();
    let error = privacy::open_file(
        d.join("outer.sac"),
        d.join("opened.sac"),
        &[key],
        PrivacyLimits::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("unreachable frames"), "{error}");
    assert!(!d.join("opened.sac").exists());
}

#[cfg(unix)]
#[test]
fn open_file_refuses_group_or_world_readable_identity_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let original = inner(&d.join("inner.sac"));
    let (recipient, key) = identity(d, "key");
    privacy::wrap_file(
        d.join("inner.sac"),
        d.join("wrapped.sac"),
        &[recipient],
        PrivacyLimits::default(),
    )
    .unwrap();
    for mode in [0o640, 0o644, 0o604] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        let error = privacy::open_file(
            d.join("wrapped.sac"),
            d.join("opened.sac"),
            std::slice::from_ref(&key),
            PrivacyLimits::default(),
        )
        .unwrap_err();
        assert!(
            matches!(error, Error::Unsupported(_)),
            "mode {mode:o}: {error}"
        );
        assert!(!d.join("opened.sac").exists());
    }
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    privacy::open_file(
        d.join("wrapped.sac"),
        d.join("opened.sac"),
        &[key],
        PrivacyLimits::default(),
    )
    .unwrap();
    assert_eq!(fs::read(d.join("opened.sac")).unwrap(), original);
}
