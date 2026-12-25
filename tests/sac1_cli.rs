#![cfg(feature = "native")]
//! These tests spawn the production binary; they cover transport and installation.
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

#[cfg(unix)]
#[path = "support/terminal.rs"]
mod terminal;

fn command() -> Command {
    Command::new(
        std::env::var_os("SAC_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_sac").into()),
    )
}
fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    output
}
fn run(args: &[&std::ffi::OsStr]) -> Output {
    success(command().args(args).output().unwrap())
}
fn arg(path: &Path) -> &std::ffi::OsStr {
    path.as_os_str()
}
fn pack(source: &Path, archive: &Path) {
    run(&["pack".as_ref(), arg(source), arg(archive)]);
}
fn snapshot(archive: &Path) -> String {
    let output = run(&["inspect".as_ref(), arg(archive)]);
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["snapshot"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
#[cfg(unix)]
fn registry_dispatches_arguments_to_the_companion() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let companion = directory.path().join("sac-registry");
    fs::write(
        &companion,
        "#!/bin/sh\nprintf '%s\n' \"$SAC_REGISTRY_COMMAND\" \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&companion, fs::Permissions::from_mode(0o700)).unwrap();
    let output = success(
        command()
            .env("SAC_REGISTRY_BIN", companion)
            .args([
                "registry",
                "resolve",
                "team/demo@1",
                "--registry",
                "a directory",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(
        output.stdout,
        b"sac registry\nresolve\nteam/demo@1\n--registry\na directory\n"
    );
}

#[test]
fn version_and_remote_read_options_are_explicit() {
    let version = run(&["--version".as_ref()]);
    let expected = concat!("sac ", env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!(version.stdout, expected.as_bytes());
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("input.txt");
    let archive = directory.path().join("input.sac");
    fs::write(&source, b"content").unwrap();
    pack(&source, &archive);
    for (command_name, arguments) in [
        ("read", &["input.txt", "--token-env", "SAC_TEST_TOKEN"][..]),
        ("read", &["input.txt", "--token-env"]),
        ("verify", &["--token-env", "SAC_TEST_TOKEN"]),
    ] {
        let output = command()
            .arg(command_name)
            .arg(&archive)
            .args(arguments)
            .env("SAC_TEST_TOKEN", "secret")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("--token-env") && !error.contains("secret"));
    }
}

#[test]
fn inspect_reports_discovery_and_explicit_owner_validation() {
    use sac::cbor::{self, Value};
    use sac::resources::{self, Limits, Profile};
    use sac::v1::metadata::{MetadataEditor, PROFILE_ID};
    use sac::{MemoryStore, ObjectStore};

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/valid");
    let opaque = fixtures.join("required-profile-capability.sac");
    let inspect = |path: &Path, validate: bool| {
        let mut cmd = command();
        cmd.arg("inspect").arg(path);
        if validate {
            cmd.arg("--validate-profiles");
        }
        let output = cmd.output().unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), report)
    };
    for validate in [false, true] {
        let (ok, result) = inspect(&opaque, validate);
        assert!(ok);
        let p = &result["profiles"][0];
        assert_eq!(p["id"], "example.profile");
        assert_eq!(p["version"], 1);
        assert_eq!(p["root"].as_str().unwrap().len(), 64);
        assert_eq!(p["validation"], "unchecked");
        assert_eq!(result["features"][0]["scope"], "example.profile");
        assert_eq!(result["features"][0]["required"], true);
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("profile.sac");
    let mut store = MemoryStore::sealed();
    let directory = store.put(3, 1, &[0x80], &[]).unwrap();
    let base = resources::snapshot(&mut store, directory, vec![], vec![]).unwrap();
    let mut edit = MetadataEditor::open(&mut store, base, Limits::default()).unwrap();
    edit.set("example.title", &Value::text("title")).unwrap();
    let selected = edit.finish().unwrap();
    fs::write(
        &file,
        sac::pack_snapshot(&store, selected, Vec::new()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        inspect(&file, false).1["profiles"][0]["validation"],
        "unchecked"
    );
    let (ok, result) = inspect(&file, true);
    assert!(ok);
    assert_eq!(result["profiles"][0]["validation"], "valid");

    let mut builder = resources::ArchiveBuilder::new(&mut store);
    builder
        .add_file(&[b"example.title".to_vec()], &[0x18, 0x00])
        .unwrap();
    let invalid_values = builder.finish_directory().unwrap();
    let root_payload = &[0x81, 0x00][..];
    for (version, payload, child, state, success) in [
        (1, b"bad root".as_slice(), directory, "invalid", false),
        (1, root_payload, invalid_values, "invalid", false),
        (2, root_payload, directory, "unsupported", true),
    ] {
        let body = cbor::encode(&Value::Array(vec![
            Value::text(PROFILE_ID),
            Value::text("root"),
            Value::Uint(version.into()),
            Value::bytes(payload),
        ]));
        let root = store.put(8, 1, &body, &[child]).unwrap();
        let selected = resources::snapshot(
            &mut store,
            directory,
            vec![Profile {
                id: PROFILE_ID.into(),
                version,
                root,
            }],
            vec![],
        )
        .unwrap();
        fs::write(
            &file,
            sac::pack_snapshot(&store, selected, Vec::new()).unwrap(),
        )
        .unwrap();
        assert!(inspect(&file, false).0);
        let (ok, result) = inspect(&file, true);
        assert_eq!(ok, success);
        assert_eq!(result["profiles"][0]["validation"], state);
        assert!(result["profiles"][0]["detail"].is_string());
    }
}

#[test]
fn recovery_records_repair_real_sealed_and_live_archives_without_overwriting() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("input.bin");
    let mut state = 0x12345678u32;
    let data: Vec<u8> = (0..180_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    fs::write(&source, &data).unwrap();
    for live in [false, true] {
        let archive = tmp.path().join(format!("archive-{live}.sac"));
        let parity = tmp.path().join(format!("archive-{live}.sac.rr"));
        let repaired = tmp.path().join(format!("repaired-{live}.sac"));
        let mut args = vec!["pack".as_ref(), arg(&source), arg(&archive)];
        if live {
            args.push("--live".as_ref());
        }
        run(&args);
        let original = fs::read(&archive).unwrap();
        let original_snapshot = snapshot(&archive);
        run(&[
            "recovery".as_ref(),
            "create".as_ref(),
            arg(&archive),
            arg(&parity),
            "--block-size".as_ref(),
            "1024".as_ref(),
            "--redundancy-percent".as_ref(),
            "20".as_ref(),
        ]);
        assert_eq!(fs::read(&archive).unwrap(), original);
        let info = run(&["recovery".as_ref(), "inspect".as_ref(), arg(&parity)]);
        let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
        assert_eq!(info["parity_shards"], 20);
        let mut damaged = original.clone();
        damaged[..128].fill(0);
        damaged.truncate(damaged.len() - 81);
        fs::write(&archive, &damaged).unwrap();
        assert!(
            !command()
                .arg("verify")
                .arg(&archive)
                .output()
                .unwrap()
                .status
                .success()
        );
        let result = run(&[
            "recovery".as_ref(),
            "repair".as_ref(),
            arg(&archive),
            arg(&parity),
            arg(&repaired),
        ]);
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report["repaired_data_shards"].as_u64().unwrap() >= 2);
        assert_eq!(fs::read(&archive).unwrap(), damaged);
        assert_eq!(fs::read(&repaired).unwrap(), original);
        assert_eq!(snapshot(&repaired), original_snapshot);
        run(&["verify".as_ref(), arg(&repaired)]);
        let extracted = tmp.path().join(format!("extracted-{live}"));
        run(&["unpack".as_ref(), arg(&repaired), arg(&extracted)]);
        assert_eq!(fs::read(extracted.join("content/input.bin")).unwrap(), data);
        assert!(
            !command()
                .args(["recovery", "repair"])
                .arg(&archive)
                .arg(&parity)
                .arg(&repaired)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(fs::read(&repaired).unwrap(), original);
        let too_small = tmp.path().join(format!("too-small-{live}"));
        assert!(
            !command()
                .args(["recovery", "repair"])
                .arg(&archive)
                .arg(&parity)
                .arg(&too_small)
                .args(["--max-output-bytes", "1"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!too_small.exists());
        // Ordinary admission doesn't consult even a corrupt sidecar.
        fs::write(&parity, b"broken recovery record").unwrap();
        run(&["verify".as_ref(), arg(&repaired)]);
    }
}

#[test]
fn recovery_cli_exhausted_parity_never_installs_partial_output() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("input.sac");
    let parity = tmp.path().join("input.sac.rr");
    let destination = tmp.path().join("repaired.sac");
    fs::write(&archive, vec![71; 100 * 1024]).unwrap();
    run(&[
        "recovery".as_ref(),
        "create".as_ref(),
        arg(&archive),
        arg(&parity),
        "--block-size".as_ref(),
        "1024".as_ref(),
        "--redundancy-percent".as_ref(),
        "1".as_ref(),
    ]);
    let mut damaged = fs::read(&archive).unwrap();
    damaged[0] ^= 1;
    damaged[1024] ^= 1;
    fs::write(&archive, &damaged).unwrap();
    assert!(
        !command()
            .args(["recovery", "repair"])
            .arg(&archive)
            .arg(&parity)
            .arg(&destination)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!destination.exists());
    assert_eq!(fs::read(&archive).unwrap(), damaged);
    assert!(
        !command()
            .args(["recovery", "create"])
            .arg(&archive)
            .arg(&destination)
            .args(["--redundancy-percent", "101"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!destination.exists());
}

#[test]
fn embedded_recovery_cli_preserves_normal_reads_and_repairs_a_damaged_root() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("input.bin");
    let input = tmp.path().join("input.sac");
    let protected = tmp.path().join("protected.sac");
    let repaired = tmp.path().join("repaired.sac");
    fs::write(&source, b"single-file recovery with an independent profile").unwrap();
    pack(&source, &input);
    let original_snapshot = snapshot(&input);
    run(&[
        "recovery".as_ref(),
        "embed".as_ref(),
        arg(&input),
        arg(&protected),
        "--redundancy-percent".as_ref(),
        "20".as_ref(),
        "--block-size".as_ref(),
        "1024".as_ref(),
    ]);
    run(&["verify".as_ref(), arg(&protected)]);
    let info = run(&[
        "recovery".as_ref(),
        "inspect".as_ref(),
        arg(&protected),
        "--embedded".as_ref(),
    ]);
    let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(info["protected_snapshot"], original_snapshot);
    let before = tmp.path().join("before");
    run(&["unpack".as_ref(), arg(&protected), arg(&before)]);
    assert_eq!(
        fs::read(before.join("content/input.bin")).unwrap(),
        fs::read(&source).unwrap()
    );
    let mut damaged = fs::read(&protected).unwrap();
    damaged[..128].fill(0);
    let end = damaged.len();
    damaged[end - 128..].fill(0);
    fs::write(&protected, &damaged).unwrap();
    assert!(
        !command()
            .arg("verify")
            .arg(&protected)
            .output()
            .unwrap()
            .status
            .success()
    );
    run(&[
        "recovery".as_ref(),
        "repair".as_ref(),
        arg(&protected),
        arg(&repaired),
        "--embedded".as_ref(),
    ]);
    run(&["verify".as_ref(), arg(&repaired)]);
    assert_eq!(snapshot(&repaired), original_snapshot);
    assert_eq!(fs::read(&protected).unwrap(), damaged);
    assert!(
        !command()
            .args(["recovery", "repair"])
            .arg(&protected)
            .arg(&repaired)
            .arg("--embedded")
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[cfg(unix)]
fn host_raw_name() -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    // APFS rejects invalid UTF-8 names; the archive and CLI retain raw bytes.
    #[cfg(target_os = "macos")]
    let bytes = "🧰~".as_bytes().to_vec();
    #[cfg(not(target_os = "macos"))]
    let bytes = vec![0xff, b'~'];
    std::ffi::OsString::from_vec(bytes)
}

#[test]
fn sealed_cli_pack_list_verify_ranges_and_identity_preserving_compaction() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::create_dir(source.join("empty")).unwrap();
    fs::write(source.join("hello.txt"), b"hello from a real process").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../../outside", source.join("link")).unwrap();
        fs::write(source.join(host_raw_name()), b"raw name").unwrap();
    }
    let bytes: Vec<u8> = (0..(768 * 1024))
        .map(|n| ((n * 37 + n / 7919) % 251) as u8)
        .collect();
    fs::write(source.join("large.bin"), &bytes).unwrap();
    let archive = tmp.path().join("archive.sac");
    pack(&source, &archive);
    let listing = run(&["list".as_ref(), arg(&archive)]);
    let rows: Vec<serde_json::Value> = String::from_utf8(listing.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows.iter().any(|v| v["path"] == "hello.txt"));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert!(rows.iter().any(|v| v["path"] == "link"
            && v["kind"] == "symlink"
            && v["link_target_hex"] == hex::encode(b"../../outside")));
        assert!(
            rows.iter()
                .any(|v| v["path_hex"]
                    == serde_json::json!([hex::encode(host_raw_name().as_bytes())]))
        );
        let raw = host_raw_name();
        assert_eq!(
            run(&["read".as_ref(), arg(&archive), &raw]).stdout,
            b"raw name"
        );
    }
    assert!(
        rows.iter()
            .any(|v| v["path"] == "empty" && v["kind"] == "directory")
    );
    let verify = run(&["verify".as_ref(), arg(&archive)]);
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(report["physical"], "verified");
    assert_eq!(report["core"], "verified");
    let range = run(&[
        "read".as_ref(),
        arg(&archive),
        "large.bin".as_ref(),
        "--offset".as_ref(),
        "262130".as_ref(),
        "--length".as_ref(),
        "65536".as_ref(),
    ]);
    assert_eq!(range.stdout, bytes[262130..262130 + 65536]);
    let compact = tmp.path().join("compact.sac");
    run(&["compact".as_ref(), arg(&archive), arg(&compact)]);
    let streamed = run(&["compact".as_ref(), arg(&archive), "-".as_ref()]);
    assert_eq!(fs::read(&compact).unwrap(), streamed.stdout);
    assert_eq!(snapshot(&archive), snapshot(&compact));
    let destination = tmp.path().join("extracted");
    run(&["unpack".as_ref(), arg(&compact), arg(&destination)]);
    assert_eq!(
        fs::read(destination.join("content/hello.txt")).unwrap(),
        b"hello from a real process"
    );
    assert_eq!(
        fs::read(destination.join("content/large.bin")).unwrap(),
        bytes
    );
    assert!(destination.join("content/empty").is_dir());
    assert!(!destination.join("content/link").exists());
    assert!(destination.join("report.cbor").is_file());
}

#[test]
fn pipe_output_and_input_are_real_forward_streams() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), b"pipe roundtrip").unwrap();
    let packed = run(&["pack".as_ref(), arg(&source), "-".as_ref()]).stdout;
    assert!(packed.starts_with(b"SAC1"));
    assert_eq!(&packed[4..8], &[0; 4]);
    let destination = tmp.path().join("received");
    let mut child = command()
        .arg("unpack")
        .arg("-")
        .arg(&destination)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&packed).unwrap();
    success(child.wait_with_output().unwrap());
    assert_eq!(
        fs::read(destination.join("content/hello.txt")).unwrap(),
        b"pipe roundtrip"
    );
    let destination = tmp.path().join("truncated");
    let mut child = command()
        .arg("unpack")
        .arg("-")
        .arg(&destination)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&packed[..packed.len() - 1])
        .unwrap();
    assert!(!child.wait_with_output().unwrap().status.success());
    assert!(!destination.exists());
}

#[test]
fn no_clobber_includes_preexisting_empty_directory_and_symlink_destinations() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("value"), b"new").unwrap();
    let archive = tmp.path().join("archive.sac");
    pack(&source, &archive);
    let original = fs::read(&archive).unwrap();
    assert!(
        !command()
            .arg("pack")
            .arg(&source)
            .arg(&archive)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&archive).unwrap(), original);
    let destination = tmp.path().join("existing");
    fs::create_dir(&destination).unwrap();
    assert!(
        !command()
            .arg("unpack")
            .arg(&archive)
            .arg(&destination)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
    #[cfg(unix)]
    {
        let link = tmp.path().join("linked");
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        assert!(
            !command()
                .arg("unpack")
                .arg(&archive)
                .arg(&link)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
    }
}

#[test]
fn quotas_fail_without_publishing_partial_output() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("value"), vec![3u8; 8193]).unwrap();
    let archive = tmp.path().join("limited.sac");
    let output = command()
        .arg("pack")
        .arg(&source)
        .arg(&archive)
        .args(["--max-output-bytes", "1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!archive.exists());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "LimitExceeded");
    let archive = tmp.path().join("ok.sac");
    pack(&source, &archive);
    let destination = tmp.path().join("too-large");
    let output = command()
        .arg("unpack")
        .arg(&archive)
        .arg(&destination)
        .args(["--max-output-bytes", "8192"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!destination.exists());
    let output = command()
        .arg("verify")
        .arg(&archive)
        .args(["--max-input-bytes", "10"])
        .output()
        .unwrap();
    assert!(!output.status.success());

    let empty = tmp.path().join("many-empty");
    fs::create_dir(&empty).unwrap();
    for i in 0..8 {
        fs::write(empty.join(format!("empty-{i}")), b"").unwrap();
    }
    let archive = tmp.path().join("empty.sac");
    pack(&empty, &archive);
    let output = command()
        .arg("list")
        .arg(&archive)
        .args(["--max-output-bytes", "256"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.len() <= 256);
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "LimitExceeded");
}

#[test]
fn quotas_leave_failed_live_destinations_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("empty-source");
    fs::create_dir(&source).unwrap();
    let original = tmp.path().join("original.sac");
    pack(&source, &original);
    let original_bytes = fs::read(&original).unwrap();
    for operation in ["pack", "recover-live"] {
        let destination = tmp.path().join(format!("failed-{operation}.sac"));
        let mut child = command();
        child
            .arg(operation)
            .arg(if operation == "pack" {
                &source
            } else {
                &original
            })
            .arg(&destination);
        if operation == "pack" {
            child.arg("--live");
        }
        let output = child.args(["--max-output-bytes", "1"]).output().unwrap();
        assert!(
            !output.status.success(),
            "{operation} unexpectedly succeeded"
        );
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            error["error"]["code"], "LimitExceeded",
            "{operation}: {error}"
        );
        assert!(
            !destination.exists(),
            "{operation} exposed a partial live archive"
        );
        assert_eq!(fs::read(&original).unwrap(), original_bytes);
    }
    assert!(fs::read_dir(tmp.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".sac-")
    }));
}

#[test]
fn live_pack_recovers_into_fresh_incarnation_and_preserves_original() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("value"), b"durable").unwrap();
    let live = tmp.path().join("live.sac");
    run(&["pack".as_ref(), arg(&source), arg(&live), "--live".as_ref()]);
    let original = fs::read(&live).unwrap();
    let recovery = tmp.path().join("recovered.sac");
    run(&["recover-live".as_ref(), arg(&live), arg(&recovery)]);
    assert_eq!(fs::read(&live).unwrap(), original);
    assert_eq!(snapshot(&live), snapshot(&recovery));
    assert_ne!(&original[16..32], &fs::read(&recovery).unwrap()[16..32]);
    run(&["verify".as_ref(), arg(&recovery)]);
}

#[test]
fn compact_preserves_attestations_and_requires_explicit_local_attachment_removal() {
    use sac::v1::{Header, MemoryStore, ObjectStore, cbor::Value, resources};
    let tmp = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::new(Header::new([0; 16], [9; 16]));
    let mut builder = resources::ArchiveBuilder::new(&mut store);
    builder
        .add_file(&resources::path_from_str("value").unwrap(), b"kept")
        .unwrap();
    let snapshot = builder.finish().unwrap();
    let attestation = store
        .put(9, 1, &sac::v1::cbor::encode(&Value::Array(vec![])), &[])
        .unwrap();
    let local = store
        .put(
            8,
            1,
            &sac::v1::cbor::encode(&Value::Array(vec![
                Value::Text("test.local".into()),
                Value::Text("authority".into()),
                Value::Uint(1),
                Value::Bytes(b"local attachment".to_vec()),
            ])),
            &[],
        )
        .unwrap();
    let commit = resources::commit(&mut store, snapshot, Some(attestation), Some(local)).unwrap();
    store.publish_commit(commit).unwrap();
    let archive = tmp.path().join("local.sac");
    fs::write(&archive, store.as_bytes()).unwrap();
    let output = tmp.path().join("compact.sac");
    assert!(
        !command()
            .arg("compact")
            .arg(&archive)
            .arg(&output)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!output.exists());
    run(&[
        "compact".as_ref(),
        arg(&archive),
        arg(&output),
        "--strip-local".as_ref(),
    ]);
    let streamed = run(&[
        "compact".as_ref(),
        arg(&archive),
        "-".as_ref(),
        "--strip-local".as_ref(),
    ]);
    assert_eq!(fs::read(&output).unwrap(), streamed.stdout);
    let reader = sac::v1::NativeReader::open(&output).unwrap();
    let commit = reader.get(reader.root().unwrap().root).unwrap();
    let Value::Array(fields) = sac::v1::cbor::decode(&commit.bytes).unwrap() else {
        panic!()
    };
    assert_eq!(fields[2], Value::Null);
    let Value::Uint(index) = fields[1] else {
        panic!()
    };
    assert_eq!(
        reader.get(commit.children[index as usize]).unwrap().hash(),
        attestation.hash
    );
}

#[test]
fn compact_validates_resource_geometry_before_installing() {
    use sac::v1::{
        Header, MemoryStore, NativeReader, ObjectStore,
        cbor::{Value, encode},
        resources,
    };
    let tmp = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::new(Header::new([0; 16], [7; 16]));
    let chunk = store.put(7, 1, &[42; 16], &[]).unwrap();
    let extents = store
        .put(
            5,
            1,
            &encode(&Value::Array(vec![Value::Array(vec![
                Value::Uint(16),
                Value::Uint(0),
            ])])),
            &[chunk],
        )
        .unwrap();
    let directory = store
        .put(
            3,
            1,
            &encode(&Value::Array(vec![Value::Array(vec![
                Value::Bytes(b"short".to_vec()),
                Value::Uint(0),
                Value::Map(vec![]),
                Value::Array(vec![Value::Uint(17), Value::Uint(1), Value::Uint(0)]),
            ])])),
            &[extents],
        )
        .unwrap();
    let snapshot = resources::snapshot(&mut store, directory, vec![], vec![]).unwrap();
    store.publish(snapshot).unwrap();
    let archive = tmp.path().join("short.sac");
    fs::write(&archive, store.as_bytes()).unwrap();
    NativeReader::open(&archive).unwrap().validate().unwrap();

    let destination = tmp.path().join("sealed.sac");
    let result = command()
        .arg("compact")
        .arg(&archive)
        .arg(&destination)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("extent root length mismatch"),
        "{:?}",
        result
    );
    assert!(!destination.exists());
}

#[test]
fn recovery_of_a_torn_newest_slot_preserves_the_old_admitted_head() {
    use sac::v1::{Header, MemoryStore, resources};
    let tmp = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::new(Header::new([0; 16], [8; 16]));
    let mut b = resources::ArchiveBuilder::new(&mut store);
    b.add_file(&resources::path_from_str("value").unwrap(), b"old")
        .unwrap();
    let old = b.finish().unwrap();
    store.publish(old).unwrap();
    let mut b = resources::ArchiveBuilder::new(&mut store);
    b.add_file(&resources::path_from_str("value").unwrap(), b"new")
        .unwrap();
    let new = b.finish().unwrap();
    store.publish(new).unwrap();
    let mut bytes = store.as_bytes().to_vec();
    bytes[4096] ^= 1;
    let source = tmp.path().join("torn.sac");
    fs::write(&source, &bytes).unwrap();
    let output = tmp.path().join("recovered.sac");
    let report = run(&["recover-live".as_ref(), arg(&source), arg(&output)]);
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert!(
        !report["recovery_diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(&source).unwrap(), bytes);
    assert_eq!(
        run(&["read".as_ref(), arg(&output), "value".as_ref()]).stdout,
        b"old"
    );
    assert_eq!(snapshot(&output), old.hash.to_string());
}

#[test]
fn explicit_salvage_repairs_locator_damage_without_changing_snapshot_identity() {
    use sac::v1::ObjectStore;
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("source");
    fs::create_dir(&input).unwrap();
    let payload: Vec<u8> = (0..9000)
        .map(|n| ((n * 17 + n / 199) % 251) as u8)
        .collect();
    fs::write(input.join("value"), &payload).unwrap();
    let archive = tmp.path().join("intact.sac");
    pack(&input, &archive);
    let reader = sac::v1::NativeReader::open(&archive).unwrap();
    let root = reader.reader().snapshot().unwrap();
    let object = reader.get(root).unwrap();
    assert!(!object.children.is_empty());
    let mut bytes = fs::read(&archive).unwrap();
    let start = root.address.offset as usize;
    let stored = u32::from_le_bytes(bytes[start + 8..start + 12].try_into().unwrap()) as usize;
    bytes[start + 56 + stored..start + 56 + stored + 8].copy_from_slice(&0u64.to_le_bytes());
    let damaged = tmp.path().join("damaged.sac");
    fs::write(&damaged, &bytes).unwrap();
    assert!(
        !command()
            .arg("verify")
            .arg(&damaged)
            .output()
            .unwrap()
            .status
            .success()
    );
    let repaired = tmp.path().join("repaired.sac");
    run(&[
        "salvage".as_ref(),
        arg(&damaged),
        arg(&repaired),
        "--snapshot".as_ref(),
        root.hash.to_string().as_ref(),
    ]);
    assert_eq!(snapshot(&repaired), root.hash.to_string());
    assert_eq!(fs::read(&damaged).unwrap(), bytes);
    assert_eq!(
        run(&["read".as_ref(), arg(&repaired), "value".as_ref()]).stdout,
        payload
    );
    run(&["verify".as_ref(), arg(&repaired)]);
}

/// Intrinsically well-formed frames with intentionally wrong contextual links.
/// Raw frame construction deliberately bypasses application schema validation.
fn wrong_core_link(which: &str) -> Vec<u8> {
    use sac::v1::{
        CanonicalObject, ChunkAddress, ObjectRef, Preamble, Slot, Trailer,
        cbor::{self, Value},
    };
    let live = which == "local";
    let preamble = if live {
        Preamble::live([11; 16]).unwrap()
    } else {
        Preamble::sealed()
    };
    let mut bytes = vec![0; preamble.first_record_offset() as usize];
    bytes[..128].copy_from_slice(&preamble.encode());
    fn append(
        bytes: &mut Vec<u8>,
        kind: u16,
        body: Vec<u8>,
        children: Vec<ObjectRef>,
    ) -> ObjectRef {
        let object = CanonicalObject {
            kind,
            version: 1,
            bytes: body,
            children,
        };
        let canonical = object.canonical_bytes();
        let mut frame = vec![0; (56 + canonical.len() + 12 * object.children.len() + 7) & !7];
        frame[..4].copy_from_slice(b"SO1\0");
        frame[5] = 1;
        frame[6..8].copy_from_slice(&(object.children.len() as u16).to_le_bytes());
        frame[8..12].copy_from_slice(&(canonical.len() as u32).to_le_bytes());
        frame[12..16].copy_from_slice(&(canonical.len() as u32).to_le_bytes());
        frame[16..48].copy_from_slice(&object.hash().0);
        let mut crc = !0u32;
        for byte in &frame[..56] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ ((0u32.wrapping_sub(crc & 1)) & 0x82f63b78);
            }
        }
        frame[48..52].copy_from_slice(&(!crc).to_le_bytes());
        frame[56..56 + canonical.len()].copy_from_slice(&canonical);
        for (i, child) in object.children.iter().enumerate() {
            let at = 56 + canonical.len() + 12 * i;
            frame[at..at + 8].copy_from_slice(&child.address.offset.to_le_bytes());
            frame[at + 8..at + 12].copy_from_slice(&child.address.length.to_le_bytes());
        }
        let reference = ObjectRef {
            hash: object.hash(),
            address: ChunkAddress {
                offset: bytes.len() as u64,
                length: frame.len() as u32,
            },
        };
        bytes.extend(frame);
        reference
    }
    let directory = append(&mut bytes, 3, cbor::encode(&Value::Array(vec![])), vec![]);
    let bad = append(
        &mut bytes,
        7,
        b"not a catalogue or local profile".to_vec(),
        vec![],
    );
    let mut snapshot_children = vec![directory];
    let mut profiles = vec![];
    if which == "profile-version" || which == "profile-type" {
        let ty = if which == "profile-type" {
            "record"
        } else {
            "root"
        };
        let version = if which == "profile-version" { 1 } else { 2 };
        let root = append(
            &mut bytes,
            8,
            cbor::encode(&Value::Array(vec![
                Value::Text("test.profile".into()),
                Value::Text(ty.into()),
                Value::Uint(version),
                Value::Bytes(vec![]),
            ])),
            vec![],
        );
        snapshot_children.push(root);
        profiles.push(Value::Array(vec![
            Value::Text("test.profile".into()),
            Value::Uint(2),
            Value::Uint(1),
        ]));
    }
    let snapshot = append(
        &mut bytes,
        2,
        cbor::encode(&Value::Array(vec![
            Value::Uint(0),
            Value::Array(profiles),
            Value::Array(vec![]),
        ])),
        snapshot_children,
    );
    let mut children = vec![snapshot];
    let mut att = Value::Null;
    let mut local = Value::Null;
    if which == "attestation" {
        children.push(bad);
        att = Value::Uint(1);
    }
    if which.starts_with("attestation-") {
        let envelope = if which == "attestation-structure" {
            b"not COSE".to_vec()
        } else {
            let algorithm = if which == "attestation-unsupported" {
                7
            } else {
                18
            };
            let protected = Value::Map(vec![sac::cbor::MapEntry {
                key: Value::Uint(1),
                key_bytes: vec![1],
                value: Value::NInt(algorithm),
            }]);
            let payload = Value::Array(vec![
                Value::Text("sac.snapshot.v1".into()),
                Value::Text("release".into()),
                Value::Bytes(snapshot.hash.0.to_vec()),
            ]);
            let mut envelope = vec![0xd2];
            envelope.extend(cbor::encode(&Value::Array(vec![
                Value::Bytes(cbor::encode(&protected)),
                Value::Map(vec![]),
                Value::Bytes(cbor::encode(&payload)),
                Value::Bytes(vec![0; 64]),
            ])));
            envelope
        };
        children.push(append(
            &mut bytes,
            9,
            cbor::encode(&Value::Array(vec![Value::Bytes(envelope)])),
            vec![],
        ));
        att = Value::Uint(1);
    }
    if live {
        children.push(bad);
        local = Value::Uint(1);
    }
    let commit = append(
        &mut bytes,
        1,
        cbor::encode(&Value::Array(vec![Value::Uint(0), att, local])),
        children,
    );
    let trailer_offset = bytes.len() as u64;
    let trailer = Trailer {
        preamble_digest: preamble.digest(),
        generation: 1,
        committed_end: trailer_offset + 160,
        commit,
    };
    bytes.extend(trailer.encode());
    if live {
        let slot = Slot {
            preamble_digest: preamble.digest(),
            generation: 1,
            trailer_offset,
            trailer_digest: trailer.digest(),
        };
        bytes[8192..12288].copy_from_slice(&slot.encode());
    }
    bytes
}

#[test]
fn full_cli_verification_rejects_wrong_core_link_roles_and_profile_bindings() {
    let tmp = tempfile::tempdir().unwrap();
    for which in ["attestation", "local", "profile-version", "profile-type"] {
        let archive = tmp.path().join(format!("{which}.sac"));
        fs::write(&archive, wrong_core_link(which)).unwrap();
        let output = command().arg("verify").arg(&archive).output().unwrap();
        assert!(
            !output.status.success(),
            "accepted invalid {which}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let destination = tmp.path().join(format!("extract-{which}"));
        assert!(
            !command()
                .arg("unpack")
                .arg(&archive)
                .arg(&destination)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!destination.exists());
    }
}

#[test]
fn optional_attestation_failures_remain_visible_without_blocking_content_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    for (which, status) in [
        ("attestation-structure", "invalid"),
        ("attestation-unsupported", "unsupported"),
        ("attestation-unaccepted", "valid-structure"),
    ] {
        let archive = tmp.path().join(format!("{which}.sac"));
        fs::write(&archive, wrong_core_link(which)).unwrap();
        let output = run(&["verify".as_ref(), arg(&archive)]);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["core"], "verified");
        assert_eq!(report["trust"], "unaccepted");
        assert_eq!(report["attestations"][0]["structure"], status);
        assert_eq!(report["attestations"][0]["signature"], "unaccepted");
        let destination = tmp.path().join(format!("extract-{which}"));
        run(&["unpack".as_ref(), arg(&archive), arg(&destination)]);
        assert!(destination.join("content").is_dir());
    }
}

#[cfg(feature = "http")]
fn http_archive(
    bytes: Vec<u8>,
    change_version: bool,
) -> (
    String,
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<Vec<String>>,
) {
    use std::io::{Read, Write};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown = stop.clone();
    let join = std::thread::spawn(move || {
        let mut requests = Vec::new();
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 16384);
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            if request.starts_with("head ") {
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",bytes.len()).unwrap();
            } else {
                assert!(request.starts_with("get "));
                let range = request
                    .lines()
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .unwrap();
                let (start, end) = range.split_once('-').unwrap();
                let start: usize = start.parse().unwrap();
                let end: usize = end.parse().unwrap();
                assert!(start <= end && end < bytes.len());
                let version = if change_version { "v2" } else { "v1" };
                write!(stream,"HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{}\r\nETag: \"{version}\"\r\nConnection: close\r\n\r\n",end-start+1,bytes.len()).unwrap();
                let _ = stream.write_all(&bytes[start..=end]);
            }
            requests.push(request);
        }
        requests
    });
    (format!("http://{address}/archive.sac"), address, stop, join)
}

#[cfg(feature = "http")]
#[test]
fn http_cli_reads_actual_pinned_ranges_and_reports_separate_wire_statistics() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    let mut payload = vec![0; 131072];
    blake3::Hasher::new()
        .update(b"SAC1 HTTP CLI range fixture")
        .finalize_xof()
        .fill(&mut payload);
    fs::write(source.join("value"), &payload).unwrap();
    let archive = tmp.path().join("archive.sac");
    pack(&source, &archive);
    let (url, address, stop, join) = http_archive(fs::read(&archive).unwrap(), false);
    let output = command()
        .args([
            "read",
            &url,
            "value",
            "--offset",
            "32760",
            "--length",
            "65536",
            "--http-statistics",
        ])
        .output()
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::net::TcpStream::connect(address);
    let requests = join.join().unwrap();
    let output = success(output);
    assert_eq!(output.stdout, payload[32760..32760 + 65536]);
    let stats: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stats["schema"], "sac.http-statistics.v1");
    assert_eq!(stats["discovery_requests"], 1);
    assert!(stats["range_requests"].as_u64().unwrap() >= 2);
    assert!(stats["cache_hits"].as_u64().unwrap() > 0);
    assert_eq!(
        stats["range_requests"].as_u64().unwrap() + 1,
        requests.len() as u64
    );
    assert!(stats["cache_resident_bytes"].as_u64().unwrap() <= 1 << 20);
    assert!(requests[0].starts_with("head "));
    assert!(
        requests[1..]
            .iter()
            .all(|r| r.contains("if-match: \"v1\"") && r.contains("accept-encoding: identity"))
    );
}

#[cfg(feature = "http")]
#[test]
fn http_cli_rejects_changed_versions_and_large_sources_before_content_output() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("value"), b"original").unwrap();
    let archive = tmp.path().join("archive.sac");
    pack(&source, &archive);
    let bytes = fs::read(&archive).unwrap();
    for too_large in [false, true] {
        let (url, address, stop, join) = http_archive(bytes.clone(), !too_large);
        let mut process = command();
        process.args(["read", &url, "value"]);
        if too_large {
            process.args(["--max-input-bytes", "1"]);
        }
        let output = process.output().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::net::TcpStream::connect(address);
        let requests = join.join().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(requests.len(), if too_large { 1 } else { 2 });
    }
}

#[cfg(unix)]
#[test]
fn same_file_maintenance_commands_preserve_root_inode_and_readability() {
    use sac::{
        NativeStore,
        resources::{ArchiveBuilder, path_from_str},
    };
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("live.sac");
    let mut store = NativeStore::create_live(&path, [18; 16]).unwrap();
    for seed in 0..3u8 {
        let mut data = vec![0; 512 << 10];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut data);
        let mut b = ArchiveBuilder::new(&mut store);
        b.add_file(&path_from_str("data").unwrap(), &data).unwrap();
        let snapshot = b.finish().unwrap();
        store.publish(snapshot).unwrap();
    }
    drop(store);
    let inode = fs::metadata(&path).unwrap().ino();
    let original = snapshot(&path);
    let out = run(&["reclaim".as_ref(), arg(&path)]);
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(stats["punched_bytes"].as_u64().unwrap() > 0);
    assert_eq!(snapshot(&path), original);
    run(&["verify".as_ref(), arg(&path)]);
    let out = run(&["compact-in-place".as_ref(), arg(&path)]);
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        stats["file_bytes_after"].as_u64().unwrap() < stats["file_bytes_before"].as_u64().unwrap()
    );
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(snapshot(&path), original);
    run(&["verify".as_ref(), arg(&path)]);
}

/// Programs that use a live file find each other through locks on the file, so
/// they write nothing anywhere else. Earlier builds had a directory for each
/// file, and ordinary commands remove what is left of that.
#[cfg(unix)]
#[test]
fn commands_leave_nothing_behind_and_remove_what_earlier_builds_left() {
    use std::os::unix::fs::DirBuilderExt;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let registry = home.join(".sac-native");
    fs::create_dir(&home).unwrap();
    let input = tmp.path().join("input");
    fs::write(&input, b"content").unwrap();
    let live = tmp.path().join("live.sac");
    let run = |arguments: &[&std::ffi::OsStr]| {
        let mut command = command();
        let output = command.env("HOME", &home).args(arguments).output().unwrap();
        success(output);
    };
    run(&["pack".as_ref(), arg(&input), arg(&live), "--live".as_ref()]);
    let commands = [
        &["compact-in-place".as_ref(), arg(&live)][..],
        &["reclaim".as_ref(), arg(&live)],
        &["list".as_ref(), arg(&live)],
        &["verify".as_ref(), arg(&live)],
    ];
    commands.into_iter().for_each(&run);
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);

    let hour = std::time::Duration::from_secs(3600);
    let left = |name: &str, files: &[&str], age| {
        let dir = registry.join(name);
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(&dir).unwrap();
        for file in files {
            fs::write(dir.join(file), b"").unwrap();
        }
        let time = std::time::SystemTime::now() - age;
        fs::File::open(&dir).unwrap().set_modified(time).unwrap();
        dir
    };
    let interrupted = left("1-1", &["gate", "manifest"], hour * 1000);
    let recent = left("1-2", &["gate"], hour * 23);
    for inode in 0..10 {
        left(&format!("2-{inode}"), &["gate", "pin-1-1"], hour * 25);
    }
    // Each command removes at least one, and usually more.
    let count = || fs::read_dir(&registry).unwrap().count();
    for _ in 0..10 {
        commands.into_iter().for_each(&run);
    }
    assert_eq!(count(), 2);
    assert!(interrupted.join("manifest").exists() && recent.exists());

    // The last command that finds nothing removes the directory too.
    fs::remove_dir_all(&interrupted).unwrap();
    fs::remove_dir_all(&recent).unwrap();
    let time = std::time::SystemTime::now() - hour * 25;
    fs::File::open(&registry)
        .unwrap()
        .set_modified(time)
        .unwrap();
    commands.into_iter().for_each(&run);
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
}

#[test]
fn metadata_cli_live_edits_export_compaction_and_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("input");
    fs::write(&input, b"keep this input").unwrap();
    let live = tmp.path().join("live.sac");
    run(&["pack".as_ref(), arg(&input), arg(&live), "--live".as_ref()]);
    let value = tmp.path().join("value.json");
    fs::write(
        &value,
        br#"{"label":"hello","future":[null,true,18446744073709551615]}"#,
    )
    .unwrap();
    run(&[
        "metadata".as_ref(),
        "set".as_ref(),
        arg(&live),
        "org.example.custom".as_ref(),
        arg(&value),
        "--json".as_ref(),
    ]);
    let raw = run(&[
        "metadata".as_ref(),
        "get".as_ref(),
        arg(&live),
        "org.example.custom".as_ref(),
    ])
    .stdout;
    sac::v1::cbor::decode(&raw).unwrap();
    let binary = tmp.path().join("large.cbor");
    fs::write(
        &binary,
        sac::v1::cbor::encode(&sac::v1::cbor::Value::Bytes(vec![0xff; 100_000])),
    )
    .unwrap();
    run(&[
        "metadata".as_ref(),
        "set".as_ref(),
        arg(&live),
        "org.example.binary".as_ref(),
        arg(&binary),
    ]);
    run(&[
        "metadata".as_ref(),
        "remove".as_ref(),
        arg(&live),
        "org.example.binary".as_ref(),
    ]);
    assert_eq!(
        run(&[
            "metadata".as_ref(),
            "get".as_ref(),
            arg(&live),
            "org.example.custom".as_ref()
        ])
        .stdout,
        raw
    );
    let before = fs::read(&live).unwrap();
    let failed = command()
        .args([
            "metadata".as_ref(),
            "set".as_ref(),
            arg(&live),
            "invalid".as_ref(),
            arg(&value),
            "--json".as_ref(),
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert_eq!(fs::read(&live).unwrap(), before);
    let export = tmp.path().join("metadata");
    run(&[
        "metadata".as_ref(),
        "export".as_ref(),
        arg(&live),
        arg(&export),
    ]);
    assert_eq!(
        fs::read(export.join("content/org.example.custom")).unwrap(),
        raw
    );
    assert!(
        !command()
            .args([
                "metadata".as_ref(),
                "export".as_ref(),
                arg(&live),
                arg(&export)
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let sealed = tmp.path().join("sealed.sac");
    run(&["compact".as_ref(), arg(&live), arg(&sealed)]);
    run(&["verify".as_ref(), arg(&sealed)]);
    assert_eq!(
        run(&[
            "metadata".as_ref(),
            "get".as_ref(),
            arg(&sealed),
            "org.example.custom".as_ref()
        ])
        .stdout,
        raw
    );
    assert!(
        !command()
            .args([
                "metadata".as_ref(),
                "get".as_ref(),
                arg(&sealed),
                "org.example.custom".as_ref(),
                "--max-output-bytes".as_ref(),
                "1".as_ref()
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !command()
            .args([
                "metadata".as_ref(),
                "set".as_ref(),
                arg(&sealed),
                "org.example.custom".as_ref(),
                arg(&value),
                "--json".as_ref()
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[cfg(unix)]
#[test]
fn every_interrupted_append_recovers_in_a_fresh_process() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("input.txt");
    fs::write(&source, b"payload").unwrap();
    let live = tmp.path().join("live.sac");
    run(&["pack".as_ref(), arg(&source), arg(&live), "--live".as_ref()]);
    let value = tmp.path().join("value.json");
    for round in 0..3 {
        // An interrupted writer leaves appended bytes that no slot selects.
        fs::OpenOptions::new()
            .append(true)
            .open(&live)
            .unwrap()
            .write_all(&[round; 64])
            .unwrap();
        fs::write(&value, format!("\"round {round}\"")).unwrap();
        run(&[
            "metadata".as_ref(),
            "set".as_ref(),
            arg(&live),
            "org.example.round".as_ref(),
            arg(&value),
            "--json".as_ref(),
        ]);
    }
    run(&["verify".as_ref(), arg(&live)]);
    assert_eq!(
        run(&["read".as_ref(), arg(&live), "input.txt".as_ref()]).stdout,
        b"payload"
    );
    // Each recovery keeps the input it replaced under a name of its own.
    let preserved = fs::read_dir(tmp.path())
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("live.sac1-recovery-")
        })
        .count();
    assert_eq!(preserved, 3);
}

#[cfg(unix)]
#[test]
fn preserved_tree_round_trips_through_extract() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    fs::create_dir_all(source.join("Mixed Case")).unwrap();
    fs::create_dir(source.join("bin")).unwrap();
    fs::create_dir(source.join("empty")).unwrap();
    let document = source.join("Mixed Case/Read Me.TXT");
    fs::write(&document, b"document").unwrap();
    let tool = source.join("bin/tool");
    fs::write(&tool, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&document, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink("bin/tool", source.join("link")).unwrap();
    let written = UNIX_EPOCH + Duration::new(1_234_567_890, 123_456_789);
    for path in [&document, &source.join("empty")] {
        fs::File::open(path).unwrap().set_modified(written).unwrap();
    }

    let archive = tmp.path().join("preserved.sac");
    run(&[
        "pack".as_ref(),
        arg(&source),
        arg(&archive),
        "--preserve".as_ref(),
    ]);
    let tree = tmp.path().join("tree");
    let result = run(&["extract".as_ref(), arg(&archive), arg(&tree)]);
    let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["schema"], "sac.tree-extraction.v1");
    assert_eq!(result["files"], "2");
    assert_eq!(
        fs::read(tree.join("Mixed Case/Read Me.TXT")).unwrap(),
        b"document"
    );
    assert_eq!(
        fs::read_link(tree.join("link")).unwrap(),
        Path::new("bin/tool")
    );
    assert_eq!(fs::read(tree.join("link")).unwrap(), b"#!/bin/sh\n");
    assert!(tree.join("empty").is_dir());
    let owner = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o700;
    assert_eq!(owner(&tree.join("bin/tool")), 0o700);
    assert_eq!(owner(&tree.join("Mixed Case/Read Me.TXT")), 0o600);
    for path in ["Mixed Case/Read Me.TXT", "empty"] {
        assert_eq!(
            fs::metadata(tree.join(path)).unwrap().modified().unwrap(),
            written,
            "{path}"
        );
    }
    // An existing destination is never replaced or merged into.
    let again = command()
        .args(["extract".as_ref(), arg(&archive), arg(&tree)])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));

    // Without --preserve the archive grants no execute permission.
    let plain = tmp.path().join("plain.sac");
    pack(&source, &plain);
    let plain_tree = tmp.path().join("plain-tree");
    run(&["extract".as_ref(), arg(&plain), arg(&plain_tree)]);
    assert_eq!(owner(&plain_tree.join("bin/tool")), 0o600);
    assert_eq!(
        fs::read(plain_tree.join("Mixed Case/Read Me.TXT")).unwrap(),
        b"document"
    );
    // The contained layout is unchanged: names outside the portable set map.
    let contained = tmp.path().join("contained");
    run(&["unpack".as_ref(), arg(&archive), arg(&contained)]);
    assert!(contained.join("report.cbor").is_file());
    assert!(contained.join("content/bin/tool").is_file());
    assert!(!contained.join("content/Mixed Case").exists());
    assert_eq!(owner(&contained.join("content/bin/tool")), 0o600);
}

fn failed(output: &Output, code: &str) -> String {
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["schema"], "sac.cli-error.v1");
    assert_eq!(error["error"]["code"], code, "{error}");
    error["error"]["message"].as_str().unwrap().into()
}

/// A path that is not there says nothing about the health of the archive.
#[test]
fn a_missing_resource_is_not_reported_as_damage() {
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    fs::create_dir(d.join("docs")).unwrap();
    fs::write(d.join("docs/a.txt"), "hello").unwrap();
    pack(&d.join("docs"), &d.join("a.sac"));
    let read = |options: &[&str]| {
        let mut command = command();
        command.current_dir(d).args(["read", "a.sac", "docs/a.txt"]);
        command.args(options).output().unwrap()
    };
    for options in [&[][..], &["--offset", "0", "--length", "1"]] {
        let output = read(options);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let message = failed(&output, "NotFound");
        assert_eq!(message, "the archive has no resource \"docs/a.txt\"");
    }
}

#[test]
fn captured_results_are_json_and_quiet_commands_stay_quiet() {
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    fs::write(d.join("a.txt"), "hello").unwrap();
    let sac = |arguments: &[&str]| command().current_dir(d).args(arguments).output().unwrap();
    let json = |output: Output| -> serde_json::Value {
        let output = success(output);
        assert!(output.stderr.is_empty());
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let quiet = success(sac(&["pack", "a.txt", "quiet.sac"]));
    assert!(quiet.stdout.is_empty() && quiet.stderr.is_empty());
    let packed = json(sac(&["pack", "a.txt", "a.sac", "--json"]));
    assert_eq!(packed["schema"], "sac.pack-result.v1");
    assert_eq!(
        (&packed["files"], &packed["logical_bytes"]),
        (&"1".into(), &"5".into())
    );
    let size = fs::metadata(d.join("a.sac")).unwrap().len();
    assert_eq!(packed["archive_bytes"], size.to_string());
    assert_eq!(json(sac(&["list", "a.sac"]))["schema"], "sac.resource.v1");
    // An archive on standard output is never followed by a report.
    let archive = success(sac(&["pack", "a.txt", "-", "--json"]));
    assert_eq!(archive.stdout, fs::read(d.join("a.sac")).unwrap());

    assert!(failed(&sac(&["verfy", "a.sac"]), "Usage").ends_with("did you mean verify?"));
    assert_eq!(
        failed(&sac(&["list", "no.sac"]), "Io"),
        "no.sac: no such file"
    );
    let again = failed(&sac(&["pack", "a.txt", "a.sac"]), "Io");
    assert_eq!(again, "a.sac already exists, and is never replaced");
    assert!(failed(&sac(&["list", "."]), "Unsupported").contains("use pack"));
}

#[test]
fn every_way_to_ask_for_help_succeeds() {
    let help = |arguments: &[&str]| {
        let output = success(command().args(arguments).output().unwrap());
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    for arguments in [&[][..], &["help"], &["--help"], &["-h"]] {
        assert!(help(arguments).contains("Usage: sac <command>"));
    }
    for arguments in [
        &["pack", "--help"][..],
        &["help", "pack"],
        &["pack", "a", "-h"],
    ] {
        assert!(help(arguments).contains("Usage: sac pack <file-or-directory>"));
    }
    for arguments in [
        &["metadata"][..],
        &["metadata", "help"],
        &["help", "metadata"],
    ] {
        assert!(help(arguments).contains("metadata export"));
    }
    for arguments in [
        &["metadata", "set", "--help"][..],
        &["help", "metadata", "set"],
    ] {
        assert!(help(arguments).contains("Usage: sac metadata set"));
    }
    let unknown = command().args(["help", "pakc"]).output().unwrap();
    assert!(failed(&unknown, "Usage").ends_with("did you mean pack?"));
}

#[test]
#[cfg(unix)]
fn a_person_at_a_terminal_reads_text() {
    use std::os::unix::ffi::OsStrExt as _;
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    fs::create_dir(d.join("docs")).unwrap();
    fs::write(d.join("docs/a.txt"), vec![b'x'; 12_000]).unwrap();
    std::os::unix::fs::symlink("a.txt", d.join("docs/link")).unwrap();
    // A name from an archive must not control the terminal.
    let hostile = std::ffi::OsStr::from_bytes(b"\x1b[2Jevil\nname");
    fs::write(d.join("docs").join(hostile), "").unwrap();
    let sac = |arguments: &[&str]| {
        let (status, text) = terminal::on_terminal(command().current_dir(d).args(arguments));
        (status.code().unwrap(), text)
    };
    let (code, text) = sac(&["pack", "docs", "a.sac"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Packed 2 files (12 KB) into a.sac ("),
        "{text}"
    );
    let (_, text) = sac(&["list", "a.sac"]);
    assert!(text.contains("     12 KB  a.txt\n"), "{text}");
    assert!(text.contains("      link  link -> a.txt\n"), "{text}");
    assert!(text.contains("\u{fffd}[2Jevil\u{fffd}name\n"), "{text}");
    assert!(text.ends_with("2 files, 12 KB\n"), "{text}");
    let (_, text) = sac(&["verify", "a.sac"]);
    assert!(text.contains("a.sac is intact\n"), "{text}");
    let (_, text) = sac(&["inspect", "a.sac"]);
    assert!(text.contains(&snapshot(&d.join("a.sac"))), "{text}");
    let (_, text) = sac(&["list", "a.sac", "--json"]);
    assert!(
        text.starts_with("{\"schema\":\"sac.resource.v1\""),
        "{text}"
    );
    assert_eq!(sac(&["read", "a.sac", "link"]).0, 1);

    let (code, text) = sac(&["read", "a.sac", "docs/a.txt"]);
    assert_eq!(code, 1);
    assert!(
        text.starts_with("sac read: the archive has no resource"),
        "{text}"
    );
    assert!(text.contains("`sac list` shows them"), "{text}");
    let (code, text) = sac(&["pack", "docs"]);
    assert_eq!(code, 2);
    assert_eq!(
        text,
        "sac pack: pack needs <file-or-directory> <archive|->\nRun `sac pack --help` for help.\n"
    );
    let (_, text) = sac(&["list", "no.sac", "--json"]);
    assert!(
        text.starts_with("{\"schema\":\"sac.cli-error.v1\""),
        "{text}"
    );
}

/// `sac list archive.sac | head` stops without an error.
#[test]
fn a_closed_output_ends_a_listing_quietly() {
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    fs::create_dir(d.join("many")).unwrap();
    for index in 0..2000 {
        fs::write(d.join(format!("many/file-{index}")), "").unwrap();
    }
    pack(&d.join("many"), &d.join("a.sac"));
    for arguments in [&["list", "a.sac"][..], &["verify", "a.sac"], &["--help"]] {
        let mut child = command()
            .current_dir(d)
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{arguments:?}");
        assert!(output.stderr.is_empty(), "{arguments:?}");
    }
}

/// An operating-system error alone does not say what to fix.
#[test]
#[cfg(unix)]
fn disk_errors_name_their_place() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    let mode = |path: &str, mode| {
        fs::set_permissions(d.join(path), fs::Permissions::from_mode(mode)).unwrap();
    };
    fs::create_dir_all(d.join("docs/sub")).unwrap();
    fs::create_dir(d.join("closed")).unwrap();
    fs::write(d.join("docs/a.txt"), "a").unwrap();
    pack(&d.join("docs"), &d.join("a.sac"));
    let check = |arguments: &[&str], place: &str, reason: &str| {
        let output = command().current_dir(d).args(arguments).output().unwrap();
        let message = failed(&output, "Io");
        assert!(message.contains(place), "{arguments:?}: {message}");
        assert!(message.contains(reason), "{arguments:?}: {message}");
    };
    // No user can create anything below a file.
    let below = "a.sac/out";
    for command in ["extract", "unpack", "compact", "recover"] {
        check(&[command, "a.sac", below], "a.sac", "Not a directory");
    }
    check(&["pack", "docs", below], "a.sac", "Not a directory");
    check(&["list", below], below, "Not a directory");
    // The superuser is not subject to permissions, so only others see these.
    if !rustix::process::geteuid().is_root() {
        fs::write(d.join("docs/sub/secret"), "s").unwrap();
        mode("docs/sub/secret", 0);
        mode("closed", 0o500);
        let denied = "permission denied";
        check(&["pack", "docs", "b.sac"], "docs/sub/secret", denied);
        check(&["list", "docs/sub/secret"], "docs/sub/secret", denied);
        check(&["extract", "a.sac", "closed/out"], "closed", denied);
        check(&["compact", "a.sac", "closed/out"], "closed", denied);
        mode("closed", 0o700);
    }
}

/// Every object is authentic and every link is right, but a file claims to be
/// longer than its parts.
#[test]
fn verification_covers_what_the_parallel_checks_leave_out() {
    use sac::v1::{
        MemoryStore,
        resources::{ArchiveBuilder, ArchiveReader, FileContents, Limits, path_from_str},
    };
    let directory = tempfile::tempdir().unwrap();
    let d = directory.path();
    let path = path_from_str("file").unwrap();
    let write = |name: &str, extra: u64| {
        let mut store = MemoryStore::sealed();
        let mut builder = ArchiveBuilder::new(&mut store);
        builder.add_file(&path, &vec![7; 600_000]).unwrap();
        let whole = builder.finish().unwrap();
        let mut parts = None;
        ArchiveReader::open(&store, whole, Limits::default())
            .unwrap()
            .visit_entries_with_files(|_, file| {
                if let Some(FileContents::Extents { length, root }) =
                    file.as_ref().map(|file| file.contents())
                {
                    parts = Some((length, root));
                }
                Ok(())
            })
            .unwrap();
        let (length, root) = parts.unwrap();
        let mut builder = ArchiveBuilder::new(&mut store);
        let none = sac::v1::cbor::Value::Map(vec![]);
        builder
            .set_extent_file(&path, length + extra, root, none)
            .unwrap();
        let snapshot = builder.finish().unwrap();
        store.publish(snapshot).unwrap();
        fs::write(d.join(name), store.as_bytes()).unwrap();
        command()
            .current_dir(d)
            .args(["verify", name])
            .output()
            .unwrap()
    };
    success(write("honest.sac", 0));
    failed(&write("lying.sac", 8), "Integrity");
}

/// The installed scripts, run by the shell that every Unix system has. Bash 3.2
/// on macOS differs from later versions in how it splits words.
#[cfg(unix)]
#[test]
fn bash_completes_commands_options_and_files() {
    let program = std::path::PathBuf::from(command().get_program());
    let complete = |words: &[&str]| {
        let directory = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&program, directory.path().join("sac")).unwrap();
        let path = format!(
            "{}:{}",
            directory.path().display(),
            std::env::var("PATH").unwrap()
        );
        let script = r#"set -e; eval "$(sac completions bash)"; COMP_WORDS=(sac "$@")
            COMP_CWORD=$#; _sac; printf '%s\n' "${COMPREPLY[@]}""#;
        let output = Command::new("bash")
            .args(["--norc", "-c", script, "bash"])
            .args(words)
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .replace('\n', " ")
    };
    assert_eq!(complete(&["veri"]), "verify");
    assert_eq!(complete(&["recovery", ""]), "create embed inspect repair");
    assert_eq!(complete(&["pack", "a b", "--chu"]), "--chunk-size");
    assert_eq!(complete(&["pack", ""]), "");
    for shell in ["zsh", "fish"] {
        let output = command().args(["completions", shell]).output().unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("sac __complete") && !text.contains("PROGRAM"));
    }
    failed(
        &command().args(["completions", "csh"]).output().unwrap(),
        "Usage",
    );
}

#[cfg(feature = "trust")]
#[test]
fn standalone_keygen_sign_and_verify_trust_key_enforce_ed25519_policy() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    fs::write(d.join("hello.txt"), b"authenticated payload").unwrap();
    pack(&d.join("hello.txt"), &d.join("unsigned.sac"));

    let run = |args: &[&str]| command().current_dir(d).args(args).output().unwrap();
    let ok_json = |args: &[&str]| -> serde_json::Value {
        let out = run(args);
        assert!(
            out.status.success(),
            "cmd {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let k1 = ok_json(&["keygen", "k1.key"]);
    let pub1 = k1["public_key"].as_str().unwrap().to_owned();
    assert!(pub1.starts_with("ed25519:"));
    let k2 = ok_json(&["keygen", "k2.key"]);
    let pub2 = k2["public_key"].as_str().unwrap().to_owned();
    assert_ne!(pub1, pub2);

    // Signing without --key is a usage error.
    failed(&run(&["sign", "unsigned.sac", "bad.sac"]), "Usage");
    // Verifying unsigned archive with --trust-key fails closed with Untrusted.
    failed(
        &run(&["verify", "unsigned.sac", "--trust-key", &pub1]),
        "Untrusted",
    );

    // Sign with key 1 using --option=value syntax.
    let signed = ok_json(&[
        "sign",
        "unsigned.sac",
        "signed1.sac",
        "--key=k1.key",
        "--purpose=org.example.release/v1",
        "--json",
    ]);
    assert_eq!(signed["purpose"], "org.example.release/v1");
    assert_eq!(signed["attestations"], 1);

    // Add a second signature on top while preserving the first signature.
    let signed2 = ok_json(&[
        "sign",
        "signed1.sac",
        "signed12.sac",
        "--key",
        "k2.key",
        "--purpose",
        "org.example.release/v1",
        "--json",
    ]);
    assert_eq!(signed2["attestations"], 2);

    // Without --trust-key, verify reports unaccepted trust (never falsely claims trust).
    let plain_verify = ok_json(&["verify", "signed12.sac"]);
    assert_eq!(plain_verify["trust"], "unaccepted");

    // With matching --trust-key and --purpose, verify accepts cryptographically.
    let trusted = ok_json(&[
        "verify",
        "signed12.sac",
        &format!("--trust-key={pub1}"),
        "--purpose=org.example.release/v1",
    ]);
    assert_eq!(trusted["trust"], "accepted");
    assert_eq!(trusted["attestations"][0]["signature"], "accepted");
    assert_eq!(trusted["attestations"][0]["key"], pub1);

    // Wrong purpose or untrusted key fails closed.
    let k3 = ok_json(&["keygen", "k3.key"]);
    let pub3 = k3["public_key"].as_str().unwrap().to_owned();
    failed(
        &run(&["verify", "signed12.sac", "--trust-key", &pub3]),
        "Untrusted",
    );
    failed(
        &run(&[
            "verify",
            "signed12.sac",
            "--trust-key",
            &pub1,
            "--purpose",
            "wrong.purpose",
        ]),
        "Untrusted",
    );

    // Existing destination is rejected upfront.
    failed(
        &run(&["sign", "unsigned.sac", "signed1.sac", "--key", "k1.key"]),
        "Io",
    );
}

#[test]
fn cli_supports_equals_options_and_unbounded_streaming_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let data: Vec<u8> = (0u8..=255).cycle().take(17 << 20).collect();
    fs::write(d.join("big.bin"), &data).unwrap();
    let out = command()
        .current_dir(d)
        .args(["pack", "big.bin", "big.sac", "--chunk-size=262144"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // --max-entries=100 works with = syntax.
    let verified = command()
        .current_dir(d)
        .args(["verify", "--max-entries=100", "big.sac"])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );

    // Boolean flag with =value is rejected cleanly.
    failed(
        &command()
            .current_dir(d)
            .args(["verify", "--json=true", "big.sac"])
            .output()
            .unwrap(),
        "Usage",
    );

    // --offset without --length streams through EOF, and >16 MiB range streams cleanly.
    let tail = command()
        .current_dir(d)
        .args(["read", "big.sac", "big.bin", "--offset=17825780"])
        .output()
        .unwrap();
    assert!(
        tail.status.success(),
        "{}",
        String::from_utf8_lossy(&tail.stderr)
    );
    assert_eq!(tail.stdout, &data[17_825_780..]);

    let large_range = command()
        .current_dir(d)
        .args([
            "read",
            "big.sac",
            "big.bin",
            "--offset=1024",
            "--length=16800000",
        ])
        .output()
        .unwrap();
    assert!(
        large_range.status.success(),
        "{}",
        String::from_utf8_lossy(&large_range.stderr)
    );
    assert_eq!(large_range.stdout.len(), 16_800_000);
    assert_eq!(large_range.stdout, &data[1024..1024 + 16_800_000]);
}

#[test]
fn inspect_validate_profiles_covers_all_first_party_profiles() {
    use sac::resources::{ArchiveBuilder, Limits, LiveMap, snapshot};
    use sac::{MemoryStore, MemtableOptions, MemtableStore, indexed_table};

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let inspect_valid = |path: &Path, expected_id: &str| {
        let out = command()
            .args([
                "inspect".as_ref(),
                arg(path),
                "--validate-profiles".as_ref(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "inspect {expected_id} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let entry = report["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == expected_id)
            .unwrap_or_else(|| panic!("missing profile {expected_id} in {report}"));
        assert_eq!(entry["validation"], "valid", "{report}");
    };

    // 1. sac.recovery.v1
    fs::write(d.join("data.bin"), b"recovery profile validation test").unwrap();
    pack(&d.join("data.bin"), &d.join("plain.sac"));
    let embed = command()
        .current_dir(d)
        .args(["recovery", "embed", "plain.sac", "protected.sac"])
        .output()
        .unwrap();
    assert!(
        embed.status.success(),
        "{}",
        String::from_utf8_lossy(&embed.stderr)
    );
    inspect_valid(&d.join("protected.sac"), "sac.recovery.v1");

    // 2. sac.indexed_table.v1 (radix + dense)
    for (name, dense) in [("radix.sac", false), ("dense.sac", true)] {
        let mut store = MemoryStore::sealed();
        let directory = ArchiveBuilder::new(&mut store).finish_directory().unwrap();
        let profile = if dense {
            indexed_table::build_dense(&mut store, 10, [b"a", b"b", b"c"], &Limits::default())
                .unwrap()
        } else {
            indexed_table::build(
                &mut store,
                [(1u32, b"x".as_slice()), (1000u32, b"y".as_slice())],
                &Limits::default(),
            )
            .unwrap()
        };
        let snap = snapshot(&mut store, directory, vec![profile], vec![]).unwrap();
        store.publish(snap).unwrap();
        fs::write(d.join(name), store.as_bytes()).unwrap();
        inspect_valid(&d.join(name), "sac.indexed_table.v1");
    }

    // 3. sac.live-map.v1
    let mut store = MemoryStore::sealed();
    let mut map = LiveMap::new(&mut store).unwrap();
    map.set(&mut store, b"alpha", b"1").unwrap();
    let snap = map.snapshot(&mut store).unwrap();
    store.publish(snap).unwrap();
    fs::write(d.join("livemap.sac"), store.as_bytes()).unwrap();
    inspect_valid(&d.join("livemap.sac"), "sac.live-map.v1");

    // 4. sac.memtable.v2
    let mt_path = d.join("memtable.sac");
    let mt = MemtableStore::create(&mt_path, [7u8; 16], MemtableOptions::default()).unwrap();
    mt.put(b"k1", b"v1").unwrap();
    mt.close().unwrap();
    inspect_valid(&mt_path, "sac.memtable.v2");
}

#[cfg(all(unix, feature = "trust"))]
#[test]
fn keygen_mode_umask_and_tampered_ed25519_signature_fail_closed() {
    use sac::cbor::{self, Value};
    use sac::resources::ArchiveBuilder;
    use sac::v1::attestation::{public_key_ed25519, sign_ed25519};
    use sac::{MemoryStore, ObjectStore};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();

    // 1. Keygen enforces 0o600 secret permissions and compatible prefix.
    let key_path = d.join("publisher.key");
    let key_out = command()
        .current_dir(d)
        .args(["keygen", "publisher.key"])
        .output()
        .unwrap();
    assert!(
        key_out.status.success(),
        "{}",
        String::from_utf8_lossy(&key_out.stderr)
    );
    let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(key_mode, 0o600);
    let key_text = fs::read_to_string(&key_path).unwrap();
    assert!(
        key_text
            .lines()
            .any(|l| l.trim().starts_with("sac-ed25519-secret:")),
        "unexpected key file format: {key_text}"
    );

    // 2. Non-secret archive respects process umask instead of forcing 0o600.
    let probe = d.join("umask_probe.tmp");
    fs::write(&probe, b"x").unwrap();
    let expected_mode = fs::metadata(&probe).unwrap().permissions().mode() & 0o666;
    fs::write(d.join("data.txt"), b"hello world").unwrap();
    let packed = d.join("data.sac");
    pack(&d.join("data.txt"), &packed);
    let packed_mode = fs::metadata(&packed).unwrap().permissions().mode() & 0o666;
    assert_eq!(packed_mode, expected_mode);

    // 3. Valid SAC1 container with a bit-flipped Ed25519 signature inside a valid
    //    attestation catalogue passes content integrity (`sac verify`) but MUST
    //    fail closed with `Untrusted` when `--trust-key` is supplied.
    let secret = [0x42u8; 32];
    let pub_hex: String = public_key_ed25519(&secret)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let trust_arg = format!("ed25519:{pub_hex}");

    let mut store = MemoryStore::sealed();
    let mut builder = ArchiveBuilder::new(&mut store);
    builder
        .add_file(&[b"note.txt".to_vec()], b"signed payload")
        .unwrap();
    let snap = builder.finish().unwrap();
    let mut env = sign_ed25519(&secret, "org.example.release/v1", snap.hash).unwrap();
    let last = env.len() - 1;
    env[last] ^= 0x01; // Corrupt 1 bit of the 64-byte signature while keeping valid CBOR/SAC1 framing.
    let catalogue = store
        .put(
            9,
            1,
            &cbor::encode(&Value::Array(vec![Value::Bytes(env)])),
            &[],
        )
        .unwrap();
    let commit = store
        .put(
            1,
            1,
            &cbor::encode(&Value::Array(vec![
                Value::Uint(0),
                Value::Uint(1),
                Value::Null,
            ])),
            &[snap, catalogue],
        )
        .unwrap();
    store.publish_commit(commit).unwrap();
    let tampered = d.join("tampered_sig.sac");
    fs::write(&tampered, store.as_bytes()).unwrap();

    // Content integrity without trust policy still succeeds and reports unaccepted signature.
    let content_ok = command()
        .args(["verify".as_ref(), arg(&tampered)])
        .output()
        .unwrap();
    assert!(
        content_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&content_ok.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&content_ok.stdout).unwrap();
    assert_eq!(report["attestations"][0]["structure"], "valid-structure");
    assert_eq!(report["attestations"][0]["signature"], "unaccepted");

    // Supplying --trust-key MUST reject the tampered signature as Untrusted.
    let untrusted = command()
        .args([
            "verify".as_ref(),
            arg(&tampered),
            "--trust-key".as_ref(),
            trust_arg.as_ref(),
        ])
        .output()
        .unwrap();
    failed(&untrusted, "Untrusted");
}

#[cfg(all(feature = "http", feature = "trust"))]
#[test]
fn http_cli_supports_list_inspect_verify_and_metadata_with_trust_key() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    fs::write(d.join("hello.txt"), b"hello over http").unwrap();
    let live = d.join("live.sac");
    run(&[
        "pack".as_ref(),
        arg(&d.join("hello.txt")),
        arg(&live),
        "--live".as_ref(),
    ]);
    fs::write(d.join("title.json"), b"\"HTTP Release\"").unwrap();
    run(&[
        "metadata".as_ref(),
        "set".as_ref(),
        arg(&live),
        "org.example.title".as_ref(),
        arg(&d.join("title.json")),
        "--json".as_ref(),
    ]);
    let k1 = d.join("k1.key");
    let k2 = d.join("k2.key");
    let k1_json: serde_json::Value =
        serde_json::from_slice(&run(&["keygen".as_ref(), arg(&k1)]).stdout).unwrap();
    let k2_json: serde_json::Value =
        serde_json::from_slice(&run(&["keygen".as_ref(), arg(&k2)]).stdout).unwrap();
    let pub1 = k1_json["public_key"].as_str().unwrap().to_owned();
    let pub2 = k2_json["public_key"].as_str().unwrap().to_owned();
    let signed = d.join("signed.sac");
    run(&[
        "sign".as_ref(),
        arg(&live),
        arg(&signed),
        "--key".as_ref(),
        arg(&k1),
        "--purpose".as_ref(),
        "org.example.http/v1".as_ref(),
    ]);

    let (url, address, stop, join) = http_archive(fs::read(&signed).unwrap(), false);

    // 1. list over HTTP
    let listed = success(
        command()
            .args(["list", &url, "--http-statistics"])
            .output()
            .unwrap(),
    );
    assert!(String::from_utf8_lossy(&listed.stdout).contains("hello.txt"));
    let stats: serde_json::Value = serde_json::from_slice(&listed.stderr).unwrap();
    assert_eq!(stats["schema"], "sac.http-statistics.v1");

    // 2. inspect --validate-profiles over HTTP
    let inspected = success(
        command()
            .args(["inspect", &url, "--validate-profiles", "--http-statistics"])
            .output()
            .unwrap(),
    );
    let insp: serde_json::Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(insp["profiles"][0]["id"], "sac.metadata.v1");
    assert_eq!(insp["profiles"][0]["validation"], "valid");

    // 3. verify --trust-key --purpose over HTTP (accept right key, reject wrong key)
    let verified = success(
        command()
            .args([
                "verify",
                &url,
                "--trust-key",
                &pub1,
                "--purpose",
                "org.example.http/v1",
                "--http-statistics",
            ])
            .output()
            .unwrap(),
    );
    let ver: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(ver["trust"], "accepted");
    assert_eq!(ver["metadata_profile"], "verified");
    let rejected = command()
        .args(["verify", &url, "--trust-key", &pub2])
        .output()
        .unwrap();
    failed(&rejected, "Untrusted");

    // 4. metadata list & metadata get over HTTP
    let mlist = success(
        command()
            .args(["metadata", "list", &url, "--http-statistics"])
            .output()
            .unwrap(),
    );
    assert!(String::from_utf8_lossy(&mlist.stdout).contains("org.example.title"));
    let mget = success(
        command()
            .args(["metadata", "get", &url, "org.example.title", "--json"])
            .output()
            .unwrap(),
    );
    let val: serde_json::Value = serde_json::from_slice(&mget.stdout).unwrap();
    assert_eq!(val, serde_json::json!(["text", "HTTP Release"]));

    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::net::TcpStream::connect(address);
    let _ = join.join().unwrap();
}

#[cfg(feature = "trust")]
#[test]
fn verify_validates_live_map_and_sign_supports_stdin_stdout_piping() {
    use sac::MemoryStore;
    use sac::resources::{ArchiveBuilder, Feature, LiveMap, snapshot};

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();

    // 1. `sac verify` validates `sac.live-map.v1` (with required `sac.live-map` core feature).
    let mut store = MemoryStore::sealed();
    let mut map = LiveMap::new(&mut store).unwrap();
    map.set(&mut store, b"alpha", b"1").unwrap();
    let snap = map.snapshot(&mut store).unwrap();
    store.publish(snap).unwrap();
    let livemap_path = d.join("livemap.sac");
    fs::write(&livemap_path, store.as_bytes()).unwrap();
    let verified = run(&["verify".as_ref(), arg(&livemap_path)]);
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["profile"], "verified");
    assert_eq!(report["metadata_profile"], "absent");

    // 2. An unknown required core feature MUST still fail closed in `sac verify`.
    let mut unknown_store = MemoryStore::sealed();
    let dir_ref = ArchiveBuilder::new(&mut unknown_store)
        .finish_directory()
        .unwrap();
    let unknown_snap = snapshot(
        &mut unknown_store,
        dir_ref,
        vec![],
        vec![Feature {
            scope: None,
            id: "org.example.future-core".into(),
            version: 1,
            required: true,
        }],
    )
    .unwrap();
    unknown_store.publish(unknown_snap).unwrap();
    let unknown_path = d.join("unknown_core.sac");
    fs::write(&unknown_path, unknown_store.as_bytes()).unwrap();
    failed(
        &command()
            .args(["verify".as_ref(), arg(&unknown_path)])
            .output()
            .unwrap(),
        "Unsupported",
    );

    // 3. `sac sign - -` streams stdin -> stdout and verifies cleanly.
    let key = d.join("pipe.key");
    let key_json: serde_json::Value =
        serde_json::from_slice(&run(&["keygen".as_ref(), arg(&key)]).stdout).unwrap();
    let pub_key = key_json["public_key"].as_str().unwrap().to_owned();
    let raw_archive = d.join("raw.sac");
    fs::write(d.join("item.txt"), b"piped signing payload").unwrap();
    pack(&d.join("item.txt"), &raw_archive);
    let mut child = command()
        .args([
            "sign".as_ref(),
            "-".as_ref(),
            "-".as_ref(),
            "--key".as_ref(),
            arg(&key),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(&raw_archive).unwrap())
        .unwrap();
    let piped = success(child.wait_with_output().unwrap());
    let piped_signed = d.join("piped_signed.sac");
    fs::write(&piped_signed, &piped.stdout).unwrap();
    let checked = run(&[
        "verify".as_ref(),
        arg(&piped_signed),
        "--trust-key".as_ref(),
        pub_key.as_ref(),
    ]);
    let check_json: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(check_json["trust"], "accepted");
}

#[test]
fn pack_handles_deep_directory_trees_and_inspect_reads_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let deep = d.join("deep");
    let mut cur = deep.clone();
    for i in 0..150 {
        cur = cur.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur).unwrap();
    fs::write(cur.join("leaf.txt"), b"deep-leaf-payload").unwrap();

    let archive = d.join("deep.sac");
    pack(&deep, &archive);
    run(&["verify".as_ref(), arg(&archive)]);

    let extracted = d.join("extracted");
    run(&["extract".as_ref(), arg(&archive), arg(&extracted)]);
    let mut restored = extracted;
    for i in 0..150 {
        restored = restored.join(format!("d{i}"));
    }
    assert_eq!(
        fs::read(restored.join("leaf.txt")).unwrap(),
        b"deep-leaf-payload"
    );

    // `sac inspect -` reads from stdin in both JSON and text forms.
    let mut child = command()
        .args(["inspect", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(&archive).unwrap())
        .unwrap();
    let out = success(child.wait_with_output().unwrap());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["schema"], "sac.inspection.v1");
    assert_eq!(report["generation"], "1");
}

#[cfg(feature = "http")]
#[test]
fn http_verify_rejects_corrupt_physical_frame_headers_like_local_verify() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let src = d.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("f.txt"), vec![b'a'; 1024]).unwrap();
    let live = d.join("live.sac");
    run(&["pack".as_ref(), arg(&src), arg(&live), "--live".as_ref()]);
    // Publish two metadata updates so generation 2's metadata frame is dead.
    let mut child = command()
        .args([
            "metadata".as_ref(),
            "set".as_ref(),
            arg(&live),
            "org.example.v".as_ref(),
            "-".as_ref(),
            "--json".as_ref(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\"v2-dead-marker\"")
        .unwrap();
    success(child.wait_with_output().unwrap());
    let mut child = command()
        .args([
            "metadata".as_ref(),
            "set".as_ref(),
            arg(&live),
            "org.example.v".as_ref(),
            "-".as_ref(),
            "--json".as_ref(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\"v3-live-marker\"")
        .unwrap();
    success(child.wait_with_output().unwrap());

    let mut raw = fs::read(&live).unwrap();
    let marker = raw
        .windows(b"v2-dead-marker".len())
        .position(|w| w == b"v2-dead-marker")
        .expect("dead metadata marker present");
    let hdr = raw[..marker]
        .windows(4)
        .rposition(|w| w == b"SO1\0")
        .expect("frame header before dead marker");
    raw[hdr] ^= 0xff;
    let corrupt_path = d.join("corrupt_hdr.sac");
    fs::write(&corrupt_path, &raw).unwrap();

    // Local verify fails with Integrity.
    failed(
        &command()
            .args(["verify".as_ref(), arg(&corrupt_path)])
            .output()
            .unwrap(),
        "Integrity",
    );

    // HTTP verify on the exact same bytes MUST also fail with Integrity.
    let (url, address, stop, join) = http_archive(raw, false);
    failed(
        &command().args(["verify", &url]).output().unwrap(),
        "Integrity",
    );
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::net::TcpStream::connect(address);
    let _ = join.join().unwrap();
}

#[cfg(feature = "trust")]
#[test]
fn live_map_supports_compact_sign_and_partial_profile_verify() {
    use sac::MemoryStore;
    use sac::resources::{LiveMap, Profile, snapshot};

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let mut store = MemoryStore::sealed();
    let mut map = LiveMap::new(&mut store).unwrap();
    map.set(&mut store, b"k1", b"v1").unwrap();
    let snap = map.snapshot(&mut store).unwrap();
    store.publish(snap).unwrap();
    let src = d.join("livemap.sac");
    fs::write(&src, store.as_bytes()).unwrap();

    // `sac compact` preserves a `sac.live-map.v1` archive cleanly.
    let compacted = d.join("livemap-compact.sac");
    run(&["compact".as_ref(), arg(&src), arg(&compacted)]);
    let verified: serde_json::Value =
        serde_json::from_slice(&run(&["verify".as_ref(), arg(&compacted)]).stdout).unwrap();
    assert_eq!(verified["profile"], "verified");

    // `sac sign` + `sac verify --trust-key` works on a `sac.live-map.v1` archive.
    let key = d.join("lm.key");
    let key_json: serde_json::Value =
        serde_json::from_slice(&run(&["keygen".as_ref(), arg(&key)]).stdout).unwrap();
    let pub_key = key_json["public_key"].as_str().unwrap().to_owned();
    let signed = d.join("livemap-signed.sac");
    run(&[
        "sign".as_ref(),
        arg(&src),
        arg(&signed),
        "--key".as_ref(),
        arg(&key),
    ]);
    let verified_signed: serde_json::Value = serde_json::from_slice(
        &run(&[
            "verify".as_ref(),
            arg(&signed),
            "--trust-key".as_ref(),
            pub_key.as_ref(),
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(verified_signed["trust"], "accepted");
    assert_eq!(verified_signed["profile"], "verified");

    // A snapshot with a validated required-core profile (`sac.live-map.v1`) PLUS an
    // unknown optional profile must report `profile: "partial"`, never `"verified"`.
    use sac::ObjectStore as _;
    let mut partial_store = MemoryStore::sealed();
    let mut map2 = LiveMap::new(&mut partial_store).unwrap();
    map2.set(&mut partial_store, b"k", b"v").unwrap();
    let lm_snap = map2.snapshot(&mut partial_store).unwrap();
    let discovered = sac::profiles::SnapshotProfiles::discover(
        &partial_store,
        lm_snap,
        &sac::resources::Limits::default(),
    )
    .unwrap();
    let extra_root = partial_store
        .put(
            8,
            1,
            &sac::cbor::encode(&sac::cbor::Value::Array(vec![
                sac::cbor::Value::Text("org.example.extra".into()),
                sac::cbor::Value::Text("root".into()),
                sac::cbor::Value::Uint(1),
                sac::cbor::Value::Bytes(vec![]),
            ])),
            &[],
        )
        .unwrap();
    let mut profiles = discovered.profiles().to_vec();
    profiles.push(Profile {
        id: "org.example.extra".into(),
        version: 1,
        root: extra_root,
    });
    let combined = snapshot(
        &mut partial_store,
        discovered.directory(),
        profiles,
        discovered.features().to_vec(),
    )
    .unwrap();
    partial_store.publish(combined).unwrap();
    // Note: LiveMapValidator strictly requires sole profile `sac.live-map.v1`, so
    // an extra profile on a live-map snapshot must be rejected as Integrity rather
    // than silently accepted as verified.
    let extra_path = d.join("livemap-extra.sac");
    fs::write(&extra_path, partial_store.as_bytes()).unwrap();
    failed(
        &command()
            .args(["verify".as_ref(), arg(&extra_path)])
            .output()
            .unwrap(),
        "Integrity",
    );
}

#[test]
fn damaged_archives_name_what_they_lost_and_give_back_the_rest() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    fs::create_dir_all(source.join("sub")).unwrap();
    // Contents that do not compress, so that each file has its own place.
    let content = |name: &str| {
        let mut bytes = vec![0; 70_000];
        blake3::Hasher::new()
            .update(name.as_bytes())
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    };
    let names = ["one", "two", "sub/three", "sub/four"];
    for name in names {
        fs::write(source.join(name), content(name)).unwrap();
    }
    let archive = directory.path().join("archive.sac");
    pack(&source, &archive);
    let mut bytes = fs::read(&archive).unwrap();
    let place = content("sub/three")[..64].to_vec();
    let at = bytes
        .windows(64)
        .position(|window| window == place)
        .unwrap();
    bytes[at + 1000] ^= 1;
    fs::write(&archive, &bytes).unwrap();

    let out = directory.path().join("out");
    for name in ["verify", "extract", "unpack", "recover"] {
        let mut arguments = vec![name.as_ref(), arg(&archive)];
        if name != "verify" {
            arguments.push(arg(&out));
        }
        let output = command().args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}");
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "Integrity");
        let message = error["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("Damaged: sub/three.") && message.contains("the other 3 files"),
            "{message}"
        );
        assert!(!out.exists());
    }
    for (name, root) in [
        ("extract", ""),
        ("unpack", "content"),
        ("recover", "content"),
    ] {
        let output = command()
            .args([
                name.as_ref(),
                arg(&archive),
                arg(&out),
                "--skip-damaged".as_ref(),
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["damaged"].as_array().unwrap().len(), 1);
        assert_eq!(result["damaged"][0]["path"], "sub/three");
        assert_eq!(result["damaged"][0]["scope"], "file");
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], "Integrity");
        for name in names {
            let found = fs::read(out.join(root).join(name));
            match name {
                "sub/three" => assert!(found.is_err()),
                _ => assert!(found.unwrap() == content(name)),
            }
        }
        fs::remove_dir_all(&out).unwrap();
    }
    let output = command()
        .args([
            "salvage".as_ref(),
            arg(&archive),
            arg(&directory.path().join("new.sac")),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--skip-damaged"));

    // On an intact archive the option changes nothing.
    pack(&source, &directory.path().join("intact.sac"));
    let intact = directory.path().join("intact.sac");
    let output = run(&[
        "extract".as_ref(),
        arg(&intact),
        arg(&out),
        "--skip-damaged".as_ref(),
    ]);
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.get("damaged").is_none());
    let output = command()
        .args(["list".as_ref(), arg(&intact), "--skip-damaged".as_ref()])
        .output();
    assert_eq!(output.unwrap().status.code(), Some(2));
}

#[cfg(all(feature = "trust", feature = "privacy-age"))]
#[test]
fn keygen_takes_its_file_as_sac_registry_does() {
    let directory = tempfile::tempdir().unwrap();
    for (name, arguments) in [
        ("a", &["a"][..]),
        ("b", &["--output", "b"]),
        ("c", &["-o", "c"]),
        ("d", &["--output=d"]),
    ] {
        let output = success(
            command()
                .current_dir(directory.path())
                .arg("keygen")
                .args(arguments)
                .output()
                .unwrap(),
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            result["public_key"]
                .as_str()
                .unwrap()
                .starts_with("ed25519:")
        );
        assert!(directory.path().join(name).exists());
    }
    for arguments in [&["a", "-o", "b"][..], &["-o"], &[]] {
        let output = command().arg("keygen").args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    }
}

#[cfg(feature = "http")]
#[test]
fn http_verify_is_single_pass_wire_efficient_and_detects_payload_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    // 4 MiB incompressible payload -> 16 x 256 KiB chunks.
    let mut payload = vec![0u8; 4 * 1024 * 1024];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for chunk in payload.as_chunks_mut::<8>().0 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *chunk = state.to_le_bytes();
    }
    fs::write(src.join("big.bin"), &payload).unwrap();
    let archive = dir.path().join("big.sac");
    pack(&src, &archive);
    let bytes = fs::read(&archive).unwrap();
    let archive_len = bytes.len() as u64;

    let (url, address, stop, join) = http_archive(bytes.clone(), false);
    let output = success(
        command()
            .args(["verify", &url, "--http-statistics"])
            .output()
            .unwrap(),
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["physical"], "verified");
    assert_eq!(report["core"], "verified");
    let stats: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let response_bytes = stats["response_bytes"].as_u64().unwrap();
    let range_requests = stats["range_requests"].as_u64().unwrap();
    assert!(
        response_bytes <= archive_len + 128 * 1024,
        "HTTP verify amplified wire bytes: {response_bytes} vs archive {archive_len}"
    );
    assert!(
        range_requests <= 12,
        "HTTP verify issued too many range GETs: {range_requests}"
    );
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::net::TcpStream::connect(address);
    let _ = join.join().unwrap();

    // Flip 1 byte in the middle of the payload -> HTTP verify MUST fail closed.
    let mut corrupt = bytes;
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0x80;
    let (bad_url, bad_addr, bad_stop, bad_join) = http_archive(corrupt, false);
    let out = command().args(["verify", &bad_url]).output().unwrap();
    failed(&out, "Integrity");
    bad_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::net::TcpStream::connect(bad_addr);
    let _ = bad_join.join().unwrap();
}

#[test]
fn verify_validate_profiles_and_pack_entry_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a.txt"), b"hello profiles").unwrap();
    let plain = dir.path().join("plain.sac");
    pack(&src, &plain);

    // 1. Plain archive: default verify => unchecked; --validate-profiles => absent.
    let v_default: serde_json::Value =
        serde_json::from_slice(&run(&["verify".as_ref(), arg(&plain)]).stdout).unwrap();
    assert_eq!(v_default["profile"], "unchecked");
    let v_checked: serde_json::Value = serde_json::from_slice(
        &run(&[
            "verify".as_ref(),
            arg(&plain),
            "--validate-profiles".as_ref(),
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(v_checked["profile"], "absent");

    // 2. Embedded recovery profile: default verify => unchecked; --validate-profiles => verified.
    let emb = dir.path().join("emb.sac");
    run(&[
        "recovery".as_ref(),
        "embed".as_ref(),
        arg(&plain),
        arg(&emb),
    ]);
    let v_emb_default: serde_json::Value =
        serde_json::from_slice(&run(&["verify".as_ref(), arg(&emb)]).stdout).unwrap();
    assert_eq!(v_emb_default["profile"], "unchecked");
    let v_emb_checked: serde_json::Value = serde_json::from_slice(
        &run(&["verify".as_ref(), arg(&emb), "--validate-profiles".as_ref()]).stdout,
    )
    .unwrap();
    assert_eq!(v_emb_checked["profile"], "verified");
    assert_eq!(v_emb_checked["metadata_profile"], "absent");

    // 3. Metadata profile: --validate-profiles => both profile & metadata_profile verified.
    let live = dir.path().join("live.sac");
    run(&["pack".as_ref(), "--live".as_ref(), arg(&src), arg(&live)]);
    let val_file = dir.path().join("val.json");
    fs::write(&val_file, b"\"ok\"").unwrap();
    run(&[
        "metadata".as_ref(),
        "set".as_ref(),
        arg(&live),
        "org.example.state".as_ref(),
        arg(&val_file),
        "--json".as_ref(),
    ]);
    let v_meta: serde_json::Value = serde_json::from_slice(
        &run(&[
            "verify".as_ref(),
            arg(&live),
            "--validate-profiles".as_ref(),
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(v_meta["profile"], "verified");
    assert_eq!(v_meta["metadata_profile"], "verified");

    // 4. `sac pack --max-entries` stops early on large directories and excludes output file.
    let many = dir.path().join("many");
    fs::create_dir(&many).unwrap();
    for i in 0..50 {
        fs::write(many.join(format!("f{i:03}")), b"x").unwrap();
    }
    let denied = command()
        .args([
            "pack".as_ref(),
            "--max-entries".as_ref(),
            "10".as_ref(),
            arg(&many),
            arg(&dir.path().join("denied.sac")),
        ])
        .output()
        .unwrap();
    failed(&denied, "LimitExceeded");

    // Destination archive placed inside source dir must not consume entry budget.
    let inside_out = many.join("archive-inside.sac");
    run(&[
        "pack".as_ref(),
        "--max-entries".as_ref(),
        "50".as_ref(),
        arg(&many),
        arg(&inside_out),
    ]);
}
