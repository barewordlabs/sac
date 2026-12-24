mod common;

use common::{Archive, blobs, damage, titled};
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

fn command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sac-registry"));
    command.current_dir(root).env_clear();
    // Windows needs this variable to open sockets.
    if let Some(value) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", value);
    }
    command
}

fn run(root: &Path, arguments: &[&str]) -> Output {
    command(root).args(arguments).output().unwrap()
}

fn json(output: &Output) -> Value {
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fails(output: &Output, text: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(error.contains(text), "{error}");
}

#[test]
fn the_local_workflow_runs_from_publication_to_collection() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    let bytes = titled("Command");
    fs::write(root.join("one.sac"), &bytes).unwrap();
    let other = Archive {
        edit: 1,
        nodes: 40,
        ..Archive::default()
    };
    fs::write(root.join("two.sac"), other.build()).unwrap();

    // Reading commands report a missing registry and do not create one.
    for arguments in [&["list"][..], &["resolve", "a/b@1"], &["verify"], &["gc"]] {
        fails(&run(root, arguments), "no SAC registry");
    }
    assert!(!root.join(".sac-registry").exists());

    let at = ["--registry", "registry"];
    let local = |arguments: &[&str]| run(root, &[&at, arguments].concat());
    let release = json(&local(&["publish", "team/sample@1", "one.sac"]));
    assert_eq!(release["reference"], "team/sample@1");
    json(&local(&["publish", "team/sample@2", "two.sac"]));
    fails(&local(&["publish", "team/sample@1", "two.sac"]), "exists");
    assert_eq!(json(&local(&["resolve", "team/sample@1"])), release);
    let count = |arguments: &[&str]| json(&local(arguments)).as_array().unwrap().len();
    assert_eq!(count(&["list"]), 2);
    assert_eq!(count(&["list", "--limit", "1"]), 1);
    assert_eq!(count(&["list", "--after", "team/sample@1"]), 1);
    assert_eq!(count(&["list", "--prefix", "other/"]), 0);
    let read = local(&[
        "read",
        "team/sample@1",
        "payload.bin",
        "--offset",
        "9",
        "--length",
        "4",
    ]);
    assert_eq!(read.stdout, [139; 4]);
    let whole = local(&["read", "team/sample@1", "payload.bin"]);
    assert_eq!(whole.stdout.len(), 512 << 10);

    let pin = release["artifact"]["sha256"].as_str().unwrap();
    let wrong = "0".repeat(64);
    let fetch = |pin: &str| local(&["fetch", "team/sample@1", "-o", "out.sac", "--sha256", pin]);
    fails(&fetch(&wrong), "pin");
    assert_eq!(json(&fetch(pin)), release);
    assert!(fs::read(root.join("out.sac")).unwrap() == bytes);

    json(&local(&["delete", "team/sample@2"]));
    fails(&local(&["resolve", "team/sample@2"]), "deleted");
    let abandoned = root.join("registry/staging/.tmpAbandoned");
    fs::write(&abandoned, b"partial").unwrap();
    let planned = json(&local(&["gc", "--grace-seconds", "0", "--dry-run"]));
    assert!(abandoned.exists());
    let done = json(&local(&["gc", "--grace-seconds", "0"]));
    assert_eq!(
        (&planned["bytes"], &done["archives"]),
        (&done["bytes"], &1.into())
    );

    assert!(!abandoned.exists());
    assert_eq!(json(&local(&["gc"]))["archives"], 0);
    assert_eq!(json(&local(&["verify"]))["problems"], Value::Array(vec![]));
    damage(&blobs(root)[0]);
    let report = local(&["verify"]);
    fails(&report, "1 problems");
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["problems"][0]["kind"], "blob");
    json(&local(&["publish", "team/sample@1", "one.sac"]));
    json(&local(&["verify"]));
    assert_eq!(json(&local(&["upgrade"]))["upgraded"], false);
}

#[test]
fn publishers_sign_and_readers_require_their_keys() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    fs::write(root.join("one.sac"), titled("Signed")).unwrap();
    let public = |file: &str| {
        let output = run(root, &["keygen", "--output", file]);
        json(&output)["public_key"].as_str().unwrap().to_owned()
    };
    let (owner, other) = (public("owner.key"), public("other.key"));
    fails(&run(root, &["keygen", "-o", "owner.key"]), "exists");
    let local = |arguments: &[&str]| run(root, &[&["--registry", "registry"], arguments].concat());

    fails(&local(&["publishers", "show"]), "no SAC registry");
    let allowed = local(&["publishers", "allow", "team", &owner]);
    assert_eq!(json(&allowed)["publishers"]["team"]["keys"][0], owner);
    assert!(String::from_utf8_lossy(&allowed.stderr).contains("no longer be published"));
    fails(&local(&["publish", "team/a@1", "one.sac"]), "not signed");
    let publish = |key: &str| local(&["publish", "team/a@1", "one.sac", "--key", key]);
    fails(&publish("other.key"), "untrusted");
    let release = json(&publish("owner.key"));
    assert_eq!(release["signatures"][0]["key"], owner);

    // Without a policy, a reader learns what the registry says about it.
    let fetch = |output: &str, trust: &[&str]| {
        local(&[&["fetch", "team/a@1", "-o", output], trust].concat())
    };
    let open = fetch("open.sac", &[]);
    json(&open);
    assert!(String::from_utf8_lossy(&open.stderr).contains(&owner));
    json(&fetch("key.sac", &["--trust-key", &owner]));
    fails(&fetch("no.sac", &["--trust-key", &other]), "untrusted");
    assert!(!root.join("no.sac").exists());
    let trust = ["--trust-key", other.as_str()];
    let read = ["read", "team/a@1", "payload.bin", "--length", "3"];
    let refused = local(&[&read[..], &trust].concat());
    fails(&refused, "untrusted");
    assert!(refused.stdout.is_empty());
    let hidden = local(&[&["list"][..], &trust].concat());
    assert_eq!(json(&hidden), Value::Array(vec![]));
    assert!(String::from_utf8_lossy(&hidden.stderr).contains("team/a@1"));

    // The same rules as a file, which the environment can name.
    let edit = |arguments: &[&str]| {
        json(&run(
            root,
            &[&["publishers", "--file", "trust.json"], arguments].concat(),
        ))
    };
    edit(&["allow", "team/a", &owner, &other]);
    edit(&["remove", "team/a", &other]);
    edit(&["allow-unsigned", "scratch"]);
    let trusted = |name: &str| {
        command(root)
            .args(["--registry", "registry", "resolve", name])
            .env("SAC_REGISTRY_TRUST", "trust.json")
            .output()
            .unwrap()
    };
    assert_eq!(json(&trusted("team/a@1")), release);
    edit(&["remove", "team/a"]);
    fails(&trusted("team/a@1"), "no trusted publisher");
    fs::write(root.join("trust.json"), "{}").unwrap();
    fails(&trusted("team/a@1"), "trust.json");
    fs::remove_file(root.join("trust.json")).unwrap();
    fails(&trusted("team/a@1"), "no trust policy");
}

#[test]
fn exposure_rules_apply_before_the_server_listens() {
    let root = TempDir::new().unwrap();
    let serve = |arguments: &[&str], tokens: &[(&str, &str)]| {
        command(root.path())
            .args(["--registry", "registry", "serve"])
            .args(arguments)
            .envs(tokens.iter().copied())
            .output()
            .unwrap()
    };
    let token = [("SAC_REGISTRY_TOKEN", "writer")];
    let reader = [("SAC_REGISTRY_READ_TOKEN", "reader")];
    fails(&serve(&["--listen", "0.0.0.0:0"], &[]), "non-loopback");
    fails(
        &serve(
            &["--listen", "0.0.0.0:0", "--writable", "--public-read"],
            &[],
        ),
        "SAC_REGISTRY_TOKEN",
    );
    fails(&serve(&["--writable"], &reader), "SAC_REGISTRY_TOKEN");
    // The command line accepts this one, and stops at the missing registry.
    fails(
        &serve(&["--listen", "0.0.0.0:0"], &token),
        "no SAC registry",
    );
    assert!(!root.path().join("registry").exists());
}

#[cfg(unix)]
#[test]
fn a_served_registry_answers_and_stops_on_sigterm() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    fs::write(root.join("one.sac"), titled("Served")).unwrap();
    /// Stops the server also when an assertion fails.
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let server = command(root)
        .args(["--registry", "registry", "serve"])
        .args(["--listen", "127.0.0.1:0", "--writable"])
        .env("SAC_REGISTRY_TOKEN", "writer")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server = Running(server);
    let mut log = BufReader::new(server.0.stderr.take().unwrap())
        .lines()
        .map(Result::unwrap);
    // A registry without owners says so before it listens.
    assert!(log.next().unwrap().contains("publishers allow"));
    let line = log.next().unwrap();
    let url = format!("http://{}", line.rsplit(' ').next().unwrap());
    let remote = |arguments: &[&str], token: &str| {
        command(root)
            .args(["--registry", &url])
            .args(arguments)
            .env("SAC_REGISTRY_TOKEN", token)
            .output()
            .unwrap()
    };
    let release = json(&remote(&["publish", "team/sample@1", "one.sac"], "writer"));
    fails(&remote(&["list"], "other"), "denied");
    assert_eq!(json(&remote(&["list"], "writer"))[0], release);
    json(&remote(
        &["fetch", "team/sample@1", "-o", "out.sac"],
        "writer",
    ));
    let read = remote(
        &["read", "team/sample@1", "payload.bin", "--length", "3"],
        "writer",
    );
    assert_eq!(read.stdout, [139; 3]);
    fails(&remote(&["gc"], "writer"), "local registry directory");
    let stopped = Command::new("kill")
        .arg(server.0.id().to_string())
        .status()
        .unwrap();
    assert!(stopped.success());
    assert!(server.0.wait().unwrap().success());
    let log: Vec<_> = log.collect();
    assert!(log.iter().any(|line| line.contains("\"status\":201")));
    assert!(log.iter().all(|line| !line.contains("writer")));
}
