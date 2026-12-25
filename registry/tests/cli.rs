mod common;
#[cfg(unix)]
#[path = "../../tests/support/terminal.rs"]
mod terminal;

use common::{Archive, blobs, damage, titled};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
#[cfg(unix)]
use std::{
    io::{BufRead, BufReader},
    process::Stdio,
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
        fails(&run(root, arguments), "no registry at .sac-registry");
    }
    assert!(!root.join(".sac-registry").exists());

    let at = ["--registry", "registry"];
    let local = |arguments: &[&str]| run(root, &[&at, arguments].concat());
    let release = json(&local(&["publish", "team/sample@1", "one.sac"]));
    assert_eq!(release["reference"], "team/sample@1");
    json(&local(&["publish", "team/sample@2", "two.sac"]));
    fails(
        &local(&["publish", "team/sample@1", "two.sac"]),
        "publish a new version",
    );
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
    fails(&fetch(&wrong), "--sha256");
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
    fails(&report, "1 problem;");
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
        let output = run(root, &["keygen", file]);
        json(&output)["public_key"].as_str().unwrap().to_owned()
    };
    let (owner, other) = (public("owner.key"), public("other.key"));
    fails(&run(root, &["keygen", "-o", "owner.key"]), "exists");
    let local = |arguments: &[&str]| run(root, &[&["--registry", "registry"], arguments].concat());

    fails(&local(&["publishers", "show"]), "no registry at registry");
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
    fails(&trusted("team/a@1"), "no such file");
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
        "no registry at registry",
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
    // The listing of a remote release is that of its archive.
    let files = remote(&["files", "team/sample@1"], "writer");
    let local = command(root)
        .args(["--registry", "registry", "files", "team/sample@1"])
        .output()
        .unwrap();
    assert!(files.status.success() && !files.stdout.is_empty());
    assert_eq!(files.stdout, local.stdout);
    assert!(String::from_utf8_lossy(&files.stdout).contains("\"path\":\"payload.bin\""));
    fails(
        &remote(&["read", "team/sample@1", "no"], "writer"),
        "no resource \"no\"",
    );
    fails(&remote(&["gc"], "writer"), "not a URL");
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

/// Splice and other programs show captured errors to people as they are.
#[test]
fn captured_errors_are_text_unless_json_is_requested() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    fs::write(root.join("one.sac"), titled("Errors")).unwrap();
    json(&run(root, &["publish", "team/a@1", "one.sac"]));
    let error = |arguments: &[&str]| {
        let output = run(root, arguments);
        assert!(output.stdout.is_empty());
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    assert_eq!(
        error(&["resolve", "team/a@2"]),
        (1, "sac-registry: not found: team/a@2\n".into())
    );
    let (code, text) = error(&["resolve", "team/a"]);
    assert_eq!(code, 2);
    assert!(text.starts_with("sac-registry: invalid value"), "{text}");
    assert!(text.contains("this has no @VERSION"), "{text}");
    let (_, text) = error(&["publish", "team/b@1", "one.sac", "--registry", "."]);
    assert!(text.contains("holds other files such as one.sac"), "{text}");
    assert_eq!(
        fs::read_dir(root).unwrap().count(),
        2,
        "nothing was created"
    );
    fs::write(root.join("notes.txt"), "not an archive".repeat(100)).unwrap();
    let (_, text) = error(&["publish", "team/b@1", "notes.txt"]);
    assert!(text.contains("not a SAC archive"), "{text}");
    let (_, text) = error(&["publish", "team/b@1", "no.sac"]);
    assert_eq!(text, "sac-registry: no.sac: no such file\n");
    let (_, text) = error(&["fetch", "team/a@1", "-o", "one.sac"]);
    assert!(
        text.ends_with("one.sac already exists, and is never replaced\n"),
        "{text}"
    );
    let (_, text) = error(&["list", "--registry", "http://user:secret@127.0.0.1:9/x"]);
    assert!(!text.contains("secret"), "{text}");
    let (_, text) = error(&["list", "--registry", "http://127.0.0.1:9"]);
    assert!(text.contains("cannot connect to 127.0.0.1:9"), "{text}");

    let coded = |arguments: &[&str], status: i32| {
        let (code, text) = error(&[arguments, &["--json"]].concat());
        assert_eq!(code, status, "{text}");
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let error = lines.last().unwrap();
        assert_eq!(error["schema"], "sac.cli-error.v1");
        error["error"]["code"].as_str().unwrap().to_owned()
    };
    assert_eq!(coded(&["resolve", "team/a@2"], 1), "NotFound");
    assert_eq!(coded(&["read", "team/a@1", "no"], 1), "NotFound");
    assert_eq!(coded(&["list", "--registry", "none"], 1), "NotFound");
    assert_eq!(coded(&["fetch", "team/a@1", "-o", "one.sac"], 1), "Io");
    assert_eq!(coded(&["resolve", "team/a"], 2), "Usage");
    assert_eq!(coded(&["fetch"], 2), "Usage");
    json(&run(root, &["delete", "team/a@1"]));
    assert_eq!(coded(&["resolve", "team/a@1"], 1), "Deleted");
}

#[cfg(unix)]
#[test]
fn a_person_at_a_terminal_reads_text() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    fs::write(root.join("one.sac"), titled("Terminal \u{1b}[2J title")).unwrap();
    let person = |arguments: &[&str]| {
        let mut command = command(root);
        command.env("SAC_REGISTRY_COMMAND", "sac registry");
        let (status, text) = terminal::on_terminal(command.args(arguments));
        (status.code().unwrap(), text)
    };
    let (code, text) = person(&[]);
    assert_eq!(code, 0);
    assert!(text.contains("Usage: sac registry"), "{text}");
    let (code, text) = person(&["list"]);
    assert_eq!(code, 1);
    assert!(
        text.contains("sac registry: there is no registry at .sac-registry"),
        "{text}"
    );
    assert!(text.contains("Publish an archive to create one"), "{text}");
    let (_, text) = person(&["keygen", "-o", "key"]);
    let key = text.lines().last().unwrap().to_owned();
    assert!(key.starts_with("ed25519:"), "{text}");
    assert!(!text.contains(fs::read_to_string(root.join("key")).unwrap().trim()));
    let (_, text) = person(&["publish", "team/a@1", "one.sac", "--key", "key"]);
    assert!(text.contains("Published team/a@1 ("), "{text}");
    assert!(text.contains(&format!("Signed by   {key}")), "{text}");
    let (_, text) = person(&["resolve", "team/a@1"]);
    assert!(
        text.contains("title       Terminal \u{fffd}[2J title"),
        "{text}"
    );
    let (_, text) = person(&["list"]);
    assert!(text.ends_with("  team/a@1\n1 release\n"), "{text}");
    let (_, text) = person(&["files", "team/a@1", "--trust-key", &key]);
    assert!(text.contains("  payload.bin\n"), "{text}");
    let (_, text) = person(&["read", "team/a@1", "no"]);
    assert!(text.contains("`sac registry files` shows them"), "{text}");
    let (_, text) = person(&["resolve", "team/a@2"]);
    assert!(text.contains("Run `sac registry list`"), "{text}");
    let (_, text) = person(&["publishers", "allow", "team", &key]);
    assert!(
        text.contains(&format!("  team                 {key}\n")),
        "{text}"
    );
    let (_, text) = person(&["verify"]);
    assert!(text.starts_with("The registry is intact"), "{text}");
    let (_, text) = person(&["gc"]);
    assert!(text.starts_with("Nothing to remove"), "{text}");
    let (_, text) = person(&["list", "--json"]);
    assert!(text.starts_with("[{\"reference\":\"team/a@1\""), "{text}");

    damage(&blobs_at(root));
    let (code, text) = person(&["verify"]);
    assert_eq!(code, 1);
    assert!(text.contains("The registry is damaged"), "{text}");
    assert!(text.contains("affects team/a@1"), "{text}");
}

#[cfg(unix)]
fn blobs_at(root: &Path) -> std::path::PathBuf {
    let copy = root.join("registry");
    std::os::unix::fs::symlink(root.join(".sac-registry"), &copy).unwrap();
    blobs(root).remove(0)
}

/// The shortest way there and back, through each kind of registry address.
#[test]
fn directories_publish_and_extract_without_other_commands() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    let tree = |name: &str, files: &[(&str, &str)]| {
        for (path, text) in files {
            let path = root.join(name).join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
    };
    let files = [
        ("a.txt", "one"),
        ("sub/b.txt", "two"),
        ("sub/c/d.txt", "three"),
    ];
    tree("docs", &files);
    // The same content in another order of creation is the same archive.
    let mut reversed = files;
    reversed.reverse();
    tree("again", &reversed);
    fs::create_dir(root.join("docs/empty")).unwrap();
    fs::create_dir(root.join("again/empty")).unwrap();

    let publish = |name: &str| json(&run(root, &["publish", "team/docs@1", name]));
    let release = publish("docs");
    assert_eq!(publish("again"), release);
    fs::write(root.join("again/a.txt"), "changed").unwrap();
    fails(
        &run(root, &["publish", "team/docs@1", "again"]),
        "publish a new version",
    );
    let report = json(&run(root, &["extract", "team/docs@1", "out"]));
    assert_eq!(
        (&report["files"], &report["logical_bytes"]),
        (&"3".into(), &"11".into())
    );
    for (path, text) in files {
        assert_eq!(
            fs::read_to_string(root.join("out").join(path)).unwrap(),
            text
        );
    }
    assert!(root.join("out/empty").is_dir());
    fails(&run(root, &["extract", "team/docs@1", "out"]), "exists");

    // Copies keep the release, and the copy extracts the same files.
    let copied = json(&run(root, &["copy", "team/docs@1", "--to", "other"]));
    assert_eq!(copied, release);
    let other = root.join("other");
    let url = reqwest::Url::from_file_path(&other).unwrap().to_string();
    json(&run(
        root,
        &["extract", "team/docs@1", "copy", "--registry", &url],
    ));
    assert_eq!(
        fs::read_to_string(root.join("copy/sub/b.txt")).unwrap(),
        "two"
    );
    // Contained untrusted extraction writes content/ and report.cbor.
    let unpacked = json(&run(root, &["unpack", "team/docs@1", "unpacked"]));
    assert_eq!(unpacked["schema"], "sac.extraction-result.v1");
    assert_eq!(unpacked["report"]["files"], "3");
    assert!(root.join("unpacked/report.cbor").is_file());
    assert_eq!(
        fs::read_to_string(root.join("unpacked/content/sub/b.txt")).unwrap(),
        "two"
    );
    // `read --offset` streams through EOF when `--length` is omitted.
    let tail = run(
        root,
        &["read", "team/docs@1", "sub/c/d.txt", "--offset", "2"],
    );
    assert!(tail.status.success(), "{tail:?}");
    assert_eq!(tail.stdout, b"ree");
    let slice = run(
        root,
        &[
            "read",
            "team/docs@1",
            "sub/c/d.txt",
            "--offset",
            "1",
            "--length",
            "3",
        ],
    );
    assert!(slice.status.success(), "{slice:?}");
    assert_eq!(slice.stdout, b"hre");
    fails(&run(root, &["unpack", "team/docs@1", "unpacked"]), "exists");
    fails(
        &run(root, &["copy", "team/docs@2", "--to", "other"]),
        "not found",
    );
    let missing = run(root, &["copy", "team/docs@1", "--to", "ftp://x"]);
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn completion_knows_every_command_and_option() {
    let root = TempDir::new().unwrap();
    let complete = |words: &[&str]| {
        let arguments: Vec<_> = ["__complete"].iter().chain(words).copied().collect();
        let output = run(root.path(), &arguments);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = String::from_utf8(output.stdout).unwrap();
        let names = text.lines().map(|line| line.split('\t').next().unwrap());
        names.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(complete(&["ver"]), "verify");
    assert_eq!(complete(&["publishers", "allow"]), "allow allow-unsigned");
    assert_eq!(complete(&["fetch", "--trust"]), "--trust --trust-key");
    // The value of an option is no command.
    assert_eq!(complete(&["--registry", "list", "fet"]), "fetch");
    assert_eq!(complete(&["--registry", "l"]), "");
    assert_eq!(complete(&["completions", ""]), "bash zsh fish");
    // The shell completes file names here.
    for words in [&["publish", "a/b@1", ""][..], &["list", "--", "-"], &[]] {
        assert_eq!(complete(words), "", "{words:?}");
    }
    let output = run(root.path(), &["completions", "fish"]);
    assert!(String::from_utf8_lossy(&output.stdout).contains("complete -c sac-registry"));
}

/// `sac registry` is a `sac` command, and `sac-registry` is run by programs that
/// show its messages. Only captured messages without `--json` differ.
#[test]
fn captured_errors_follow_the_command_that_was_typed() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    let companion = |arguments: &[&str]| {
        let mut command = command(root);
        command.env("SAC_REGISTRY_COMMAND", "sac registry");
        command.args(arguments).output().unwrap()
    };
    for (arguments, code, status) in [
        (&["list"][..], "NotFound", 1),
        (&["resolve", "team/a"], "Usage", 2),
        (&["keygen"], "Usage", 2),
        (&["nothing"], "Usage", 2),
    ] {
        let output = companion(arguments);
        assert_eq!(output.status.code(), Some(status));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["schema"], "sac.cli-error.v1");
        assert_eq!(error["error"]["code"], code);

        let output = run(root, arguments);
        assert_eq!(output.status.code(), Some(status));
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.starts_with("sac-registry: "), "{text}");

        let output = run(root, &[arguments, &["--json"]].concat());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            error
        );
    }
}

#[test]
fn a_key_file_is_an_argument_or_an_option_but_not_both() {
    let root = TempDir::new().unwrap();
    let root = root.path();
    for arguments in [
        &["keygen", "a.key"][..],
        &["keygen", "--output", "b.key"],
        &["keygen", "-o", "c.key"],
    ] {
        json(&run(root, arguments));
    }
    for name in ["a.key", "b.key", "c.key"] {
        assert!(root.join(name).exists());
    }
    let output = run(root, &["keygen", "d.key", "-o", "e.key"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!root.join("d.key").exists() && !root.join("e.key").exists());
}
