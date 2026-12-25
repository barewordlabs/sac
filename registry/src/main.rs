use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use sac::{
    cli::{
        self, completion, listing,
        terminal::{Format, Progress, bytes, counted, number, output_was_closed, plain},
    },
    resources::{ArchiveReader, Limits, path_from_str},
};
use sac_registry::{
    Annotation, Archive, Collection, Connection, Credentials, DEFAULT_MAX_BYTES, Error, Locator,
    Observer, Page, Query, Reference, Registry, Release, Result, Settings, Step, Verification, oci,
    server,
    trust::{Policy, PublicKey, Scope, SigningKey},
};
use std::{
    ffi::OsString,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

const COMMON: &str = "Common options";
const RELEASE: &str = "NAMESPACE/NAME@VERSION";

#[derive(Parser)]
#[command(
    version,
    about = "Publish, find and fetch sealed SAC archives by name",
    after_help = "A release is written NAMESPACE/NAME@VERSION, and never changes.\n\
        At a terminal, results are text. Otherwise they are JSON. --json selects JSON."
)]
struct Args {
    /// A directory, the https:// URL of a server, or an oci:// repository.
    #[arg(
        long,
        global = true,
        env = "SAC_REGISTRY",
        value_name = "PATH|URL",
        default_value = ".sac-registry",
        help_heading = COMMON
    )]
    registry: Locator,
    /// Largest archive to accept. The default is 8 GiB.
    #[arg(
        long,
        global = true,
        default_value_t = DEFAULT_MAX_BYTES,
        hide_default_value = true,
        value_name = "BYTES",
        help_heading = COMMON
    )]
    max_bytes: u64,
    /// Accept only releases that this trust policy file permits.
    #[arg(
        long,
        global = true,
        env = "SAC_REGISTRY_TRUST",
        value_name = "FILE",
        help_heading = COMMON
    )]
    trust: Option<PathBuf>,
    /// Accept only releases that this key signed, instead of a policy file.
    /// Repeat the option to accept any one of several keys.
    #[arg(long, global = true, value_name = "ed25519:HEX", help_heading = COMMON)]
    trust_key: Vec<PublicKey>,
    /// Write results, errors and notices as JSON.
    #[arg(long, global = true, help_heading = COMMON)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Publish an archive or a directory under a name and version.
    Publish {
        #[arg(value_name = RELEASE)]
        reference: Reference,
        /// A sealed archive, or a directory to pack into one.
        archive: PathBuf,
        /// Name the profile that this release is mainly for.
        #[arg(long)]
        profile: Option<String>,
        /// Sign the release with this key file. Publish the same archive again
        /// with another key to add a signature.
        #[arg(long, env = "SAC_REGISTRY_SIGNING_KEY", value_name = "FILE")]
        key: Vec<PathBuf>,
    },
    /// Create a signing key and print its public key.
    Keygen {
        /// The new file that keeps the secret key.
        #[arg(value_name = "NEW-KEY-FILE", required_unless_present = "output")]
        file: Option<PathBuf>,
        /// The same as the argument.
        #[arg(short, long, value_name = "NEW-KEY-FILE", conflicts_with = "file")]
        output: Option<PathBuf>,
    },
    /// Show or change which publishers may use which names.
    Publishers {
        /// Change this trust policy file instead of the registry's own policy.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        #[command(subcommand)]
        action: Publishers,
    },
    /// Show the size, digests, profiles and signers of a release.
    Resolve {
        #[arg(value_name = RELEASE)]
        reference: Reference,
    },
    /// List releases, optionally selecting a declared profile and version.
    List {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, requires = "profile")]
        profile_version: Option<u32>,
        #[arg(long)]
        tag: Option<String>,
        /// Keep references that start with this text, such as `team/`.
        #[arg(long)]
        prefix: Option<String>,
        /// Continue after this reference.
        #[arg(long)]
        after: Option<String>,
        /// Stop after this many releases. The default lists all of them.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Write the archive of a release to a new file, and verify it.
    Fetch {
        #[arg(value_name = RELEASE)]
        reference: Reference,
        #[arg(short, long)]
        output: PathBuf,
        /// Require this SHA-256 digest of the archive.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Restore the files of a release in a new directory. Links can name paths
    /// outside of it, so use this for publishers that you trust.
    Extract {
        #[arg(value_name = RELEASE)]
        reference: Reference,
        directory: PathBuf,
    },
    /// Extract a release safely for input that you do not trust. Writes
    /// `content/` with portable names and `report.cbor`, without applying
    /// links or permissions.
    Unpack {
        #[arg(value_name = RELEASE)]
        reference: Reference,
        directory: PathBuf,
    },
    /// Copy releases to another registry of any kind, with their signatures.
    Copy {
        #[arg(value_name = RELEASE, required = true)]
        references: Vec<Reference>,
        /// Where to copy them: a directory, an https:// URL or an oci://
        /// repository. SAC_REGISTRY_TO_TOKEN holds the token for it.
        #[arg(long, value_name = "PATH|URL")]
        to: Locator,
    },
    /// List the files in a release, without fetching it.
    Files {
        #[arg(value_name = RELEASE)]
        reference: Reference,
    },
    /// Write one file of a release to standard output. A remote registry sends
    /// only the byte ranges that hold it.
    Read {
        #[arg(value_name = RELEASE)]
        reference: Reference,
        /// Path of the file inside the archive.
        resource: String,
        /// Start at this byte offset (streams to EOF unless --length is set).
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long)]
        length: Option<u64>,
    },
    /// Withdraw a release. Its name stays reserved for the same archive.
    Delete {
        #[arg(value_name = RELEASE)]
        reference: Reference,
    },
    /// Reclaim storage that no release uses.
    Gc {
        /// Keep unused entries that are younger than this.
        #[arg(long, default_value_t = 86_400)]
        grace_seconds: u64,
        /// Report what would be removed, without removing it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Check every release and all data that it needs.
    Verify,
    /// Convert a registry that uses the version 1 store format.
    Upgrade,
    /// Print a script that makes a shell complete arguments on Tab.
    Completions {
        #[arg(value_parser = completion::SHELLS)]
        shell: String,
    },
    /// Serve a local registry, read-only unless --writable is supplied.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: SocketAddr,
        #[arg(long)]
        writable: bool,
        /// Let anyone read. Writing still requires SAC_REGISTRY_TOKEN.
        #[arg(long)]
        public_read: bool,
        /// Memory for restored archive sections, in MiB.
        #[arg(long, default_value_t = 256)]
        cache_mib: usize,
        #[arg(long, default_value_t = 1024)]
        max_connections: usize,
        /// Do not log requests.
        #[arg(long)]
        quiet: bool,
    },
}

/// A scope is `*`, `NAMESPACE` or `NAMESPACE/NAME`. The most specific scope
/// decides. Once a policy exists, names without a scope are refused.
#[derive(Subcommand)]
enum Publishers {
    /// Show the policy.
    Show,
    /// Require one of these keys for a scope.
    Allow {
        scope: Scope,
        #[arg(required = true)]
        keys: Vec<PublicKey>,
    },
    /// Accept releases without a trusted signature in a scope.
    AllowUnsigned { scope: Scope },
    /// Remove one key from a scope, or the whole scope.
    Remove {
        scope: Scope,
        key: Option<PublicKey>,
    },
}

/// Where results, notices and errors go, and in which form.
struct Console {
    program: &'static str,
    json: bool,
    /// Whether notices and errors are JSON. `--json` selects that. `sac registry`
    /// does what every `sac` command does, so captured ones are JSON too. Other
    /// programs run `sac-registry` itself and show its captured text to people.
    json_messages: bool,
    progress: Arc<Progress>,
}

/// Shows the steps of the library on the progress line.
struct Reporter(Arc<Progress>);

impl Observer for Reporter {
    fn start(&self, step: Step, total: Option<u64>) {
        let label = match step {
            Step::Checking => "Checking",
            Step::Sending => "Sending",
            Step::Receiving => "Receiving",
            Step::Waiting => "Waiting for the registry",
        };
        self.0.start(label, total);
    }

    fn advance(&self, bytes: u64) {
        self.0.advance(bytes);
    }
}

impl Console {
    /// Follow a long command. The others need no progress line.
    fn follow(mut self, command: &Command) -> Self {
        let long = matches!(
            command,
            Command::Publish { .. }
                | Command::Fetch { .. }
                | Command::Gc { .. }
                | Command::Verify
                | Command::Upgrade
                | Command::Extract { .. }
                | Command::Unpack { .. }
                | Command::Copy { .. }
        );
        if long {
            self.progress = Arc::new(Progress::new(self.json));
        }
        self
    }

    fn observer(&self) -> Arc<dyn Observer> {
        Arc::new(Reporter(self.progress.clone()))
    }

    fn is_text(&self) -> bool {
        Format::stdout(self.json).is_text()
    }

    /// Write a result as text for a person, or as JSON for a program.
    fn result(&self, value: &impl serde::Serialize, text: impl FnOnce() -> String) -> Result<()> {
        self.progress.finish();
        let mut out = io::stdout().lock();
        if self.is_text() {
            writeln!(out, "{}", text())?;
        } else {
            serde_json::to_writer(&mut out, value)?;
            writeln!(out)?;
        }
        out.flush()?;
        Ok(())
    }

    /// Say something on standard error that does not stop the command.
    fn notice(&self, message: &str) {
        self.progress.message(&if self.json_messages {
            serde_json::json!({"schema": "sac.cli-notice.v1", "message": message}).to_string()
        } else {
            format!("{}: {}", self.program, plain(message))
        });
    }

    fn error(&self, code: &str, message: &str, hint: Option<&str>) {
        self.progress.finish();
        if self.json_messages {
            let error = serde_json::json!({"code": code, "message": message});
            eprintln!(
                "{}",
                serde_json::json!({"schema": "sac.cli-error.v1", "error": error})
            );
            return;
        }
        eprintln!("{}: {}", self.program, plain(message));
        if let Some(hint) = hint
            && Format::stderr(false).is_text()
        {
            eprintln!("{hint}");
        }
    }
}

fn main() -> ExitCode {
    let companion =
        std::env::var_os("SAC_REGISTRY_COMMAND").is_some_and(|value| value == "sac registry");
    let program = if companion {
        "sac registry"
    } else {
        "sac-registry"
    };
    let json = std::env::args_os()
        .take_while(|argument| argument != "--")
        .any(|argument| argument == "--json");
    let mut console = Console {
        program,
        json,
        json_messages: json || companion && !Format::stderr(false).is_text(),
        progress: Arc::default(),
    };
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    if let [request, words @ ..] = &words[..]
        && request == completion::REQUEST
    {
        let _ = io::stdout().write_all(candidates(words).as_bytes());
        return ExitCode::SUCCESS;
    }
    let command = Args::command().bin_name(program);
    let parsed = command
        .try_get_matches()
        .and_then(|matches| Args::from_arg_matches(&matches));
    let args = match parsed {
        Ok(args) => args,
        Err(error) => return usage(&console, &error),
    };
    console = console.follow(&args.command);
    match run(args, &console) {
        Ok(code) => code,
        Err(Error::Io(error)) if output_was_closed(&error) => ExitCode::SUCCESS,
        Err(Error::Sac(error)) if output_was_closed(&error) => ExitCode::SUCCESS,
        Err(error) => {
            let hint = hint(program, &error);
            console.error(error.code(), &message(&error), hint.as_deref());
            ExitCode::FAILURE
        }
    }
}

/// Candidates for the last word, for a completion script. The shell completes
/// file names if there are none.
fn candidates(words: &[OsString]) -> String {
    let words: Vec<_> = words.iter().map(|word| word.to_string_lossy()).collect();
    let Some((current, before)) = words.split_last() else {
        return String::new();
    };
    let mut root = Args::command();
    root.build();
    let mut command = &root;
    let mut before = before.iter();
    let mut rows = Vec::new();
    while let Some(word) = before.next() {
        if word == "--" {
            return String::new();
        }
        let option = word.strip_prefix("--").and_then(|name| {
            command
                .get_arguments()
                .find(|option| option.get_long() == Some(name))
        });
        if option.is_some_and(|option| option.get_action().takes_values()) {
            if before.next().is_none() {
                return String::new();
            }
        } else if let Some(inner) = command.find_subcommand(&**word) {
            command = inner;
        }
    }
    let about = |text: Option<&clap::builder::StyledStr>| {
        let text = text.map(ToString::to_string).unwrap_or_default();
        let line = text.lines().next().unwrap_or_default();
        line.trim_end_matches('.').to_owned()
    };
    if current.starts_with('-') {
        for option in command.get_arguments().filter(|row| !row.is_hide_set()) {
            if let Some(name) = option.get_long() {
                rows.push((format!("--{name}"), about(option.get_help())));
            }
        }
    } else if command.has_subcommands() {
        for inner in command.get_subcommands().filter(|row| !row.is_hide_set()) {
            rows.push((inner.get_name().to_owned(), about(inner.get_about())));
        }
    } else {
        for argument in command.get_positionals() {
            for value in argument.get_possible_values() {
                rows.push((value.get_name().to_owned(), String::new()));
            }
        }
    }
    rows.iter()
        .filter(|(name, _)| name.starts_with(&**current))
        .map(|(name, about)| format!("{name}\t{about}\n"))
        .collect()
}

/// Answer a request for help, or explain what is wrong with the arguments.
fn usage(console: &Console, error: &clap::Error) -> ExitCode {
    use clap::error::ErrorKind;
    match error.kind() {
        // Without any argument, `sac` shows its commands too.
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand if std::env::args_os().len() == 1 => {
            let _ = write!(io::stdout().lock(), "{}", error.render());
            ExitCode::SUCCESS
        }
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => error.exit(),
        _ if console.json_messages => {
            let text = error.render().to_string();
            let text = text.strip_prefix("error: ").unwrap_or(&text);
            let message = text.split("\n\n").next().unwrap_or(text);
            console.error("Usage", message.trim(), None);
            ExitCode::from(2)
        }
        _ => {
            let text = error.render().to_string();
            let text = text.strip_prefix("error: ").unwrap_or(&text);
            eprint!("{}: {text}", console.program);
            ExitCode::from(2)
        }
    }
}

/// The text of an error, without the prefix that names an I/O error.
fn message(error: &Error) -> String {
    match error {
        Error::Sac(sac::Error::Io(error)) => error.to_string(),
        error => error.to_string(),
    }
}

/// What a person can do about an error.
fn hint(program: &str, error: &Error) -> Option<String> {
    Some(match error {
        Error::NoRegistry(_) => format!(
            "Publish an archive to create one, or select another with --registry or SAC_REGISTRY.\n\
             Example: {program} publish team/docs@1 docs.sac"
        ),
        Error::NotFound(what) if what.parse::<Reference>().is_ok() => {
            format!("Run `{program} list` to see the releases.")
        }
        Error::Sac(cause) if sac::resources::NoSuchResource::cause_of(cause).is_some() => {
            format!(
                "Paths start inside the directory that was packed. `{program} files` shows them."
            )
        }
        Error::Denied(_) => "Set SAC_REGISTRY_TOKEN to a token that permits this.".into(),
        _ => return None,
    })
}

/// A release as one line with its size.
fn titled(release: &Release) -> String {
    format!(
        "{} ({})",
        plain(&release.reference),
        bytes(release.artifact.bytes)
    )
}

fn signers(release: &Release) -> Result<String> {
    let keys: Vec<_> = release.signers()?.iter().map(ToString::to_string).collect();
    Ok(if keys.is_empty() {
        "nobody".into()
    } else {
        keys.join("\n              ")
    })
}

fn details(release: &Release, signers: &str) -> String {
    let artifact = &release.artifact;
    let mut text = format!(
        "{}\n\n  Size        {}\n  SHA-256     {}\n  Snapshot    {}\n",
        plain(&release.reference),
        bytes(artifact.bytes),
        artifact.sha256,
        artifact.snapshot_id
    );
    for (name, annotation) in &artifact.annotations {
        let value = match annotation {
            Annotation::Text(value) => plain(value),
            Annotation::List(values) => plain(&values.join(", ")),
        };
        // Annotation names are identifiers such as `org.example.title`.
        let name = plain(name.rsplit('.').next().unwrap_or(name));
        text += &format!("  {name:<11} {value}\n");
    }
    for profile in &artifact.profiles {
        let selected = if release.profile.as_ref() == Some(&profile.id) {
            ", selected"
        } else {
            ""
        };
        text += &format!(
            "  Profile     {} version {}{selected}\n",
            plain(&profile.id),
            profile.version
        );
    }
    text + &format!("  Signed by   {signers}")
}

fn rules(policy: &Policy) -> Result<String> {
    let policy = serde_json::to_value(policy)?;
    let mut lines = Vec::new();
    for (scope, rule) in policy["publishers"].as_object().into_iter().flatten() {
        let mut accepted: Vec<_> = rule["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|key| key.as_str())
            .collect();
        if rule["unsigned"] == true {
            accepted.push("anyone, also without a signature");
        }
        if accepted.is_empty() {
            accepted.push("nobody");
        }
        for (index, who) in accepted.into_iter().enumerate() {
            let scope = if index == 0 { scope.as_str() } else { "" };
            lines.push(format!("  {scope:<20} {who}"));
        }
    }
    Ok(if lines.is_empty() {
        "The policy has no rules, so it refuses every name".into()
    } else {
        format!("Who can publish under each name:\n\n{}", lines.join("\n"))
    })
}

fn collected(report: &Collection, grace: u64) -> String {
    let count = report.archives + report.blobs + report.abandoned_files;
    if count == 0 && grace == 0 {
        return "Nothing to remove".into();
    }
    if count == 0 {
        let grace = counted(grace.div_ceil(3600), "hour");
        return format!("Nothing to remove. Unused data stays for {grace} before it is removed");
    }
    let verb = if report.dry_run {
        "Would remove"
    } else {
        "Removed"
    };
    format!(
        "{verb} {} in {}",
        bytes(report.bytes),
        counted(count, "file")
    )
}

fn verified(report: &Verification) -> String {
    let mut text = format!(
        "{} of {} in {}, {} signed",
        bytes(report.bytes),
        "data",
        counted(report.releases, "release"),
        number(report.signed_releases)
    );
    if report.problems.is_empty() {
        return format!("The registry is intact: {text}");
    }
    text = format!("The registry is damaged: {text}\n");
    for problem in &report.problems {
        text += &format!("\n  {} {}: {}", problem.kind, problem.id, problem.detail);
        if !problem.releases.is_empty() {
            text += &format!("\n      affects {}", problem.releases.join(", "));
        }
    }
    text
}

fn environment(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(Error::Invalid(format!("{name} must be UTF-8")))
        }
    }
}

fn run(args: Args, console: &Console) -> Result<ExitCode> {
    if args.max_bytes == 0 {
        return Err(Error::Invalid(
            "maximum artifact size must be positive".into(),
        ));
    }
    // Creating a key and editing a policy file involve no registry.
    match &args.command {
        Command::Completions { shell } => {
            // `sac` completes the arguments of its companion too.
            let program = console.program.split(' ').next().unwrap_or_default();
            let script = completion::script(program, shell).unwrap_or_default();
            io::stdout().write_all(script.as_bytes())?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Keygen { file, output } => {
            let path = file.as_ref().or(output.as_ref());
            let path = path.expect("one of them is required");
            let key = SigningKey::generate()?;
            key.save(path)?;
            let public = key.public();
            console.result(&serde_json::json!({ "public_key": public }), || {
                format!(
                    "Created {}. Keep it secret: whoever has it can sign as you.\n\nPublic key, to give to others:\n{public}",
                    plain(&path.display().to_string())
                )
            })?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Publishers {
            file: Some(path),
            action,
        } => {
            let policy = match action {
                Publishers::Show => Policy::load(path)?,
                action => {
                    let mut policy = match Policy::load(path) {
                        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                            Policy::default()
                        }
                        policy => policy?,
                    };
                    action.apply(&mut policy)?;
                    policy.save(path)?;
                    policy
                }
            };
            let text = rules(&policy)?;
            console.result(&policy, || text)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => (),
    }
    let trust = Trust::new(&args)?;
    if let Some(code) = maintain(&args, console)? {
        return Ok(code);
    }
    let settings = Settings {
        maximum: args.max_bytes,
        observer: console.observer(),
    };
    let writes = matches!(args.command, Command::Publish { .. });
    let credentials = credentials(&args.registry, "SAC_REGISTRY_TOKEN")?;
    let connect = if writes {
        Connection::create
    } else {
        Connection::open
    };
    let registry =
        connect(&args.registry, credentials, settings.clone())?.with_trust(trust.0.clone());
    match args.command {
        Command::Publish {
            reference,
            archive,
            profile,
            key,
        } => {
            let keys = signing_keys(&key)?;
            let packed = pack(&archive, console)?;
            let archive = packed.as_ref().map_or(&*archive, |(path, _)| path);
            let release = registry.publish(&reference, profile.as_deref(), archive, &keys)?;
            if matches!(args.registry, Locator::Oci(_)) && release.signatures.is_empty() {
                console.notice(&format!(
                    "everyone who can push to this repository can replace {reference}; publish with --key so that readers can detect it"
                ));
            }
            let signers = signers(&release)?;
            console.result(&release, || {
                format!(
                    "Published {}\n\n  SHA-256     {}\n  Signed by   {signers}",
                    titled(&release),
                    release.artifact.sha256
                )
            })?;
        }
        Command::Resolve { reference } => {
            let release = registry.resolve(&reference)?;
            let signers = signers(&release)?;
            console.result(&release, || details(&release, &signers))?;
        }
        Command::List {
            profile,
            profile_version,
            tag,
            prefix,
            after,
            limit,
        } => {
            let query = Query {
                profile,
                version: profile_version,
                tag,
                prefix,
                after,
                limit,
            };
            list(query, console, &registry)?;
        }
        Command::Fetch {
            reference,
            output: path,
            sha256,
        } => {
            let release = registry.resolve(&reference)?;
            if sha256.is_some_and(|pin| release.artifact.sha256 != pin) {
                return Err(Error::Integrity(
                    "the archive is not the one that --sha256 names",
                ));
            }
            trust.report(&release, console)?;
            registry.fetch(&release, &path)?;
            console.result(&release, || {
                let path = plain(&path.display().to_string());
                format!("Fetched {} to {path}", titled(&release))
            })?;
        }
        Command::Read {
            reference,
            resource,
            offset,
            length,
        } => {
            let release = registry.resolve(&reference)?;
            trust.report(&release, console)?;
            read(&registry.read(&release)?, &resource, offset, length)?;
        }
        Command::Files { reference } => {
            let release = registry.resolve(&reference)?;
            trust.report(&release, console)?;
            let store = registry.read_all(&release)?;
            let format = Format::stdout(console.json);
            listing::list(&contents(&store)?, format, u64::MAX)?;
        }
        Command::Extract {
            reference,
            directory,
        } => {
            let release = registry.resolve(&reference)?;
            trust.report(&release, console)?;
            console.progress.start("Extracting", None);
            let store = registry.read_all(&release)?;
            let report = contents(&store)?.extract_tree(&directory)?;
            let destination = directory.display().to_string();
            let value = serde_json::json!({
                "schema": "sac.tree-extraction.v1",
                "reference": release.reference,
                "snapshot": release.artifact.snapshot_id,
                "destination": destination,
                "entries": report.entries.to_string(),
                "files": report.files.to_string(),
                "logical_bytes": report.logical_bytes.to_string(),
            });
            console.result(&value, || {
                format!(
                    "Extracted {} ({}) to {}",
                    counted(report.files, "file"),
                    bytes(report.logical_bytes),
                    plain(&destination)
                )
            })?;
        }
        Command::Unpack {
            reference,
            directory,
        } => {
            let release = registry.resolve(&reference)?;
            trust.report(&release, console)?;
            console.progress.start("Extracting", None);
            let store = registry.read_all(&release)?;
            let report = contents(&store)?.extract(&directory)?;
            let destination = directory.display().to_string();
            let value = serde_json::json!({
                "schema": "sac.extraction-result.v1",
                "reference": release.reference,
                "snapshot": release.artifact.snapshot_id,
                "destination": destination,
                "report": {
                    "entries": report.entries.to_string(),
                    "files": report.files.to_string(),
                    "logical_bytes": report.logical_bytes.to_string(),
                    "mapped_entries": report.mapped_entries.to_string(),
                    "report_path": report.report_path.display().to_string(),
                    "physical_checked": report.physical_checked,
                    "core_checked": report.core_checked,
                    "profile_checked": report.profile_checked,
                },
            });
            console.result(&value, || {
                let mut text = format!(
                    "Extracted {} ({}) to {}",
                    counted(report.files, "file"),
                    bytes(report.logical_bytes),
                    plain(&directory.join("content").display().to_string())
                );
                if report.mapped_entries > 0 {
                    text += &format!(
                        "\n{} got a portable name. The original names are in {}",
                        counted(report.mapped_entries, "entry").replace("entrys", "entries"),
                        plain(&report.report_path.display().to_string())
                    );
                }
                text
            })?;
        }
        Command::Copy { references, to } => {
            let credentials = self::credentials(&to, "SAC_REGISTRY_TO_TOKEN")?;
            let other = Connection::create(&to, credentials, settings)?;
            for reference in references {
                let release = registry.copy_to(&other, &reference)?;
                trust.report(&release, console)?;
                console.result(&release, || format!("Copied {} to {to}", titled(&release)))?;
            }
        }
        _ => unreachable!("maintenance commands were handled"),
    }
    Ok(ExitCode::SUCCESS)
}

/// Pack a directory into a temporary archive. Files are archives already.
fn pack(source: &Path, console: &Console) -> Result<Option<(PathBuf, tempfile::TempDir)>> {
    if !source.is_dir() {
        return Ok(None);
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("archive.sac");
    cli::pack(source, &path, Progress::new(console.json))?;
    Ok(Some((path, directory)))
}

/// Run a command that the operator of a registry directory uses.
fn maintain(args: &Args, console: &Console) -> Result<Option<ExitCode>> {
    let path = match (&args.command, &args.registry) {
        (
            Command::Publishers { .. }
            | Command::Delete { .. }
            | Command::Gc { .. }
            | Command::Verify
            | Command::Upgrade
            | Command::Serve { .. },
            Locator::Directory(path),
        ) => path,
        (
            Command::Publishers { .. }
            | Command::Delete { .. }
            | Command::Gc { .. }
            | Command::Verify
            | Command::Upgrade
            | Command::Serve { .. },
            _,
        ) => {
            return Err(Error::Invalid(
                "this command needs a registry directory on this machine, not a URL".into(),
            ));
        }
        _ => return Ok(None),
    };
    let watched = |registry: Registry| registry.with_observer(console.observer());
    let open = || Registry::open(path, args.max_bytes).map(watched);
    let create = || Registry::create(path, args.max_bytes).map(watched);
    // Maintenance changes a registry but never creates one.
    let change = || Registry::open_writable(path, args.max_bytes).map(watched);
    match &args.command {
        Command::Publishers { action, .. } => match action {
            Publishers::Show => {
                let policy = open()?.publishers()?.ok_or_else(|| {
                    Error::NotFound(
                        "a publisher policy; until `publishers allow` creates one, every writer can use every name".into(),
                    )
                })?;
                let text = rules(&policy)?;
                console.result(&policy, || text)?;
            }
            action => {
                let registry = create()?;
                let first = registry.publishers()?.is_none();
                let policy = registry.set_publishers(|policy| action.apply(policy))?;
                let text = rules(&policy)?;
                console.result(&policy, || text)?;
                if first {
                    console.notice("names outside these scopes can no longer be published");
                }
            }
        },
        Command::Delete { reference } => {
            let release = change()?.delete(reference)?;
            console.result(&release, || {
                format!(
                    "Deleted {reference}. Its name stays reserved, and `{} gc` frees its storage later",
                    console.program
                )
            })?;
        }
        Command::Gc {
            grace_seconds,
            dry_run,
        } => {
            let registry = change()?;
            console.progress.start("Looking for unused data", None);
            let report = registry.collect(Duration::from_secs(*grace_seconds), *dry_run)?;
            console.result(&report, || collected(&report, *grace_seconds))?;
        }
        Command::Verify => {
            let report = open()?.verify()?;
            console.result(&report, || verified(&report))?;
            if !report.problems.is_empty() {
                console.notice(&format!(
                    "{}; publishing an archive again repairs its storage and adds a signature",
                    counted(report.problems.len() as u64, "problem")
                ));
                return Ok(Some(ExitCode::FAILURE));
            }
        }
        Command::Upgrade => {
            console.progress.start("Upgrading", None);
            let report = sac_registry::upgrade(path, args.max_bytes)?;
            console.result(&report, || {
                if report.upgraded {
                    format!("Upgraded {}", counted(report.releases, "release"))
                } else {
                    "The registry has the current format already".into()
                }
            })?;
        }
        Command::Serve {
            listen,
            writable,
            public_read,
            cache_mib,
            max_connections,
            quiet,
        } => {
            let access = server::Access {
                token: environment("SAC_REGISTRY_TOKEN")?,
                read_token: environment("SAC_REGISTRY_READ_TOKEN")?,
                public_read: *public_read,
            };
            check_exposure(*listen, *writable, &access)?;
            let registry = if *writable { create()? } else { open()? };
            if *writable && registry.publishers()?.is_none() {
                console.notice(
                    "every writer can publish under every name; run `publishers allow` to give names to keys",
                );
            }
            let registry = registry.with_cache(cache_mib.saturating_mul(1 << 20));
            let mut app = server::router(registry, *writable, access)?;
            if !*quiet {
                app = server::with_request_log(app);
            }
            let options = server::Options {
                max_connections: (*max_connections).max(1),
                ..server::Options::default()
            };
            let listen = *listen;
            tokio::runtime::Runtime::new()?.block_on(async move {
                let listener = tokio::net::TcpListener::bind(listen).await?;
                eprintln!("SAC Registry listening on {}", listener.local_addr()?);
                server::serve(listener, app, options, stop_signal()?).await
            })?;
        }
        _ => unreachable!("other commands return before this"),
    }
    Ok(Some(ExitCode::SUCCESS))
}

impl Publishers {
    fn apply(&self, policy: &mut Policy) -> Result<()> {
        match self {
            Self::Show => (),
            Self::Allow { scope, keys } => policy.allow(scope.clone(), keys.iter().copied()),
            Self::AllowUnsigned { scope } => policy.accept_unsigned(scope.clone()),
            Self::Remove { scope, key } => {
                if !policy.remove(scope, key.as_ref()) {
                    let key = key.map(|_| " with that key").unwrap_or_default();
                    return Err(Error::NotFound(format!("a rule for {scope}{key}")));
                }
            }
        }
        Ok(())
    }
}

/// The reader's own decision about publishers.
struct Trust(Option<Policy>);

impl Trust {
    fn new(args: &Args) -> Result<Self> {
        Ok(Self(if !args.trust_key.is_empty() {
            Some(Policy::for_keys(args.trust_key.iter().copied()))
        } else {
            args.trust.as_deref().map(Policy::load).transpose()?
        }))
    }

    /// Without a policy, say what is known about the publisher, because the
    /// registry's word is then all there is.
    fn report(&self, release: &Release, console: &Console) -> Result<()> {
        if self.0.is_some() {
            return Ok(());
        }
        let name = &release.reference;
        console.notice(&match release.signers()?.first() {
            None => format!("{name} is not signed, so its publisher is unknown"),
            Some(key) => {
                format!("{name} is signed by {key}; pass --trust-key to require that key")
            }
        });
        Ok(())
    }
}

fn signing_keys(paths: &[PathBuf]) -> Result<Vec<SigningKey>> {
    paths.iter().map(|path| SigningKey::load(path)).collect()
}

/// A service that other machines can reach must never accept anonymous writes,
/// and serves anonymous reads only on request.
fn check_exposure(listen: SocketAddr, writable: bool, access: &server::Access) -> Result<()> {
    let guarded = access.token.is_some() || access.read_token.is_some();
    if writable && access.token.is_none() && (guarded || access.public_read) {
        return Err(Error::Invalid(
            "--writable with access control requires SAC_REGISTRY_TOKEN".into(),
        ));
    }
    if !listen.ip().is_loopback() && !guarded && !access.public_read {
        return Err(Error::Invalid(
            "non-loopback serving requires SAC_REGISTRY_TOKEN or --public-read, and a TLS reverse proxy".into(),
        ));
    }
    Ok(())
}

/// Completes on Ctrl-C, or on SIGTERM where that exists.
fn stop_signal() -> io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => (),
            _ = terminate.recv() => (),
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// An explicit token, an explicit login, or what `docker login` stored.
fn credentials(registry: &Locator, token: &str) -> Result<Credentials> {
    if let Some(token) = environment(token)? {
        return Ok(Credentials::Token(token));
    }
    let Locator::Oci(repository) = registry else {
        return Ok(Credentials::Anonymous);
    };
    let username = environment("SAC_REGISTRY_USERNAME")?;
    let password = environment("SAC_REGISTRY_PASSWORD")?;
    match (username, password) {
        (Some(username), Some(password)) => Ok(Credentials::Login { username, password }),
        (None, None) => Credentials::from_docker(&oci::host(repository)?),
        _ => Err(Error::Invalid(
            "set both SAC_REGISTRY_USERNAME and SAC_REGISTRY_PASSWORD".into(),
        )),
    }
}

/// Write one JSON array or one table, however many pages the catalog needs.
fn list(mut query: Query, console: &Console, registry: &Connection) -> Result<()> {
    let text = console.is_text();
    let mut remaining = query.limit;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut count = 0;
    loop {
        query.limit = remaining;
        let Page {
            releases,
            next,
            damaged,
            untrusted,
            ..
        } = registry.list(&query)?;
        for reference in damaged {
            console.notice(&format!("skipped the damaged record of {reference}"));
        }
        for reference in untrusted {
            console.notice(&format!(
                "skipped {reference}, which has no trusted signature"
            ));
        }
        if let Some(remaining) = &mut remaining {
            *remaining = remaining.saturating_sub(releases.len());
        }
        for release in releases {
            if text {
                let size = bytes(release.artifact.bytes);
                writeln!(out, "{size:>10}  {}", plain(&release.reference))?;
            } else {
                out.write_all(if count == 0 { b"[" } else { b"," })?;
                serde_json::to_writer(&mut out, &release)?;
            }
            count += 1;
        }
        if next.is_none() || remaining == Some(0) {
            break;
        }
        query.after = next;
    }
    match (text, count) {
        (true, count) => writeln!(out, "{}", counted(count, "release"))?,
        (false, 0) => out.write_all(b"[]\n")?,
        (false, _) => out.write_all(b"]\n")?,
    }
    out.flush()?;
    Ok(())
}

type Contents<'a> = sac::v1::PositionalStore<Archive<'a>>;

fn contents<'s, 'a>(store: &'s Contents<'a>) -> Result<ArchiveReader<'s, Contents<'a>>> {
    let snapshot = store
        .reader()
        .snapshot()
        .ok_or(Error::Integrity("missing SAC snapshot"))?;
    Ok(ArchiveReader::open(store, snapshot, Limits::default())?)
}

fn read(store: &Contents<'_>, resource: &str, offset: u64, length: Option<u64>) -> Result<()> {
    let reader = contents(store)?;
    let path = path_from_str(resource)?;
    if length.is_some_and(|length| offset.checked_add(length).is_none()) {
        return Err(Error::Invalid("the resource range overflows".into()));
    }
    let mut out = io::stdout().lock();
    if offset == 0 && length.is_none() {
        reader.read_to(&path, &mut out)?;
    } else {
        reader.read_range_to(&path, offset, length, &mut out)?;
    }
    out.flush()?;
    Ok(())
}
