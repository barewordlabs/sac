use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use sac_registry::{
    DEFAULT_MAX_BYTES, Error, Page, Query, Reference, Registry, Release, Result, http, oci,
    open_release, server,
    trust::{Policy, PublicKey, Scope, SigningKey},
};
use std::{
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

#[derive(Parser)]
#[command(version, about = "Publish and retrieve immutable sealed SAC1 archives")]
struct Args {
    /// Local registry directory or an HTTP(S) endpoint.
    #[arg(
        long,
        global = true,
        env = "SAC_REGISTRY",
        default_value = ".sac-registry"
    )]
    registry: String,
    /// Largest archive to accept.
    #[arg(long, global = true, default_value_t = DEFAULT_MAX_BYTES)]
    max_bytes: u64,
    /// Accept only releases that this trust policy file permits.
    #[arg(long, global = true, env = "SAC_REGISTRY_TRUST", value_name = "FILE")]
    trust: Option<PathBuf>,
    /// Accept only releases that this key signed, instead of a policy file.
    /// Repeat the option to accept any one of several keys.
    #[arg(long, global = true, value_name = "ed25519:HEX")]
    trust_key: Vec<PublicKey>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Publish a sealed archive under an exact namespace/name@version.
    Publish {
        reference: Reference,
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
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Show or change which publishers may use which names.
    Publishers {
        /// Change this trust policy file instead of the registry's own policy.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        #[command(subcommand)]
        action: Publishers,
    },
    /// Show the exact release and its artifact identity.
    Resolve { reference: Reference },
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
    /// Retrieve and verify the exact sealed archive at a new path.
    Fetch {
        reference: Reference,
        #[arg(short, long)]
        output: PathBuf,
        /// Require this SHA-256 digest of the archive.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Write one resource of a release to standard output. A remote registry
    /// sends only the byte ranges that hold it.
    Read {
        reference: Reference,
        /// Path of the resource inside the archive.
        resource: String,
        #[arg(long, default_value_t = 0, requires = "length")]
        offset: u64,
        #[arg(long)]
        length: Option<u64>,
    },
    /// Withdraw a release. Its coordinate stays reserved for the same bytes.
    Delete { reference: Reference },
    /// Reclaim storage that no release uses.
    Gc {
        /// Keep unused entries that are younger than this.
        #[arg(long, default_value_t = 86_400)]
        grace_seconds: u64,
        /// Report what would be removed, without removing it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Check every release and the digest of every blob that it needs.
    Verify,
    /// Convert a registry that uses the version 1 store format.
    Upgrade,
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
    /// Publish a local release to an OCI repository with shared layers.
    OciPush {
        reference: Reference,
        #[arg(long)]
        repository: String,
        /// Require an immutable named OCI release.
        #[arg(long, conflicts_with_all = ["digest_only", "mutable_name"])]
        named: bool,
        /// Publish by the immutable OCI manifest digest, without probing tags.
        #[arg(long, conflicts_with = "mutable_name")]
        digest_only: bool,
        /// Name the release with a tag that the registry does not protect.
        #[arg(long)]
        mutable_name: bool,
    },
    /// Import an OCI release and verify its sealed archive before local publication.
    OciPull {
        reference: Reference,
        #[arg(long)]
        repository: String,
        #[arg(long)]
        manifest_digest: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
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

fn output(value: &impl serde::Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

fn main() -> ExitCode {
    let args =
        if std::env::var_os("SAC_REGISTRY_COMMAND").is_some_and(|value| value == "sac registry") {
            let matches = Args::command().bin_name("sac registry").get_matches();
            Args::from_arg_matches(&matches).unwrap_or_else(|error| error.exit())
        } else {
            Args::parse()
        };
    match run(args) {
        Ok(code) => code,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sac-registry: {error}");
            ExitCode::FAILURE
        }
    }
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

fn local_path(registry: &str) -> Result<PathBuf> {
    if !registry.starts_with("file://") {
        return Ok(registry.into());
    }
    reqwest::Url::parse(registry)
        .ok()
        .filter(|url| url.query().is_none() && url.fragment().is_none())
        .and_then(|url| url.to_file_path().ok())
        .ok_or_else(|| Error::Invalid("expected a local file:// registry URL".into()))
}

fn run(args: Args) -> Result<ExitCode> {
    if args.max_bytes == 0 {
        return Err(Error::Invalid(
            "maximum artifact size must be positive".into(),
        ));
    }
    // Creating a key and editing a policy file involve no registry.
    match &args.command {
        Command::Keygen { output: path } => {
            let key = SigningKey::generate()?;
            key.save(path)?;
            output(&serde_json::json!({ "public_key": key.public() }))?;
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
                        Err(Error::NotFound(_)) => Policy::default(),
                        policy => policy?,
                    };
                    action.apply(&mut policy)?;
                    policy.save(path)?;
                    policy
                }
            };
            output(&policy)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => (),
    }
    let trust = Trust::new(&args)?;
    let token = environment("SAC_REGISTRY_TOKEN")?;
    if args.registry.starts_with("https://") || args.registry.starts_with("http://") {
        return remote(args, token.as_deref(), &trust).map(|()| ExitCode::SUCCESS);
    }
    let path = local_path(&args.registry)?;
    local(args, &path, token, &trust)
}

impl Publishers {
    fn apply(&self, policy: &mut Policy) -> Result<()> {
        match self {
            Self::Show => (),
            Self::Allow { scope, keys } => policy.allow(scope.clone(), keys.iter().copied()),
            Self::AllowUnsigned { scope } => policy.accept_unsigned(scope.clone()),
            Self::Remove { scope, key } => {
                if !policy.remove(scope, key.as_ref()) {
                    return Err(Error::NotFound(format!("no such publisher rule: {scope}")));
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

    /// Refuse an untrusted release. Without a policy, say what is known about
    /// its publisher, because the registry's word is then all there is.
    fn check(&self, release: &Release) -> Result<()> {
        if let Some(policy) = &self.0 {
            return policy.check(release).map(|_| ());
        }
        let name = &release.reference;
        match release.signers()?.first() {
            None => eprintln!("sac-registry: {name} is not signed, so its publisher is unknown"),
            Some(key) => eprintln!(
                "sac-registry: {name} is signed by {key}; pass --trust-key to require that key"
            ),
        }
        Ok(())
    }
}

fn signing_keys(paths: &[PathBuf]) -> Result<Vec<SigningKey>> {
    paths.iter().map(|path| SigningKey::load(path)).collect()
}

fn local(args: Args, path: &Path, token: Option<String>, trust: &Trust) -> Result<ExitCode> {
    let open = || Registry::open(path, args.max_bytes);
    let create = || Registry::create(path, args.max_bytes);
    // Maintenance changes a registry but never creates one.
    let maintain = || Registry::open_writable(path, args.max_bytes);
    match args.command {
        Command::Publish {
            reference,
            archive,
            profile,
            key,
        } => {
            let keys = signing_keys(&key)?;
            output(&create()?.publish_file(&reference, profile.as_deref(), archive, &keys)?)?;
        }
        Command::Keygen { .. } => unreachable!("handled before a registry is opened"),
        Command::Publishers { action, .. } => match action {
            Publishers::Show => {
                let policy = open()?.publishers()?;
                output(&policy.ok_or_else(|| {
                    Error::NotFound("this registry has no publisher policy".into())
                })?)?;
            }
            action => {
                let registry = create()?;
                let first = registry.publishers()?.is_none();
                output(&registry.set_publishers(|policy| action.apply(policy))?)?;
                if first {
                    eprintln!(
                        "sac-registry: names outside these scopes can no longer be published"
                    );
                }
            }
        },
        Command::Resolve { reference } => {
            let release = open()?.resolve(&reference)?;
            if trust.0.is_some() {
                trust.check(&release)?;
            }
            output(&release)?;
        }
        Command::List {
            profile,
            profile_version,
            tag,
            prefix,
            after,
            limit,
        } => {
            let registry = open()?;
            let query = Query {
                profile,
                version: profile_version,
                tag,
                prefix,
                after,
                limit,
            };
            list(query, |query| {
                let mut page = registry.list(query)?;
                if let Some(policy) = &trust.0 {
                    policy.filter(&mut page)?;
                }
                Ok(page)
            })?;
        }
        Command::Fetch {
            reference,
            output: path,
            sha256,
        } => {
            let registry = open()?;
            let release = registry.resolve(&reference)?;
            check_pin(&release, sha256.as_deref())?;
            trust.check(&release)?;
            registry.fetch_release(&release, path)?;
            output(&release)?;
        }
        Command::Read {
            reference,
            resource,
            offset,
            length,
        } => {
            let registry = open()?;
            let release = registry.resolve(&reference)?;
            trust.check(&release)?;
            let archive = registry.archive(&release.artifact.sha256)?;
            read(&open_release(archive, &release)?, &resource, offset, length)?;
        }
        Command::Delete { reference } => output(&maintain()?.delete(&reference)?)?,
        Command::Gc {
            grace_seconds,
            dry_run,
        } => output(&maintain()?.collect(Duration::from_secs(grace_seconds), dry_run)?)?,
        Command::Verify => {
            let report = open()?.verify()?;
            output(&report)?;
            if !report.problems.is_empty() {
                eprintln!(
                    "sac-registry: {} problems; publishing an archive again repairs its storage and adds a signature",
                    report.problems.len()
                );
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Upgrade => output(&sac_registry::upgrade(path, args.max_bytes)?)?,
        Command::Serve {
            listen,
            writable,
            public_read,
            cache_mib,
            max_connections,
            quiet,
        } => {
            let access = server::Access {
                token,
                read_token: environment("SAC_REGISTRY_READ_TOKEN")?,
                public_read,
            };
            check_exposure(listen, writable, &access)?;
            let registry = if writable { create()? } else { open()? };
            if writable && registry.publishers()?.is_none() {
                eprintln!(
                    "sac-registry: every writer can publish under every name; run `publishers allow` to give names to keys"
                );
            }
            let registry = registry.with_cache(cache_mib.saturating_mul(1 << 20));
            let mut app = server::router(registry, writable, access)?;
            if !quiet {
                app = server::with_request_log(app);
            }
            let options = server::Options {
                max_connections: max_connections.max(1),
                ..server::Options::default()
            };
            tokio::runtime::Runtime::new()?.block_on(async move {
                let listener = tokio::net::TcpListener::bind(listen).await?;
                eprintln!("SAC Registry listening on {}", listener.local_addr()?);
                server::serve(listener, app, options, stop_signal()?).await
            })?;
        }
        Command::OciPush {
            reference,
            repository,
            named,
            digest_only,
            mutable_name,
        } => {
            let naming = match (named, digest_only, mutable_name) {
                (true, ..) => oci::Naming::RequireName,
                (_, true, _) => oci::Naming::DigestOnly,
                (.., true) => oci::Naming::MutableName,
                _ => oci::Naming::PreferName,
            };
            let registry = open()?;
            let client = oci::Client::new(&repository, credentials(&repository, token)?)?;
            let publication = client.push_with_naming(&registry, &reference, naming)?;
            if naming == oci::Naming::PreferName && !publication.named {
                eprintln!(
                    "sac-registry: this registry does not protect tags, so the release has no name there; pull it with --manifest-digest {}, or push with --mutable-name",
                    publication.manifest_digest
                );
            }
            output(&publication)?;
        }
        Command::OciPull {
            reference,
            repository,
            manifest_digest,
            sha256,
        } => {
            let client = oci::Client::new(&repository, credentials(&repository, token)?)?
                .with_trust(trust.0.clone());
            let release = client.pull_manifest(
                &create()?,
                &reference,
                manifest_digest.as_deref(),
                sha256.as_deref(),
            )?;
            trust.check(&release)?;
            output(&release)?;
        }
    }
    Ok(ExitCode::SUCCESS)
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
fn credentials(repository: &str, token: Option<String>) -> Result<oci::Credentials> {
    if let Some(token) = token {
        return Ok(oci::Credentials::Token(token));
    }
    let username = environment("SAC_REGISTRY_USERNAME")?;
    let password = environment("SAC_REGISTRY_PASSWORD")?;
    match (username, password) {
        (Some(username), Some(password)) => Ok(oci::Credentials::Login { username, password }),
        (None, None) => oci::Credentials::from_docker(&oci::host(repository)?),
        _ => Err(Error::Invalid(
            "set both SAC_REGISTRY_USERNAME and SAC_REGISTRY_PASSWORD".into(),
        )),
    }
}

fn remote(args: Args, token: Option<&str>, trust: &Trust) -> Result<()> {
    let registry = http::Client::new(&args.registry, token)?.with_trust(trust.0.clone());
    match args.command {
        Command::Publish {
            reference,
            archive,
            profile,
            key,
        } => {
            let keys = signing_keys(&key)?;
            let profile = profile.as_deref();
            output(&registry.publish_signed(&reference, profile, archive, args.max_bytes, &keys)?)
        }
        Command::Resolve { reference } => output(&registry.resolve(&reference)?),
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
            list(query, |query| registry.list(query))
        }
        Command::Fetch {
            reference,
            output: path,
            sha256,
        } => {
            let release = registry.fetch(&reference, &path, args.max_bytes, sha256.as_deref())?;
            trust.check(&release)?;
            output(&release)
        }
        Command::Read {
            reference,
            resource,
            offset,
            length,
        } => {
            let release = registry.resolve(&reference)?;
            trust.check(&release)?;
            read(&registry.open(&release)?, &resource, offset, length)
        }
        _ => Err(Error::Invalid(
            "this command requires a local registry directory".into(),
        )),
    }
}

/// Write one JSON array, however many pages the catalog needs.
fn list(mut query: Query, page: impl Fn(&Query) -> Result<Page>) -> Result<()> {
    let mut remaining = query.limit;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut separator = "[";
    loop {
        query.limit = remaining;
        let Page {
            releases,
            next,
            damaged,
            untrusted,
            ..
        } = page(&query)?;
        for reference in damaged {
            eprintln!("sac-registry: skipped the damaged record of {reference}");
        }
        for reference in untrusted {
            eprintln!("sac-registry: skipped {reference}, which has no trusted signature");
        }
        if let Some(remaining) = &mut remaining {
            *remaining = remaining.saturating_sub(releases.len());
        }
        for release in releases {
            out.write_all(separator.as_bytes())?;
            serde_json::to_writer(&mut out, &release)?;
            separator = ",";
        }
        if next.is_none() || remaining == Some(0) {
            break;
        }
        query.after = next;
    }
    if separator == "[" {
        out.write_all(b"[")?;
    }
    out.write_all(b"]\n")?;
    out.flush()?;
    Ok(())
}

fn read<S: sac::v1::ReadAt>(
    store: &sac::v1::PositionalStore<S>,
    resource: &str,
    offset: u64,
    length: Option<u64>,
) -> Result<()> {
    use sac::resources::{ArchiveReader, Limits, path_from_str};
    let snapshot = store
        .reader()
        .snapshot()
        .ok_or(Error::Integrity("missing SAC snapshot"))?;
    let reader = ArchiveReader::open(store, snapshot, Limits::default())?;
    let path = path_from_str(resource)?;
    if length.is_some_and(|length| offset.checked_add(length).is_none()) {
        return Err(Error::Invalid("the resource range overflows".into()));
    }
    let mut out = io::stdout().lock();
    match length {
        None => reader.read_to(&path, &mut out)?,
        Some(length) => {
            let mut done = 0;
            while done < length {
                let count = (length - done).min(8 << 20);
                out.write_all(&reader.read_range(&path, offset + done, count as usize)?)?;
                done += count;
            }
        }
    }
    out.flush()?;
    Ok(())
}

fn check_pin(release: &Release, pin: Option<&str>) -> Result<()> {
    if pin.is_some_and(|pin| release.artifact.sha256 != pin) {
        return Err(Error::Integrity("release digest pin"));
    }
    Ok(())
}
