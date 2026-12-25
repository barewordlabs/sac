//! Generic SAC1 tools. Binary payloads go to stdout only for `pack -`/`read`.
#[doc(hidden)]
pub mod completion;
mod help;
#[doc(hidden)]
pub mod listing;
#[doc(hidden)]
pub mod terminal;

use crate as sac;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value as Json, json};
use terminal::{Format, Progress, bytes, counted, number, plain};

type AnyError = Box<dyn std::error::Error>;
type Result<T> = std::result::Result<T, AnyError>;
const DEFAULT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
#[derive(Debug)]
struct CliError {
    code: &'static str,
    message: String,
}
impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for CliError {}
fn already_exists(path: &OsStr) -> AnyError {
    let path = Path::new(path).display();
    failure(
        "Io",
        format!("{path} already exists, and is never replaced"),
    )
}

fn failure(code: &'static str, message: impl Into<String>) -> AnyError {
    Box::new(CliError {
        code,
        message: message.into(),
    })
}

struct Args {
    command: String,
    paths: Vec<OsString>,
    live: bool,
    preserve: bool,
    metadata_json: bool,
    validate_profiles: bool,
    no_punch: bool,
    strip_local: bool,
    preserve_encoding: bool,
    skip_damaged: bool,
    max_input: u64,
    max_output: u64,
    max_temp: u64,
    max_entries: u64,
    max_seconds: u64,
    max_memory: u64,
    expected_snapshot: Option<[u8; 32]>,
    offset: u64,
    length: Option<u64>,
    chunk_size: u64,
    recovery_percent: u64,
    recovery_block_size: u64,
    embedded_recovery: bool,
    http_statistics: bool,
    token_env: Option<String>,
    recipients: Vec<String>,
    identities: Vec<PathBuf>,
    keys: Vec<PathBuf>,
    trust_keys: Vec<[u8; 32]>,
    purpose: Option<String>,
    json: bool,
    /// Another command reports the result.
    quiet: bool,
    progress: Progress,
}

fn split_option(argument: OsString) -> (OsString, Option<OsString>) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = argument.as_bytes();
        if bytes.starts_with(b"--")
            && let Some(eq) = bytes.iter().position(|&b| b == b'=')
        {
            let name = OsString::from_vec(bytes[..eq].to_vec());
            let value = OsString::from_vec(bytes[eq + 1..].to_vec());
            return (name, Some(value));
        }
    }
    #[cfg(not(unix))]
    {
        if let Some(text) = argument.to_str()
            && text.starts_with("--")
            && let Some((name, value)) = text.split_once('=')
        {
            return (OsString::from(name), Some(OsString::from(value)));
        }
    }
    (argument, None)
}

fn parse_ed25519_public_key(text: &str) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    text.strip_prefix("ed25519:")
        .filter(|digits| !digits.bytes().any(|b| b.is_ascii_uppercase()))
        .and_then(|digits| hex::decode_to_slice(digits, &mut key).ok())
        .ok_or_else(|| {
            failure(
                "Usage",
                "expected --trust-key as ed25519: and 64 lowercase hexadecimal digits",
            )
        })?;
    Ok(key)
}

fn ensure_new_destination(path: &OsStr) -> Result<()> {
    if path != "-"
        && Path::new(path)
            .try_exists()
            .map_err(|error| in_file(path, error))?
    {
        return Err(already_exists(path));
    }
    Ok(())
}

impl Args {
    fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut arguments = arguments.into_iter();
        let command = arguments.next().unwrap_or_else(|| "help".into());
        let command = if command == "metadata" || command == "recovery" {
            let group = command.to_string_lossy();
            let action = arguments
                .next()
                .ok_or_else(|| failure("Usage", format!("{group} requires an action")))?;
            OsString::from(format!(
                "{group}-{}",
                action
                    .to_str()
                    .ok_or_else(|| failure("Usage", format!("{group} action must be UTF-8")))?
            ))
        } else {
            command
        };
        let command = command
            .to_str()
            .ok_or_else(|| failure("Usage", "command must be UTF-8"))?;
        let mut out = Self {
            command: command.into(),
            paths: Vec::new(),
            live: false,
            preserve: false,
            metadata_json: false,
            validate_profiles: false,
            no_punch: false,
            strip_local: false,
            preserve_encoding: false,
            skip_damaged: false,
            max_input: DEFAULT_BYTES,
            max_output: DEFAULT_BYTES,
            max_temp: DEFAULT_BYTES * 2,
            max_entries: 1_000_000,
            max_seconds: 3_600,
            max_memory: 64 << 20,
            expected_snapshot: None,
            offset: 0,
            length: None,
            chunk_size: 256 << 10,
            recovery_percent: 10,
            recovery_block_size: 16 << 10,
            embedded_recovery: false,
            http_statistics: false,
            token_env: None,
            recipients: Vec::new(),
            identities: Vec::new(),
            keys: Vec::new(),
            trust_keys: Vec::new(),
            purpose: None,
            json: false,
            quiet: false,
            progress: Progress::default(),
        };
        let mut literal = false;
        while let Some(raw_argument) = arguments.next() {
            if !literal && raw_argument == "--" {
                literal = true;
                continue;
            }
            let (argument, inline) = if !literal {
                split_option(raw_argument)
            } else {
                (raw_argument, None)
            };
            let forbid_inline = |name: &str, inline: &Option<OsString>| -> Result<()> {
                if inline.is_some() {
                    return Err(failure("Usage", format!("{name} does not take a value")));
                }
                Ok(())
            };
            if !literal
                && argument == "--embedded"
                && matches!(out.command.as_str(), "recovery-inspect" | "recovery-repair")
            {
                forbid_inline("--embedded", &inline)?;
                out.embedded_recovery = true;
                continue;
            }
            // The spelling of `sac registry keygen`, which creates the same keys.
            if !literal
                && (argument == "--output" || argument == "-o")
                && matches!(out.command.as_str(), "keygen" | "privacy-keygen")
            {
                let path = inline
                    .or_else(|| arguments.next())
                    .ok_or_else(|| failure("Usage", "missing path of the new key file"))?;
                out.paths.push(path);
                continue;
            }
            if !literal && argument == "--recipient" && out.command == "privacy-wrap" {
                let value = inline
                    .or_else(|| arguments.next())
                    .ok_or_else(|| failure("Usage", "missing recipient"))?;
                out.recipients.push(
                    value
                        .into_string()
                        .map_err(|_| failure("Usage", "recipient must be UTF-8"))?,
                );
                continue;
            }
            if !literal && argument == "--identity" && out.command == "privacy-open" {
                out.identities.push(
                    inline
                        .or_else(|| arguments.next())
                        .ok_or_else(|| failure("Usage", "missing identity path"))?
                        .into(),
                );
                continue;
            }
            if !literal && argument == "--key" && out.command == "sign" {
                out.keys.push(
                    inline
                        .or_else(|| arguments.next())
                        .ok_or_else(|| failure("Usage", "missing signing key path"))?
                        .into(),
                );
                continue;
            }
            if !literal && argument == "--trust-key" && out.command == "verify" {
                let value = inline
                    .or_else(|| arguments.next())
                    .ok_or_else(|| failure("Usage", "missing value for --trust-key"))?;
                let text = value
                    .to_str()
                    .ok_or_else(|| failure("Usage", "--trust-key must be UTF-8"))?;
                out.trust_keys.push(parse_ed25519_public_key(text)?);
                continue;
            }
            if !literal
                && argument == "--purpose"
                && matches!(out.command.as_str(), "sign" | "verify")
            {
                let value = inline
                    .or_else(|| arguments.next())
                    .ok_or_else(|| failure("Usage", "missing value for --purpose"))?;
                let text = value
                    .into_string()
                    .map_err(|_| failure("Usage", "--purpose must be UTF-8"))?;
                if text.is_empty() || text.len() > 256 {
                    return Err(failure(
                        "Usage",
                        "--purpose must be 1 through 256 UTF-8 bytes",
                    ));
                }
                out.purpose = Some(text);
                continue;
            }
            if !literal
                && argument == "--json"
                && matches!(out.command.as_str(), "metadata-get" | "metadata-set")
            {
                forbid_inline("--json", &inline)?;
                out.metadata_json = true;
                continue;
            }
            if !literal && argument == "--json" {
                forbid_inline("--json", &inline)?;
                out.json = true;
                continue;
            }
            if !literal
                && argument == "--validate-profiles"
                && matches!(out.command.as_str(), "inspect" | "verify")
            {
                forbid_inline("--validate-profiles", &inline)?;
                out.validate_profiles = true;
                continue;
            }
            if !literal && argument == "--no-punch" && out.command == "reclaim" {
                forbid_inline("--no-punch", &inline)?;
                out.no_punch = true;
                continue;
            }
            if !literal && argument == "--live" {
                forbid_inline("--live", &inline)?;
                if out.command != "pack" {
                    return Err(failure("Usage", "--live is only valid with pack"));
                }
                out.live = true;
                continue;
            }
            if !literal && argument == "--preserve" {
                forbid_inline("--preserve", &inline)?;
                if out.command != "pack" {
                    return Err(failure("Usage", "--preserve is only valid with pack"));
                }
                out.preserve = true;
                continue;
            }
            if !literal && argument == "--http-statistics" {
                forbid_inline("--http-statistics", &inline)?;
                if !matches!(
                    out.command.as_str(),
                    "read" | "list" | "inspect" | "verify" | "metadata-list" | "metadata-get"
                ) {
                    return Err(failure(
                        "Usage",
                        "--http-statistics is only valid with read/list/inspect/verify/metadata list|get",
                    ));
                }
                out.http_statistics = true;
                continue;
            }
            if !literal && argument == "--token-env" {
                if !matches!(
                    out.command.as_str(),
                    "read" | "list" | "inspect" | "verify" | "metadata-list" | "metadata-get"
                ) {
                    return Err(failure(
                        "Usage",
                        "--token-env is only valid with read/list/inspect/verify/metadata list|get",
                    ));
                }
                let name = inline
                    .or_else(|| arguments.next())
                    .and_then(|name| name.into_string().ok())
                    .filter(|name| !name.is_empty())
                    .ok_or_else(|| {
                        failure("Usage", "--token-env requires an environment variable name")
                    })?;
                out.token_env = Some(name);
                continue;
            }
            if !literal && argument == "--preserve-encoding" {
                forbid_inline("--preserve-encoding", &inline)?;
                if out.command != "compact" {
                    return Err(failure(
                        "Usage",
                        "--preserve-encoding is only valid with compact",
                    ));
                }
                out.preserve_encoding = true;
                continue;
            }
            if !literal
                && argument == "--skip-damaged"
                && matches!(out.command.as_str(), "extract" | "unpack" | "recover")
            {
                forbid_inline("--skip-damaged", &inline)?;
                out.skip_damaged = true;
                continue;
            }
            if !literal && argument == "--strip-local" {
                forbid_inline("--strip-local", &inline)?;
                if !matches!(
                    out.command.as_str(),
                    "compact"
                        | "recover-live"
                        | "metadata-set"
                        | "metadata-remove"
                        | "recovery-embed"
                        | "sign"
                ) {
                    return Err(failure(
                        "Usage",
                        "--strip-local is only valid with compact/recover-live/metadata set|remove/recovery embed/sign",
                    ));
                }
                out.strip_local = true;
                continue;
            }
            if !literal && argument == "--snapshot" {
                if out.command != "salvage" {
                    return Err(failure("Usage", "--snapshot is only valid with salvage"));
                }
                let value = inline.or_else(|| arguments.next()).ok_or_else(|| {
                    failure("Usage", "--snapshot requires a hexadecimal object ID")
                })?;
                let value = value
                    .to_str()
                    .ok_or_else(|| failure("Usage", "snapshot ID must be hexadecimal"))?;
                let bytes = hex::decode(value)
                    .map_err(|_| failure("Usage", "snapshot ID must be hexadecimal"))?;
                out.expected_snapshot =
                    Some(bytes.try_into().map_err(|_| {
                        failure("Usage", "snapshot ID must contain exactly 32 bytes")
                    })?);
                continue;
            }
            if !literal && argument.to_string_lossy().starts_with("--") {
                let name = argument
                    .to_str()
                    .ok_or_else(|| failure("Usage", "option must be UTF-8"))?;
                let target = match name {
                    "--max-input-bytes" => &mut out.max_input,
                    "--max-output-bytes" => &mut out.max_output,
                    "--max-temp-bytes" => &mut out.max_temp,
                    "--max-entries" => &mut out.max_entries,
                    "--max-seconds" => &mut out.max_seconds,
                    "--max-memory-bytes" => &mut out.max_memory,
                    "--offset" if out.command == "read" => &mut out.offset,
                    "--length" if out.command == "read" => out.length.get_or_insert(0),
                    "--chunk-size" if out.command == "pack" => &mut out.chunk_size,
                    "--redundancy-percent"
                        if matches!(out.command.as_str(), "recovery-create" | "recovery-embed") =>
                    {
                        &mut out.recovery_percent
                    }
                    "--block-size"
                        if matches!(out.command.as_str(), "recovery-create" | "recovery-embed") =>
                    {
                        &mut out.recovery_block_size
                    }
                    _ => {
                        out.count()?;
                        return Err(failure(
                            "Usage",
                            format!("unknown option {name} for {}", out.name()),
                        ));
                    }
                };
                let value = inline
                    .or_else(|| arguments.next())
                    .ok_or_else(|| failure("Usage", format!("missing value for {name}")))?;
                let digits = value
                    .to_str()
                    .ok_or_else(|| failure("Usage", format!("invalid integer for {name}")))?;
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(failure(
                        "Usage",
                        format!("invalid unsigned integer for {name}"),
                    ));
                }
                *target = digits
                    .parse()
                    .map_err(|_| failure("Usage", format!("integer overflow for {name}")))?;
            } else {
                out.paths.push(argument);
            }
        }
        let count = out.count()?;
        if out.paths.len() != count {
            let command = help::find(&out.name());
            let wanted = command.map_or("", |command| {
                let embedded = usize::from(out.embedded_recovery).min(command.usage.len() - 1);
                command.usage[embedded]
            });
            let wanted = if count == 0 { "no paths" } else { wanted };
            return Err(failure("Usage", format!("{} needs {wanted}", out.name())));
        }
        if out.command == "sign" && out.keys.is_empty() {
            return Err(failure(
                "Usage",
                "sign requires at least one --key <key-file>",
            ));
        }
        if out.command == "verify" && out.purpose.is_some() && out.trust_keys.is_empty() {
            return Err(failure(
                "Usage",
                "--purpose with verify requires at least one --trust-key",
            ));
        }
        Ok(out)
    }

    /// The command as the user types it.
    fn name(&self) -> String {
        for group in ["metadata", "recovery"] {
            if let Some(action) = self.command.strip_prefix(&format!("{group}-")) {
                return format!("{group} {action}");
            }
        }
        self.command.clone()
    }

    /// How many paths the command takes. Unknown commands are an error.
    fn count(&self) -> Result<usize> {
        Ok(match self.command.as_str() {
            "pack" | "extract" | "unpack" | "recover" | "recover-live" | "salvage" | "read"
            | "compact" | "sign" | "privacy-wrap" | "privacy-open" => 2,
            "list" | "verify" | "inspect" | "compact-in-place" | "reclaim" | "metadata-list"
            | "keygen" | "privacy-keygen" => 1,
            "metadata-get" | "metadata-remove" | "metadata-export" => 2,
            "metadata-set" => 3,
            "recovery-repair" if self.embedded_recovery => 2,
            "recovery-repair" => 3,
            "recovery-create" | "recovery-embed" => 2,
            "recovery-inspect" => 1,
            _ => return Err(unknown_command(&self.name())),
        })
    }
}

/// Owns exactly one newly created directory; Drop never removes another path.
struct Scratch {
    path: PathBuf,
}
impl Scratch {
    fn create(parent: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        for _ in 0..100 {
            let path = parent.join(format!(
                ".sac-{}-{time:x}-{:x}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(in_file(parent.as_os_str(), e)),
            }
        }
        Err(failure(
            "Io",
            "unable to reserve private temporary directory",
        ))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Input {
    file: File,
    _scratch: Option<Scratch>,
}
/// Say which file an operating-system error is about.
fn in_file(path: &OsStr, error: io::Error) -> AnyError {
    let reason = match error.kind() {
        io::ErrorKind::NotFound => "no such file".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::StorageFull => "the disk is full".into(),
        io::ErrorKind::ReadOnlyFilesystem => "the disk is read-only".into(),
        _ => error.to_string(),
    };
    failure("Io", format!("{}: {reason}", Path::new(path).display()))
}

/// Name the place of a bare operating-system error. An error that names its
/// file already stays as it is.
fn at_path<T>(path: &Path, result: Result<T>) -> Result<T> {
    result.map_err(|error| {
        let bare = |error: &io::Error| error.raw_os_error().is_some();
        // The reader of standard output has gone. That has no place.
        if terminal::output_was_closed(error.as_ref()) {
            return error;
        }
        let error = match error.downcast::<io::Error>() {
            Ok(error) if bare(&error) => return in_file(path.as_os_str(), *error),
            Ok(error) => return error,
            Err(error) => error,
        };
        match error.downcast::<sac::v1::Error>() {
            Ok(error) => match *error {
                sac::v1::Error::Io(error) if bare(&error) => in_file(path.as_os_str(), error),
                error => error.into(),
            },
            Err(error) => error,
        }
    })
}

impl Input {
    fn open(path: &OsStr, args: &Args) -> Result<Self> {
        if path != "-" {
            // Windows does not open a directory like a file.
            let directory = Path::new(path).is_dir();
            let file = if directory {
                None
            } else {
                Some(File::open(path).map_err(|error| in_file(path, error))?)
            };
            let Some(file) = file.filter(|file| file.metadata().is_ok_and(|row| row.is_file()))
            else {
                return Err(failure(
                    "Unsupported",
                    format!(
                        "{} is not a file; to make an archive of a directory, use pack",
                        Path::new(path).display()
                    ),
                ));
            };
            if file.metadata()?.len() > args.max_input {
                return Err(failure("LimitExceeded", "input byte budget exhausted"));
            }
            return Ok(Self {
                file,
                _scratch: None,
            });
        }
        let scratch = Scratch::create(&std::env::temp_dir())?;
        let path = scratch.path.join("input.sac");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        copy_bounded(
            &mut io::stdin().lock(),
            &mut file,
            args.max_input.min(args.max_temp),
            Duration::from_secs(args.max_seconds),
        )?;
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            file,
            _scratch: Some(scratch),
        })
    }
}

fn copy_bounded(
    source: &mut impl Read,
    target: &mut impl Write,
    limit: u64,
    elapsed: Duration,
) -> Result<u64> {
    let started = std::time::Instant::now();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if started.elapsed() > elapsed {
            return Err(failure("LimitExceeded", "elapsed-time budget exhausted"));
        }
        // Read one byte beyond the remaining quota only to distinguish EOF.
        let available = limit
            .saturating_sub(total)
            .saturating_add(1)
            .min(buffer.len() as u64) as usize;
        let count = source.read(&mut buffer[..available])?;
        if count == 0 {
            return Ok(total);
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| failure("LimitExceeded", "byte count overflow"))?;
        if total > limit {
            return Err(failure("LimitExceeded", "byte budget exhausted"));
        }
        target.write_all(&buffer[..count])?;
    }
}

/// Regular-file installation is atomic and cannot overwrite any destination.
/// Non-secret archives keep the process file-creation mask (staging lives in a
/// private 0700 directory until installation).
fn install_file(staged: &Path, destination: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .write(cfg!(windows))
        .open(staged)?;
    sac::v1::durable(&file)?;
    sac::v1::publish_link(staged, destination)?;
    Ok(())
}

fn write_result(text: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text)?;
    stdout.flush()?;
    Ok(())
}

/// Write a result as text for a person, or as JSON for a program.
fn emit(args: &Args, value: &Json, text: impl FnOnce() -> String) -> Result<()> {
    args.progress.finish();
    if Format::stdout(args.json).is_text() {
        write_result(format!("{}\n", text()).as_bytes())
    } else {
        write_result(format!("{value}\n").as_bytes())
    }
}

/// Like `emit`, for commands that print nothing unless someone is there to
/// read it, or asks for it with `--json`.
fn announce(args: &Args, value: &Json, text: impl FnOnce() -> String) -> Result<()> {
    if args.quiet
        || args.paths.last().is_some_and(|path| path == "-")
        || !args.json && !Format::stdout(false).is_text()
    {
        return Ok(());
    }
    emit(args, value, text)
}

fn shown(path: &OsStr) -> String {
    plain(&Path::new(path).display().to_string())
}

fn length(path: &OsStr) -> Result<u64> {
    Ok(fs::metadata(path)?.len())
}

/// Execute the generic tools in this process using standard input/output.
/// `command_name` is the invocation displayed in help, for example `sac` or
/// the subcommand of an embedding application. Arguments exclude that
/// invocation. No application profile decoder or application database
/// admission is required.
pub fn main_with_args(
    command_name: &str,
    arguments: impl IntoIterator<Item = OsString>,
) -> ExitCode {
    let mut arguments: Vec<OsString> = arguments.into_iter().collect();
    if arguments.first().is_some_and(|arg| arg == "registry") {
        arguments.remove(0);
        return finish(command_name, false, run_registry(arguments));
    }
    if arguments
        .first()
        .is_some_and(|arg| arg == completion::REQUEST)
    {
        return finish(command_name, false, complete(&arguments[1..]));
    }
    if let Some(text) = help_request(command_name, &arguments) {
        return finish(command_name, false, text.and_then(|text| print(&text)));
    }
    if arguments.first().is_some_and(|arg| arg == "completions") {
        let text = completions(command_name, &arguments[1..]);
        return finish(
            &format!("{command_name} completions"),
            false,
            text.and_then(|text| print(&text)),
        );
    }
    let words: Vec<_> = arguments
        .iter()
        .take(2)
        .map(|word| word.to_string_lossy())
        .collect();
    let command = help::find(&words.join(" ")).or_else(|| help::find(words.first()?));
    let command = command.map_or("", |command| command.name);
    // `metadata get --json` and `set --json` select a value format instead.
    let json = !matches!(command, "metadata get" | "metadata set")
        && arguments
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--json");
    let result = Args::parse(arguments)
        .and_then(run)
        .map(|()| ExitCode::SUCCESS);
    finish(&format!("{command_name} {command}"), json, result)
}

/// Pack a file or directory into a new sealed archive, like `sac pack`. The same
/// content gives the same bytes.
#[doc(hidden)]
pub fn pack(source: &Path, archive: &Path, progress: Progress) -> sac::v1::Result<()> {
    let mut args = Args::parse([
        "pack".into(),
        "--".into(),
        source.as_os_str().to_owned(),
        archive.as_os_str().to_owned(),
    ])
    .and_then(|args| {
        args.count()?;
        Ok(args)
    })
    .map_err(library_error)?;
    args.progress = progress;
    args.progress.start("Packing", None);
    args.quiet = true;
    execute(args).map_err(library_error)
}

fn library_error(error: AnyError) -> sac::v1::Error {
    match error.downcast::<sac::v1::Error>() {
        Ok(error) => *error,
        Err(error) => match error.downcast::<io::Error>() {
            Ok(error) => (*error).into(),
            Err(error) => io::Error::other(error.to_string()).into(),
        },
    }
}

fn print(text: &str) -> Result<ExitCode> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn completions(program: &str, arguments: &[OsString]) -> Result<String> {
    if program.contains(' ') {
        return Err(failure(
            "Unsupported",
            format!("completion works for a program, and `{program}` is a part of one"),
        ));
    }
    match arguments {
        [shell] => completion::script(program, &shell.to_string_lossy()),
        _ => None,
    }
    .ok_or_else(|| failure("Usage", "name one shell: bash, zsh or fish"))
}

/// Answer a completion script. The companion knows its own arguments.
fn complete(words: &[OsString]) -> Result<ExitCode> {
    match words {
        [first, rest @ ..] if first == "registry" && !rest.is_empty() => run_registry(
            [completion::REQUEST.into()]
                .into_iter()
                .chain(rest.iter().cloned()),
        ),
        _ => print(&completion::candidates(words)),
    }
}

/// The text that a request for help or for the version asks for.
fn help_request(program: &str, arguments: &[OsString]) -> Option<Result<String>> {
    let words: Vec<_> = arguments
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .take_while(|arg| arg != "--")
        .collect();
    let first = words.first().map_or("help", String::as_str);
    if matches!(first, "--version" | "-V") {
        return Some(Ok(format!("sac {}\n", env!("CARGO_PKG_VERSION"))));
    }
    let group = |name: &str| matches!(name, "metadata" | "recovery");
    let subject = if matches!(first, "help" | "--help" | "-h") {
        &words[1.min(words.len())..]
    } else if words.iter().any(|word| word == "--help" || word == "-h")
        || group(first) && words.get(1).is_none_or(|word| word == "help")
    {
        &words[..]
    } else {
        return None;
    };
    let subject: Vec<_> = subject
        .iter()
        .map(String::as_str)
        .filter(|word| !word.starts_with('-') && *word != "help")
        .collect();
    let Some(command) = subject.first() else {
        return Some(Ok(help::overview(program)));
    };
    let name = match subject.get(1) {
        Some(action) if group(command) => format!("{command} {action}"),
        _ => (*command).to_owned(),
    };
    Some(help::topic(program, &name).ok_or_else(|| unknown_command(&name)))
}

fn unknown_command(name: &str) -> AnyError {
    let hint = help::similar(name)
        .map(|known| format!("; did you mean {known}?"))
        .unwrap_or_default();
    failure("Usage", format!("unknown command {}{hint}", plain(name)))
}

/// Report an error in the form that its reader needs.
/// `invocation` is the program with its command, if that is known.
fn finish(invocation: &str, json: bool, result: Result<ExitCode>) -> ExitCode {
    let invocation = invocation.trim_end();
    let error = match result {
        Ok(status) => return status,
        Err(error) => error,
    };
    if terminal::output_was_closed(error.as_ref()) {
        return ExitCode::SUCCESS;
    }
    let code = error_code(error.as_ref());
    let mut stderr = io::stderr().lock();
    let message = error_message(error.as_ref());
    let _ = if Format::stderr(json).is_text() {
        let hint = match code {
            "Usage" => format!("\nRun `{invocation} --help` for help."),
            "NotFound" => {
                let program = invocation.split_whitespace().next().unwrap_or("sac");
                format!(
                    "\nPaths start inside the directory that was packed. `{program} list` shows them."
                )
            }
            _ => String::new(),
        };
        writeln!(stderr, "{invocation}: {}{hint}", plain(&message))
    } else {
        writeln!(
            stderr,
            "{}",
            json!({"schema":"sac.cli-error.v1", "error":{"code":code,"message":message}})
        )
    };
    ExitCode::from(if code == "Usage" { 2 } else { 1 })
}

fn run_registry(arguments: impl IntoIterator<Item = OsString>) -> Result<ExitCode> {
    let binary_name = format!("sac-registry{}", std::env::consts::EXE_SUFFIX);
    let binary = std::env::var_os("SAC_REGISTRY_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let path = std::env::current_exe().ok()?.with_file_name(&binary_name);
            path.is_file().then_some(path)
        })
        .unwrap_or_else(|| PathBuf::from(binary_name));
    let mut command = std::process::Command::new(binary);
    command
        .args(arguments)
        .env("SAC_REGISTRY_COMMAND", "sac registry");
    #[cfg(unix)]
    let error = std::os::unix::process::CommandExt::exec(&mut command);
    #[cfg(not(unix))]
    let error = match command.status() {
        Ok(status) => {
            return Ok(ExitCode::from(
                status
                    .code()
                    .and_then(|code| u8::try_from(code).ok())
                    .unwrap_or(1),
            ));
        }
        Err(error) => error,
    };
    if error.kind() == io::ErrorKind::NotFound {
        Err(failure(
            "Unsupported",
            "sac registry requires the sac-registry companion. Install it from the SAC checkout with cargo install --locked --path registry",
        ))
    } else {
        Err(error.into())
    }
}

fn run(mut args: Args) -> Result<()> {
    if args.max_memory < 48 << 20 {
        return Err(failure(
            "LimitExceeded",
            "native command requires at least 48 MiB resident-memory budget",
        ));
    }
    if matches!(args.command.as_str(), "pack" | "recover-live" | "salvage")
        && args.max_temp < 128 << 10
    {
        return Err(failure(
            "LimitExceeded",
            "temporary-storage budget cannot hold native bootstrap and bounded working metadata",
        ));
    }
    let label = match args.command.as_str() {
        "pack" => "Packing",
        "verify" => "Verifying",
        "extract" | "unpack" | "recover" => "Extracting",
        "compact" | "compact-in-place" => "Compacting",
        "sign" => "Signing",
        "reclaim" => "Reclaiming",
        "recover-live" | "salvage" | "recovery-repair" => "Recovering",
        "recovery-create" | "recovery-embed" => "Writing parity",
        "privacy-wrap" => "Encrypting",
        "privacy-open" => "Decrypting",
        // The others are quick, or write to the terminal as they go.
        _ => return execute(args),
    };
    args.progress = Progress::new(args.json);
    args.progress.start(label, None);
    // Packing collects its data in the temporary directory first.
    let place = match (args.command.as_str(), args.paths.last()) {
        ("pack", _) => Some(std::env::temp_dir()),
        ("verify" | "reclaim" | "compact-in-place", _) | (_, None) => None,
        (_, Some(path)) => Some(path.into()),
    };
    match place {
        Some(place) if place != Path::new("-") => at_path(&place, execute(args)),
        _ => execute(args),
    }
}

/// The text of an error, without the prefixes of library error types.
fn error_message(error: &(dyn std::error::Error + 'static)) -> String {
    if let Some(sac::v1::Error::Io(error)) = error.downcast_ref() {
        return error.to_string();
    }
    error.to_string()
}

fn error_code(error: &(dyn std::error::Error + 'static)) -> &'static str {
    if let Some(error) = error.downcast_ref::<CliError>() {
        return error.code;
    }
    if let Some(error) = error.downcast_ref::<sac::v1::Error>() {
        if sac::v1::resources::NoSuchResource::cause_of(error).is_some() {
            return "NotFound";
        }
        return match error {
            sac::v1::Error::Io(io) => {
                if io.to_string().contains("LimitExceeded") {
                    "LimitExceeded"
                } else {
                    "Io"
                }
            }
            sac::v1::Error::Corrupt(_) => "Integrity",
            sac::v1::Error::Unsupported(_) => "Unsupported",
            sac::v1::Error::Limit(_) => "LimitExceeded",
            sac::v1::Error::Missing => "MissingDependency",
            sac::v1::Error::Poisoned | sac::v1::Error::RecoveryRequired => "RecoveryRequired",
            sac::v1::Error::Busy => "AdmissionBusy",
        };
    }
    if let Some(io) = error.downcast_ref::<io::Error>() {
        return if io.to_string().contains("LimitExceeded") {
            "LimitExceeded"
        } else {
            "Io"
        };
    }
    "Failure"
}

struct LimitedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
}
impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit.saturating_sub(self.written) {
            return Err(io::Error::other(
                "LimitExceeded: output byte budget exhausted",
            ));
        }
        let count = self.inner.write(bytes)?;
        self.written += count as u64;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
fn os_bytes(value: &OsStr) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Ok(value.as_bytes().to_vec())
}
#[cfg(not(unix))]
fn os_bytes(value: &OsStr) -> Result<Vec<u8>> {
    value
        .to_str()
        .map(|s| s.as_bytes().to_vec())
        .ok_or_else(|| failure("Unsupported", "host name has no lossless byte encoding"))
}

fn limits(args: &Args) -> sac::v1::resources::Limits {
    sac::v1::resources::Limits {
        max_entries: args.max_entries,
        max_logical_bytes: args.max_output,
        max_file_bytes: args.max_output,
        max_source_bytes: args.max_input,
        max_temp_bytes: args.max_temp,
        max_elapsed: Duration::from_secs(args.max_seconds),
        max_memory_bytes: usize::try_from(args.max_memory).unwrap_or(usize::MAX),
        ..Default::default()
    }
}

/// Enforce a scratch-file budget before passing newly encoded objects onward.
/// Charging the uncompressed upper bound is conservative, independent of codec.
struct BoundedStore<S> {
    inner: S,
    reserved: u64,
    limit: u64,
}
impl<S: sac::v1::ObjectStore> sac::v1::ObjectStore for BoundedStore<S> {
    fn get(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<sac::v1::CanonicalObject> {
        self.inner.get(reference)
    }
    fn get_shared(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<std::sync::Arc<sac::v1::CanonicalObject>> {
        self.inner.get_shared(reference)
    }
    fn get_verified_shared(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<std::sync::Arc<sac::v1::CanonicalObject>> {
        self.inner.get_verified_shared(reference)
    }
    fn visit_verified(
        &self,
        reference: sac::v1::ObjectRef,
        visitor: &mut dyn FnMut(sac::v1::ObjectView<'_>) -> sac::v1::Result<()>,
    ) -> sac::v1::Result<()> {
        self.inner.visit_verified(reference, visitor)
    }
    fn visit_verified_encoded(
        &self,
        reference: sac::v1::ObjectRef,
        visitor: &mut dyn FnMut(sac::v1::VerifiedObjectView<'_>) -> sac::v1::Result<()>,
    ) -> sac::v1::Result<()> {
        self.inner.visit_verified_encoded(reference, visitor)
    }
    fn preserves_source_encoding(&self) -> bool {
        self.inner.preserves_source_encoding()
    }
    fn verified_object(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<sac::v1::VerifiedObject> {
        self.inner.verified_object(reference)
    }
    fn object_type(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<(u16, u16)> {
        self.inner.object_type(reference)
    }
    fn cached_object_type(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<Option<(u16, u16)>> {
        self.inner.cached_object_type(reference)
    }
    fn validate_reference(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<()> {
        self.inner.validate_reference(reference)
    }
    fn physical_identity(&self) -> Option<u64> {
        self.inner.physical_identity()
    }
    fn physical_dependencies(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<Vec<sac::v1::ObjectRef>> {
        self.inner.physical_dependencies(reference)
    }
    fn put(
        &mut self,
        kind: u16,
        version: u16,
        bytes: &[u8],
        children: &[sac::v1::ObjectRef],
    ) -> sac::v1::Result<sac::v1::ObjectRef> {
        let charge = (bytes.len() as u64)
            .checked_add(64)
            .and_then(|n| n.checked_add(children.len() as u64 * 44))
            .ok_or(sac::v1::Error::Limit("scratch bytes"))?;
        if charge > self.limit.saturating_sub(self.reserved) {
            return Err(sac::v1::Error::Limit("scratch bytes"));
        }
        let reference = self.inner.put(kind, version, bytes, children)?;
        self.reserved = self.reserved.max(
            reference
                .address
                .offset
                .checked_add(u64::from(reference.address.length))
                .ok_or(sac::v1::Error::Limit("scratch bytes"))?,
        );
        Ok(reference)
    }
    fn prepare_width(&self) -> usize {
        self.inner.prepare_width()
    }
    fn prepare(
        &self,
        kind: u16,
        version: u16,
        bodies: &[&[u8]],
    ) -> sac::v1::Result<Option<Vec<sac::v1::PreparedObject>>> {
        self.inner.prepare(kind, version, bodies)
    }
    // The same scratch charge as `put` for an object that has no children.
    fn put_prepared(
        &mut self,
        prepared: sac::v1::PreparedObject,
    ) -> sac::v1::Result<sac::v1::ObjectRef> {
        let charge = (prepared.body().len() as u64)
            .checked_add(64)
            .ok_or(sac::v1::Error::Limit("scratch bytes"))?;
        if charge > self.limit.saturating_sub(self.reserved) {
            return Err(sac::v1::Error::Limit("scratch bytes"));
        }
        let reference = self.inner.put_prepared(prepared)?;
        self.reserved = self.reserved.max(
            reference
                .address
                .offset
                .checked_add(u64::from(reference.address.length))
                .ok_or(sac::v1::Error::Limit("scratch bytes"))?,
        );
        Ok(reference)
    }
}

/// The core `mode` and `mtime` metadata of one source entry.
#[cfg(unix)]
fn recorded_metadata(metadata: &cap_std::fs::Metadata) -> Result<sac::v1::cbor::Value> {
    use cap_std::fs::MetadataExt;
    use sac::v1::cbor::Value;
    let seconds = metadata.mtime();
    let nanoseconds = u64::try_from(metadata.mtime_nsec())
        .ok()
        .filter(|n| *n <= 999_999_999)
        .ok_or_else(|| failure("Unsupported", "source modification time is out of range"))?;
    Ok(sac::v1::cbor::text_map(vec![
        ("mode", Value::Uint(u64::from(metadata.mode() & 0o7777))),
        (
            "mtime",
            Value::Array(vec![
                if seconds < 0 {
                    Value::NInt(seconds.unsigned_abs() - 1)
                } else {
                    Value::Uint(seconds as u64)
                },
                Value::Uint(nanoseconds),
            ]),
        ),
    ]))
}
#[cfg(not(unix))]
fn recorded_metadata(_: &cap_std::fs::Metadata) -> Result<sac::v1::cbor::Value> {
    Err(failure("Unsupported", "--preserve requires a Unix host"))
}

/// What `pack` put into an archive.
#[derive(Default)]
struct Packed {
    files: u64,
    bytes: u64,
}

/// Counts the bytes of one file for the totals and the progress line.
struct Counted<'a, R> {
    inner: R,
    packed: &'a mut Packed,
    progress: &'a Progress,
}
impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.packed.bytes += count as u64;
        self.progress.advance(count as u64);
        Ok(count)
    }
}

fn add_source<S: sac::v1::ObjectStore>(
    builder: &mut sac::v1::resources::ArchiveBuilder<'_, S>,
    source: &Path,
    exclude: &Path,
    args: &Args,
) -> Result<Packed> {
    use cap_std::{ambient_authority, fs::Dir};
    use sac::v1::cbor::Value;
    // Cap open `Dir` handles so deep trees (up to SAC's 256-level limit) stay
    // well below low soft FD limits such as macOS's default 256.
    const MAX_OPEN_DIRS: usize = 64;

    let metadata =
        fs::symlink_metadata(source).map_err(|error| in_file(source.as_os_str(), error))?;
    let mut count = 0u64;
    let mut packed = Packed::default();
    let start = std::time::Instant::now();

    struct DirFrame {
        rel_components: Vec<OsString>,
        physical: PathBuf,
        handle: Option<Dir>,
        pending: Vec<OsString>,
    }

    fn drain_dir_names(
        dir: &Dir,
        physical: &Path,
        exclude: &Path,
        remaining_entries: u64,
        start: std::time::Instant,
        max_duration: Duration,
    ) -> Result<Vec<OsString>> {
        let named = |error| in_file(physical.as_os_str(), error);
        let mut names = Vec::new();
        for entry in dir.entries().map_err(named)? {
            if names.len() & 0x3ff == 0 && start.elapsed() > max_duration {
                return Err(failure(
                    "LimitExceeded",
                    "pack elapsed-time budget exhausted",
                ));
            }
            let entry = entry.map_err(named)?;
            let name = entry.file_name();
            if physical.join(&name) == exclude {
                continue;
            }
            if (names.len() as u64) >= remaining_entries {
                return Err(failure(
                    "LimitExceeded",
                    "pack entry/depth budget exhausted",
                ));
            }
            names.push(name);
        }
        names.reverse();
        Ok(names)
    }

    fn open_confined_parent(root: &Dir, stack: &[DirFrame], physical: &Path) -> Result<Dir> {
        let named = |error| in_file(physical.as_os_str(), error);
        let mut anchor_idx = None;
        for (idx, frame) in stack.iter().enumerate().rev() {
            if frame.handle.is_some() {
                anchor_idx = Some(idx);
                break;
            }
        }
        let target_components = &stack.last().unwrap().rel_components;
        let (mut current, start_idx) = match anchor_idx {
            Some(idx) => {
                let anchor = stack[idx].handle.as_ref().unwrap();
                let owned = anchor.try_clone().map_err(named)?;
                (owned, stack[idx].rel_components.len())
            }
            None => (root.try_clone().map_err(named)?, 0),
        };
        for comp in &target_components[start_idx..] {
            current = current.open_dir(comp).map_err(named)?;
        }
        Ok(current)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_leaf<S: sac::v1::ObjectStore>(
        builder: &mut sac::v1::resources::ArchiveBuilder<'_, S>,
        directory: &Dir,
        name: &OsStr,
        physical: &Path,
        metadata: &cap_std::fs::Metadata,
        recorded: Value,
        path: &[Vec<u8>],
        packed: &mut Packed,
        args: &Args,
    ) -> Result<()> {
        let named = |error| in_file(physical.as_os_str(), error);
        if metadata.is_symlink() {
            let target = directory.read_link_contents(name).map_err(named)?;
            builder.add_symlink(path, &os_bytes(target.as_os_str())?)?;
        } else if metadata.is_file() {
            if metadata.len() > args.max_input {
                return Err(failure(
                    "LimitExceeded",
                    "source file byte budget exhausted",
                ));
            }
            let mut options = cap_std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                options.custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                );
            }
            let file = directory.open_with(name, &options).map_err(named)?;
            if !file.metadata()?.is_file() {
                return Err(failure(
                    "Unsupported",
                    "source changed to a non-regular file",
                ));
            }
            packed.files += 1;
            let file = Counted {
                inner: file,
                packed,
                progress: &args.progress,
            };
            builder.add_reader_with_metadata(path, file, recorded)?;
        } else {
            return Err(failure("Unsupported", "source contains a special file"));
        }
        Ok(())
    }

    if metadata.is_dir() {
        let root = Dir::open_ambient_dir(source, ambient_authority())?;
        let canonical = fs::canonicalize(source)?;
        let max_duration = Duration::from_secs(args.max_seconds);
        let initial_pending = drain_dir_names(
            &root,
            &canonical,
            exclude,
            args.max_entries,
            start,
            max_duration,
        )?;
        let mut queued = initial_pending.len() as u64;
        let mut stack = vec![DirFrame {
            rel_components: Vec::new(),
            physical: canonical,
            handle: None,
            pending: initial_pending,
        }];
        let mut open_fds = 0usize;
        let mut path: Vec<Vec<u8>> = Vec::new();
        while let Some(frame) = stack.last_mut() {
            let Some(entry_name) = frame.pending.pop() else {
                let popped = stack.pop().unwrap();
                if popped.handle.is_some() {
                    open_fds -= 1;
                }
                if !path.is_empty() {
                    path.pop();
                }
                continue;
            };
            queued -= 1;
            let entry_physical = frame.physical.join(&entry_name);
            if entry_physical == exclude {
                continue;
            }
            if start.elapsed() > max_duration {
                return Err(failure(
                    "LimitExceeded",
                    "pack elapsed-time budget exhausted",
                ));
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| failure("LimitExceeded", "entry count overflow"))?;
            let depth = path.len() + 1;
            if count > args.max_entries || depth > 256 {
                return Err(failure(
                    "LimitExceeded",
                    "pack entry/depth budget exhausted",
                ));
            }
            let named = |error| in_file(entry_physical.as_os_str(), error);
            let fallback_dir;
            let parent_dir: &Dir = if stack.len() == 1 {
                &root
            } else if let Some(handle) = stack.last().unwrap().handle.as_ref() {
                handle
            } else {
                fallback_dir = open_confined_parent(&root, &stack, &entry_physical)?;
                &fallback_dir
            };
            let entry_meta = parent_dir.symlink_metadata(&entry_name).map_err(named)?;
            let recorded = if args.preserve {
                recorded_metadata(&entry_meta)?
            } else {
                Value::Map(Vec::new())
            };
            path.push(os_bytes(&entry_name)?);
            if entry_meta.is_dir() {
                builder.add_directory_with_metadata(&path, recorded)?;
                let child_dir = parent_dir.open_dir(&entry_name).map_err(named)?;
                let remaining_entries = args
                    .max_entries
                    .saturating_sub(count.saturating_add(queued));
                let child_pending = drain_dir_names(
                    &child_dir,
                    &entry_physical,
                    exclude,
                    remaining_entries,
                    start,
                    max_duration,
                )?;
                queued = queued.saturating_add(child_pending.len() as u64);
                let mut child_rel = stack.last().unwrap().rel_components.clone();
                child_rel.push(entry_name);
                let handle = if open_fds < MAX_OPEN_DIRS {
                    open_fds += 1;
                    Some(child_dir)
                } else {
                    drop(child_dir);
                    None
                };
                stack.push(DirFrame {
                    rel_components: child_rel,
                    physical: entry_physical,
                    handle,
                    pending: child_pending,
                });
            } else {
                add_leaf(
                    builder,
                    parent_dir,
                    &entry_name,
                    &entry_physical,
                    &entry_meta,
                    recorded,
                    &path,
                    &mut packed,
                    args,
                )?;
                path.pop();
            }
        }
    } else {
        if source == exclude {
            return Ok(packed);
        }
        if 1 > args.max_entries {
            return Err(failure(
                "LimitExceeded",
                "pack entry/depth budget exhausted",
            ));
        }
        let parent = source
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = source
            .file_name()
            .ok_or_else(|| failure("Usage", "source has no file name"))?;
        let root = Dir::open_ambient_dir(parent, ambient_authority())?;
        let named = |error| in_file(source.as_os_str(), error);
        let entry_meta = root.symlink_metadata(name).map_err(named)?;
        let recorded = if args.preserve {
            recorded_metadata(&entry_meta)?
        } else {
            Value::Map(Vec::new())
        };
        let single_path = vec![os_bytes(name)?];
        add_leaf(
            builder,
            &root,
            name,
            source,
            &entry_meta,
            recorded,
            &single_path,
            &mut packed,
            args,
        )?;
    }
    Ok(packed)
}

fn copy_limits(args: &Args) -> sac::v1::resources::Limits {
    let mut result = limits(args);
    result.max_temp_bytes = args.max_temp / 16;
    result
}

fn occupied_store(store: &sac::v1::NativeStore) -> Result<u64> {
    store
        .file_len()
        .checked_add(store.temporary_bytes()?)
        .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))
}

fn available_temp(args: &Args, occupied: u64) -> Result<u64> {
    args.max_temp
        .checked_sub(occupied)
        .ok_or_else(|| failure("LimitExceeded", "temporary-storage budget exhausted"))
}

fn native_staging_budget(args: &Args, occupied: u64) -> Result<u64> {
    let remaining = available_temp(args, occupied)?;
    // Check before creating the native bootstrap or its private index.
    if remaining < 32 << 10 {
        return Err(failure(
            "LimitExceeded",
            "temporary-storage budget cannot hold native bootstrap",
        ));
    }
    Ok(remaining)
}

fn write_archive(
    args: &Args,
    occupied_temp: u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let destination = Path::new(&args.paths[1]);
    at_path(destination, write_output(args, occupied_temp, write))
}

fn write_output(
    args: &Args,
    occupied_temp: u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let output = &args.paths[1];
    if output == "-" {
        let mut writer = LimitedWriter {
            inner: io::stdout().lock(),
            written: 0,
            limit: args.max_output,
        };
        write(&mut writer)?;
        writer.flush()?;
    } else {
        let destination = Path::new(output);
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let scratch = Scratch::create(parent)?;
        let staged = scratch.path.join("output.sac");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)?;
        let available = args
            .max_temp
            .saturating_sub(occupied_temp)
            .saturating_sub(copy_limits(args).max_temp_bytes);
        let mut writer = LimitedWriter {
            inner: Advancing {
                inner: io::BufWriter::with_capacity(64 * 1024, file),
                progress: &args.progress,
            },
            written: 0,
            limit: args.max_output.min(available),
        };
        args.progress.start("Writing", None);
        write(&mut writer)?;
        writer.flush()?;
        drop(writer);
        // Validate the actual on-disk artifact before making its name visible.
        let mut validation_limits = limits(args);
        validation_limits.max_temp_bytes = args
            .max_temp
            .saturating_sub(occupied_temp)
            .saturating_sub(fs::metadata(&staged)?.len());
        validate(
            &sac::v1::NativeReader::open(&staged)?,
            &validation_limits,
            args,
        )?;
        install_file(&staged, destination)?;
    }
    Ok(())
}

/// How much of an archive a validation covered.
struct Validated {
    report: sac::v1::ValidationReport,
    /// Every edge of the object graph was checked too. Only the geometry of
    /// resources remains.
    graph: bool,
}

/// Check every stored byte of an archive, and tell the progress line how far
/// that is. Sealed archives use all processors.
fn validate(
    source: &sac::v1::NativeReader,
    limits: &sac::v1::resources::Limits,
    args: &Args,
) -> Result<Validated> {
    let label = match args.command.as_str() {
        "verify" => "Verifying",
        _ => "Checking",
    };
    if source.reader().header.policy == sac::v1::wire::LocatorPolicy::Sealed {
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let length = source.reader().committed_end();
        args.progress.start(label, Some(length));
        let advance = |bytes| args.progress.advance(bytes);
        if let Ok(report) = source.validate_sealed(limits, threads.min(12), &advance) {
            return Ok(Validated {
                report,
                graph: true,
            });
        }
        // That says only that something is unusual. The complete check decides,
        // and its error names the problem.
    }
    args.progress.start(label, None);
    Ok(Validated {
        report: source.validate_with_limits(limits)?,
        graph: false,
    })
}

type Survey = sac::v1::resources::DamageSurvey;

/// Say which files a failed check is about, if that can be found out. Returns
/// the survey too, unless the error has another cause than damage.
fn explain_damage<S: sac::v1::ObjectStore + ?Sized>(
    args: &Args,
    reader: &sac::v1::resources::ArchiveReader<'_, S>,
    error: AnyError,
) -> (AnyError, Option<Survey>) {
    let code = error_code(error.as_ref());
    if !matches!(code, "Integrity" | "MissingDependency") {
        return (error, None);
    }
    args.progress.start("Looking for damage", None);
    let Ok(survey) = reader.survey_damage() else {
        return (error, None);
    };
    args.progress.finish();
    let reason = error_message(error.as_ref());
    if survey.is_intact() {
        let message = format!("{reason}. No file is affected");
        return (failure(code, message), Some(survey));
    }
    const SHOWN: usize = 5;
    let names: Vec<_> = survey
        .damaged
        .iter()
        .take(SHOWN)
        .map(damaged_name)
        .collect();
    let more = match survey.damaged.len() - names.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let message = format!(
        "{reason}. Damaged: {}{more}. `extract --skip-damaged` or `unpack --skip-damaged` writes the other {}",
        names.join(", "),
        counted(survey.files, "file")
    );
    (failure(code, message), Some(survey))
}

fn damaged_name(entry: &sac::v1::resources::DamagedEntry) -> String {
    let path = String::from_utf8_lossy(&entry.path.join(&b'/')).into_owned();
    match entry.scope {
        sac::v1::resources::DamageScope::File => path,
        sac::v1::resources::DamageScope::Directory => format!("some names in {path}/"),
    }
}

/// Check the whole archive before the first file is written. With
/// `--skip-damaged`, a damaged one is surveyed instead of refused.
fn check_extraction(
    args: &Args,
    source: &sac::v1::NativeReader,
    reader: &sac::v1::resources::ArchiveReader<'_, sac::v1::NativeReader>,
) -> Result<Option<Survey>> {
    let Err(error) = validate(source, reader.limits(), args) else {
        return Ok(None);
    };
    match explain_damage(args, reader, error) {
        (_, Some(survey)) if args.skip_damaged => Ok(Some(survey)),
        (error, _) => Err(error),
    }
}

/// Add what was left out to a result. Results of complete extractions stay as
/// they are.
fn with_damage(mut result: Json, survey: Option<&Survey>) -> Json {
    if let Some(survey) = survey {
        result["damaged"] = survey
            .damaged
            .iter()
            .map(|entry| {
                json!({
                    "path": String::from_utf8_lossy(&entry.path.join(&b'/')),
                    "path_hex": entry.path.iter().map(hex::encode).collect::<Vec<_>>(),
                    "scope": match entry.scope {
                        sac::v1::resources::DamageScope::File => "file",
                        sac::v1::resources::DamageScope::Directory => "directory",
                    },
                    "reason": entry.reason,
                })
            })
            .collect();
    }
    result
}

fn damage_lines(survey: Option<&Survey>) -> String {
    let mut lines = String::new();
    for entry in survey.iter().flat_map(|survey| &survey.damaged) {
        lines += &format!(
            "\nLeft out {}: {}",
            plain(&damaged_name(entry)),
            plain(&entry.reason)
        );
    }
    lines
}

/// An incomplete extraction is a failure for whoever only looks at the status.
fn left_out(survey: Option<&Survey>) -> Result<()> {
    match survey.map_or(0, |survey| survey.damaged.len()) {
        0 => Ok(()),
        1 => Err(failure("Integrity", "1 damaged entry was left out")),
        count => Err(failure(
            "Integrity",
            format!("{count} damaged entries were left out"),
        )),
    }
}

/// Follows the bytes of an output.
struct Advancing<'a, W> {
    inner: W,
    progress: &'a Progress,
}
impl<W: Write> Write for Advancing<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(bytes)?;
        self.progress.advance(count as u64);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn execute(args: Args) -> Result<()> {
    use sac::v1::resources::{ArchiveBuilder, ArchiveReader};
    use sac::v1::{NativeReader, NativeStore};
    if args
        .paths
        .first()
        .and_then(|path| path.to_str())
        .is_some_and(|path| path.starts_with("http://") || path.starts_with("https://"))
    {
        if !matches!(
            args.command.as_str(),
            "read" | "list" | "inspect" | "verify" | "metadata-list" | "metadata-get"
        ) {
            return Err(failure(
                "Usage",
                "HTTP sources support read, list, inspect, verify, metadata list, and metadata get",
            ));
        }
        #[cfg(feature = "http")]
        return run_http(&args);
        #[cfg(not(feature = "http"))]
        return Err(failure(
            "Unsupported",
            "HTTP sources require building sac with --features http",
        ));
    }
    if args.http_statistics || args.token_env.is_some() {
        return Err(failure(
            "Usage",
            "--http-statistics and --token-env require an HTTP source",
        ));
    }
    if args.command.starts_with("recovery-") {
        return recovery_command(&args);
    }
    if args.command.starts_with("metadata-") {
        return metadata_command(&args);
    }
    if matches!(args.command.as_str(), "compact-in-place" | "reclaim") {
        #[cfg(unix)]
        {
            if args.paths[0] == "-" {
                return Err(failure(
                    "Usage",
                    "same-file maintenance requires a regular file path",
                ));
            }
            let mut store = NativeStore::open(Path::new(&args.paths[0]), true)?;
            let options = sac::ReclamationOptions {
                limits: limits(&args),
                punch_holes: !args.no_punch,
                ..Default::default()
            };
            let statistics = if args.command == "reclaim" {
                store.reclaim_online(options)?
            } else {
                store.compact_in_place(options)?
            };
            return emit(
                &args,
                &json!({"file_bytes_before":statistics.file_bytes_before,"file_bytes_after":statistics.file_bytes_after,"allocated_bytes_before":statistics.allocated_bytes_before,"allocated_bytes_after":statistics.allocated_bytes_after,"retained_frames":statistics.retained_frames,"dead_frames":statistics.dead_frames,"punched_bytes":statistics.punched_bytes,"indexed_reuse_bytes":statistics.indexed_reuse_bytes,"moved_bytes":statistics.moved_bytes,"journal_peak_bound_bytes":statistics.journal_peak_bytes,"elapsed_ns":statistics.elapsed_ns}),
                || {
                    let (before, after) = if args.command == "reclaim" {
                        (
                            statistics.allocated_bytes_before,
                            statistics.allocated_bytes_after,
                        )
                    } else {
                        (statistics.file_bytes_before, statistics.file_bytes_after)
                    };
                    format!(
                        "{} uses {} now, and used {} before",
                        shown(&args.paths[0]),
                        bytes(after),
                        bytes(before)
                    )
                },
            );
        }
        #[cfg(not(unix))]
        return Err(failure(
            "Unsupported",
            "same-file maintenance is supported on Unix hosts",
        ));
    }
    if args.command == "keygen" {
        return keygen_command(&args);
    }
    if matches!(
        args.command.as_str(),
        "privacy-keygen" | "privacy-wrap" | "privacy-open"
    ) {
        #[cfg(feature = "privacy-age")]
        {
            let budgets = sac::v1::privacy::PrivacyLimits {
                resources: limits(&args),
                max_input_bytes: args.max_input,
                max_output_bytes: args.max_output,
                max_temp_bytes: args.max_temp,
                ..Default::default()
            };
            if args.paths.iter().any(|p| p == "-") {
                return Err(failure(
                    "Usage",
                    "privacy commands require regular file paths",
                ));
            }
            if args.command == "privacy-keygen" {
                let path = Path::new(&args.paths[0]);
                let recipient = sac::v1::privacy::create_identity(path)?;
                return emit(
                    &args,
                    &json!({"schema":"sac.privacy.v1","operation":args.command,"output":path.display().to_string(),"recipient":recipient}),
                    || {
                        format!(
                            "Created {}. Keep it secret, and keep a copy: without it, nobody can open what you encrypt.\n\nRecipient, to give to others:\n{recipient}",
                            shown(&args.paths[0])
                        )
                    },
                );
            }
            if args.command == "privacy-wrap" {
                sac::v1::privacy::wrap_file(
                    Path::new(&args.paths[0]),
                    Path::new(&args.paths[1]),
                    &args.recipients,
                    budgets,
                )?;
            } else {
                sac::v1::privacy::open_file(
                    Path::new(&args.paths[0]),
                    Path::new(&args.paths[1]),
                    &args.identities,
                    budgets,
                )?;
            }
            return emit(
                &args,
                &json!({"schema":"sac.privacy.v1","operation":args.command,"output":Path::new(&args.paths[1]).display().to_string()}),
                || {
                    let (input, output) = (shown(&args.paths[0]), shown(&args.paths[1]));
                    if args.command == "privacy-wrap" {
                        let count = counted(args.recipients.len() as u64, "recipient");
                        format!("Encrypted {input} for {count} into {output}")
                    } else {
                        format!("Decrypted {input} into {output}")
                    }
                },
            );
        }
        #[cfg(not(feature = "privacy-age"))]
        return Err(failure(
            "Unsupported",
            "build lacks the privacy-age feature",
        ));
    }
    if args.command == "pack" {
        let destination = Path::new(&args.paths[1]);
        let exists = destination.try_exists();
        if args.paths[1] != "-" && exists.map_err(|error| in_file(&args.paths[1], error))? {
            return Err(already_exists(&args.paths[1]));
        }
        if args.live && args.paths[1] == "-" {
            return Err(failure(
                "Usage",
                "live output requires a seekable named destination",
            ));
        }
        let scratch = Scratch::create(&std::env::temp_dir())?;
        let path = scratch.path.join("builder.sac");
        let mut store = NativeStore::create_live(&path, sac::v1::new_incarnation()?)?;
        store.set_decoded_cache_budget(8 << 20);
        store.set_temporary_disk_budget(args.max_temp / 16)?;
        store.set_total_temporary_disk_budget(args.max_temp - args.max_temp / 4)?;
        // Hash and compress file chunks on several threads. The archive has
        // the same bytes as with one thread.
        store.set_encode_threads(
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(16),
        );
        let mut store = BoundedStore {
            inner: store,
            reserved: 12_288,
            limit: args.max_temp / 2,
        };
        let mut build_limits = limits(&args);
        build_limits.max_temp_bytes = args.max_temp / 4;
        build_limits.max_logical_bytes = build_limits.max_logical_bytes.min(args.max_input);
        build_limits.max_file_bytes = build_limits.max_file_bytes.min(args.max_input);
        let mut builder = ArchiveBuilder::bulk(&mut store, build_limits)?;
        builder.set_chunk_size(
            usize::try_from(args.chunk_size)
                .map_err(|_| failure("Usage", "chunk size exceeds host range"))?,
        )?;
        let packed = add_source(
            &mut builder,
            Path::new(&args.paths[0]),
            &fs::canonicalize(&scratch.path)?,
            &args,
        )?;
        args.progress.start("Checking", None);
        let snapshot = builder.finish()?;
        let mut verify_limits = limits(&args);
        verify_limits.max_temp_bytes = available_temp(&args, occupied_store(&store.inner)?)?;
        ArchiveReader::open(&store, snapshot, verify_limits)?.verify()?;
        if args.live {
            // Copy only the selected closure; builder updates may leave dead pages.
            let destination = Path::new(&args.paths[1]);
            let parent = destination
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let installation = Scratch::create(parent)?;
            let staged = installation.path.join("output.sac");
            let occupied = occupied_store(&store.inner)?;
            let budget = native_staging_budget(
                &args,
                occupied
                    .checked_add(copy_limits(&args).max_temp_bytes)
                    .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
            )?;
            let mut output = NativeStore::create_live(&staged, sac::v1::new_incarnation()?)?;
            output.set_temporary_disk_budget(args.max_temp / 16)?;
            output.set_total_temporary_disk_budget(budget)?;
            let remaining = args
                .max_temp
                .saturating_sub(store.inner.file_len())
                .saturating_sub(store.inner.temporary_bytes()?)
                .saturating_sub(args.max_temp / 8);
            let mut output = BoundedStore {
                inner: output,
                reserved: 12_288,
                limit: args.max_output.min(remaining).saturating_sub(64 << 10),
            };
            let mut copy = sac::v1::ClosureCopy::new_with_disk_budget(args.max_temp / 16)?;
            let snapshot = copy.copy_root(&store, &mut output, snapshot)?;
            output.inner.publish(snapshot)?;
            drop(copy);
            drop(output);
            let mut validation_limits = limits(&args);
            validation_limits.max_temp_bytes = available_temp(
                &args,
                occupied
                    .checked_add(fs::metadata(&staged)?.len())
                    .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
            )?;
            NativeReader::open(&staged)?.validate_with_limits(&validation_limits)?;
            install_file(&staged, destination)?;
        } else {
            let occupied = store
                .inner
                .file_len()
                .checked_add(store.inner.temporary_bytes()?)
                .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?;
            write_archive(&args, occupied, |writer| {
                let options = sac::v1::SealingOptions {
                    preserve_source_encoding: true,
                    ..sac::v1::SealingOptions::default()
                };
                sac::v1::pack_snapshot_with_options(
                    &store,
                    snapshot,
                    writer,
                    copy_limits(&args),
                    options,
                )?;
                Ok(())
            })?;
        }
        if args.paths[1] == "-" {
            return Ok(());
        }
        let size = length(&args.paths[1])?;
        return announce(
            &args,
            &json!({"schema":"sac.pack-result.v1","files":packed.files.to_string(),"logical_bytes":packed.bytes.to_string(),"archive_bytes":size.to_string(),"output":Path::new(&args.paths[1]).display().to_string()}),
            || {
                format!(
                    "Packed {} ({}) into {} ({})",
                    counted(packed.files, "file"),
                    bytes(packed.bytes),
                    shown(&args.paths[1]),
                    bytes(size)
                )
            },
        );
    }
    if args.command == "inspect" {
        return inspect(&args);
    }
    if matches!(
        args.command.as_str(),
        "extract" | "unpack" | "recover" | "recover-live" | "compact" | "salvage" | "sign"
    ) {
        ensure_new_destination(&args.paths[1])?;
    }
    let input = Input::open(&args.paths[0], &args)?;
    if args.command == "salvage" {
        return salvage(&args, input);
    }
    let source = NativeReader::open_file(input.file.try_clone()?)?;
    // Encoded copies stream payloads and only need a small decoded role cache.
    // Keep that working set smaller than ordinary reads/recompression.
    source.set_decoded_cache_budget(if args.preserve_encoding {
        4 << 20
    } else {
        8 << 20
    });
    let snapshot = source
        .reader()
        .snapshot()
        .ok_or_else(|| failure("MissingDependency", "selected commit has no snapshot"))?;
    let spool = if input._scratch.is_some() {
        input.file.metadata()?.len()
    } else {
        0
    };
    let mut read_limits = limits(&args);
    read_limits.max_temp_bytes = read_limits.max_temp_bytes.saturating_sub(spool);
    if args.command == "verify" {
        if !args.trust_keys.is_empty() && !cfg!(feature = "trust") {
            return Err(failure(
                "Unsupported",
                "signature verification requires building sac with --features trust",
            ));
        }
        let Validated {
            report: physical,
            graph,
        } = match validate(&source, &read_limits, &args) {
            Ok(validated) => validated,
            Err(error) => {
                let reader = ArchiveReader::open(&source, snapshot, read_limits);
                return Err(match reader {
                    Ok(reader) => explain_damage(&args, &reader, error).0,
                    Err(_) => error,
                });
            }
        };
        let root = source
            .root()
            .ok_or_else(|| failure("MissingDependency", "no selected commit"))?
            .root;
        return verify_store(
            &args,
            &source,
            root,
            snapshot,
            input.file.metadata()?.len(),
            physical,
            graph,
            &source.reader().recovery_diagnostics,
            read_limits,
        );
    }
    if args.command == "sign" {
        return sign_command(&args, &source, snapshot, spool, read_limits);
    }
    if matches!(args.command.as_str(), "compact" | "recover-live") {
        return compact_or_recover_live(&args, &source, snapshot, spool, read_limits);
    }
    let reader = ArchiveReader::open(&source, snapshot, read_limits)?;
    match args.command.as_str() {
        "list" => listing::list(&reader, Format::stdout(args.json), args.max_output)?,
        "unpack" | "recover" => {
            // Recovery never scans/promotes an unselected live trailer.
            let survey = check_extraction(&args, &source, &reader)?;
            let destination = Path::new(&args.paths[1]);
            let report = match &survey {
                Some(survey) => reader.extract_undamaged(destination, survey)?,
                None => reader.extract(destination)?,
            };
            emit(
                &args,
                &with_damage(
                    json!({"schema":"sac.extraction-result.v1","snapshot":snapshot.hash.to_string(),"destination":Path::new(&args.paths[1]).display().to_string(),"report":{"entries":report.entries.to_string(),"files":report.files.to_string(),"logical_bytes":report.logical_bytes.to_string(),"mapped_entries":report.mapped_entries.to_string(),"report_path":report.report_path.display().to_string(),"physical_checked":report.physical_checked,"core_checked":report.core_checked,"profile_checked":report.profile_checked},"recovery_diagnostics":source.reader().recovery_diagnostics}),
                    survey.as_ref(),
                ),
                || {
                    let mut text = format!(
                        "Extracted {} ({}) to {}",
                        counted(report.files, "file"),
                        bytes(report.logical_bytes),
                        shown(Path::new(&args.paths[1]).join("content").as_os_str())
                    );
                    if report.mapped_entries > 0 {
                        text += &format!(
                            "\n{} got a portable name. The original names are in {}",
                            counted(report.mapped_entries, "entry").replace("entrys", "entries"),
                            shown(report.report_path.as_os_str())
                        );
                    }
                    text + &damage_lines(survey.as_ref())
                },
            )?;
            left_out(survey.as_ref())?;
        }
        "extract" => {
            let survey = check_extraction(&args, &source, &reader)?;
            let destination = Path::new(&args.paths[1]);
            let report = match &survey {
                Some(survey) => reader.extract_tree_undamaged(destination, survey)?,
                None => reader.extract_tree(destination)?,
            };
            emit(
                &args,
                &with_damage(
                    json!({"schema":"sac.tree-extraction.v1","snapshot":snapshot.hash.to_string(),"destination":Path::new(&args.paths[1]).display().to_string(),"entries":report.entries.to_string(),"files":report.files.to_string(),"logical_bytes":report.logical_bytes.to_string(),"recovery_diagnostics":source.reader().recovery_diagnostics}),
                    survey.as_ref(),
                ),
                || {
                    format!(
                        "Extracted {} ({}) to {}{}",
                        counted(report.files, "file"),
                        bytes(report.logical_bytes),
                        shown(&args.paths[1]),
                        damage_lines(survey.as_ref())
                    )
                },
            )?;
            left_out(survey.as_ref())?;
        }
        "read" => read_resource(&reader, &args)?,
        _ => return Err(failure("Usage", "unsupported command")),
    }
    Ok(())
}

/// Validate a snapshot's commit/core closure and any required core features
/// before container-level commands (`compact`, `recover-live`, `sign`).
/// Resource snapshots run full resource geometry verification; snapshots with
/// recognized required core features (such as `sac.live-map.v1`) run their
/// built-in profile validators plus commit/directory checks, while unknown
/// required core features still fail closed with `Unsupported`.
fn verify_container_snapshot<S: sac::v1::ObjectStore + ?Sized>(
    source: &S,
    commit: sac::v1::ObjectRef,
    snapshot: sac::v1::ObjectRef,
    read_limits: &sac::v1::resources::Limits,
) -> Result<()> {
    use sac::profiles::{ProfileValidation, SnapshotProfiles};
    use sac::v1::resources::ArchiveReader;
    let declarations = SnapshotProfiles::discover(source, snapshot, read_limits)?;
    let has_required_core = declarations
        .features()
        .iter()
        .any(|f| f.scope.is_none() && f.required);
    if has_required_core {
        let validators = builtin_validators::<S>();
        let reports = declarations.validate(source, &validators, read_limits)?;
        for report in &reports {
            match &report.validation {
                ProfileValidation::Invalid(reason) => {
                    return Err(failure("Integrity", reason.clone()));
                }
                ProfileValidation::Unsupported(reason) => {
                    return Err(failure("Unsupported", reason.clone()));
                }
                ProfileValidation::Valid | ProfileValidation::Unchecked => {}
            }
        }
        ArchiveReader::from_directory_ref(
            source,
            snapshot,
            declarations.directory(),
            !declarations.profiles().is_empty(),
            read_limits.clone(),
        )
        .verify_commit(commit)?;
    } else {
        ArchiveReader::open(source, snapshot, read_limits.clone())?.verify_commit(commit)?;
    }
    Ok(())
}

fn compact_or_recover_live(
    args: &Args,
    source: &sac::v1::NativeReader,
    snapshot: sac::v1::ObjectRef,
    spool: u64,
    read_limits: sac::v1::resources::Limits,
) -> Result<()> {
    use sac::v1::resources::ArchiveReader;
    use sac::v1::{NativeReader, NativeStore, ObjectStore};
    validate(source, &read_limits, args)?;
    let declarations = sac::profiles::SnapshotProfiles::discover(source, snapshot, &read_limits)?;
    let has_required_core = declarations
        .features()
        .iter()
        .any(|f| f.scope.is_none() && f.required);
    let commit = source
        .root()
        .ok_or_else(|| failure("MissingDependency", "no selected commit"))?
        .root;
    let staged_compact = args.command == "compact" && args.paths[1] != "-";
    if has_required_core || !staged_compact {
        verify_container_snapshot(source, commit, snapshot, &read_limits)?;
    }
    let object = source.get(commit)?;
    let fields = sac::v1::cbor::decode(&object.bytes)?;
    let sac::v1::cbor::Value::Array(fields) = fields else {
        return Err(failure("Malformed", "commit body is not an array"));
    };
    if fields.get(2) != Some(&sac::v1::cbor::Value::Null) && !args.strip_local {
        return Err(failure(
            "Unsupported",
            "commit has local authority; explicitly select --strip-local for portable compaction or fresh live recovery",
        ));
    }
    if args.command == "recover-live" {
        if args.paths[1] == "-" {
            return Err(failure(
                "Usage",
                "live recovery requires a named seekable output",
            ));
        }
        let destination = Path::new(&args.paths[1]);
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let installation = Scratch::create(parent)?;
        let staged = installation.path.join("output.sac");
        let budget = native_staging_budget(
            args,
            spool
                .checked_add(copy_limits(args).max_temp_bytes)
                .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
        )?;
        let mut output = NativeStore::create_live(&staged, sac::v1::new_incarnation()?)?;
        output.set_temporary_disk_budget(args.max_temp / 16)?;
        output.set_total_temporary_disk_budget(budget)?;
        let available = args
            .max_temp
            .saturating_sub(spool)
            .saturating_sub(args.max_temp / 8);
        let mut output = BoundedStore {
            inner: output,
            reserved: 12_288,
            limit: args.max_output.min(available).saturating_sub(64 << 10),
        };
        let mut copier = sac::v1::ClosureCopy::new_with_disk_budget(args.max_temp / 16)?;
        let mut portable = object;
        let mut children = vec![snapshot];
        let attestation = match &fields[1] {
            sac::v1::cbor::Value::Uint(index) => {
                let index = usize::try_from(*index)
                    .map_err(|_| failure("Malformed", "attestation index overflow"))?;
                let reference = *portable
                    .children
                    .get(index)
                    .ok_or_else(|| failure("Malformed", "attestation child out of bounds"))?;
                children.push(reference);
                sac::v1::cbor::Value::Uint(1)
            }
            sac::v1::cbor::Value::Null => sac::v1::cbor::Value::Null,
            _ => return Err(failure("Malformed", "invalid attestation index")),
        };
        let mut copied = Vec::new();
        for child in children {
            copied.push(copier.copy_root(source, &mut output, child)?);
        }
        portable.bytes = sac::v1::cbor::encode(&sac::v1::cbor::Value::Array(vec![
            sac::v1::cbor::Value::Uint(0),
            attestation,
            sac::v1::cbor::Value::Null,
        ]));
        let commit = output.put(1, 1, &portable.bytes, &copied)?;
        output.inner.publish_commit(commit)?;
        drop(copier);
        drop(output);
        let mut validation_limits = limits(args);
        validation_limits.max_temp_bytes = available_temp(
            args,
            spool
                .checked_add(fs::metadata(&staged)?.len())
                .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
        )?;
        NativeReader::open(&staged)?.validate_with_limits(&validation_limits)?;
        install_file(&staged, destination)?;
        emit(
            args,
            &json!({"schema":"sac.live-recovery.v1","snapshot":snapshot.hash.to_string(),"generation":"1","recovery_diagnostics":source.reader().recovery_diagnostics}),
            || {
                format!(
                    "Recovered {} into {}",
                    shown(&args.paths[0]),
                    shown(&args.paths[1])
                )
            },
        )?;
    } else {
        write_archive(args, spool, |writer| {
            let options = sac::v1::SealingOptions {
                preserve_source_encoding: args.preserve_encoding,
                ..sac::v1::SealingOptions::default()
            };
            if staged_compact && !has_required_core {
                let reader = ArchiveReader::open(source, snapshot, read_limits.clone())?;
                reader.pack_verified_commit_with_options(
                    commit,
                    writer,
                    copy_limits(args).max_temp_bytes,
                    options,
                )?;
            } else {
                sac::v1::pack_commit_with_options(
                    source,
                    commit,
                    writer,
                    copy_limits(args),
                    options,
                )?;
            }
            // Copying has finished. Retire optional source payloads
            // before write_archive validates the completed output.
            source.clear_decoded_cache();
            Ok(())
        })?;
        if staged_compact {
            let size = length(&args.paths[1])?;
            announce(
                args,
                &json!({"schema":"sac.compact-result.v1","archive_bytes":size.to_string(),"output":Path::new(&args.paths[1]).display().to_string()}),
                || format!("Wrote {} ({})", shown(&args.paths[1]), bytes(size)),
            )?;
        }
    }
    Ok(())
}

fn recovery_command(args: &Args) -> Result<()> {
    use sac::v1::recovery::{self, RecoveryLimits, RecoveryOptions};
    if args.paths.iter().any(|p| p == "-") {
        return Err(failure(
            "Usage",
            "recovery records require regular file paths",
        ));
    }
    let limits = RecoveryLimits {
        max_source_bytes: args.max_input,
        max_record_bytes: args.max_input,
        max_output_bytes: args.max_output.min(args.max_temp),
        max_memory_bytes: args.max_memory,
        max_stripes: args.max_entries,
        max_duration: Duration::from_secs(args.max_seconds),
    };
    let info_json = |info: recovery::RecoveryInfo| {
        json!({
            "schema":"sac.recovery.v1", "source_bytes":info.source_bytes,
            "source_digest":hex::encode(info.source_digest), "stripes":info.stripes,
            "record_bytes":info.record_bytes, "block_size":info.options.block_size,
            "data_shards":info.options.data_shards, "parity_shards":info.options.parity_shards,
            "trust":"unaccepted"
        })
    };
    let mut input = Input::open(&args.paths[0], args)?;
    if args.command == "recovery-inspect" {
        if args.embedded_recovery {
            let info = recovery::embedded::inspect(&mut input.file, &limits)?;
            let mut result = info_json(info.recovery);
            result["storage"] = json!("embedded");
            result["protected_snapshot"] = json!(info.protected_snapshot.to_string());
            return emit(args, &result, || parity(&result));
        }
        let result = info_json(recovery::inspect(&mut input.file, &limits)?);
        return emit(args, &result, || parity(&result));
    }
    if args.command == "recovery-embed" {
        ensure_new_destination(&args.paths[1])?;
        let mut options = RecoveryOptions::with_percent(
            u16::try_from(args.recovery_percent)
                .map_err(|_| failure("Usage", "invalid recovery percentage"))?,
        )?;
        options.block_size = u32::try_from(args.recovery_block_size)
            .map_err(|_| failure("Usage", "invalid recovery block size"))?;
        let mut recovery_limits = limits.clone();
        recovery_limits.max_record_bytes = args.max_output;
        let info = recovery::embedded::embed_file(
            Path::new(&args.paths[0]),
            Path::new(&args.paths[1]),
            options,
            &recovery::embedded::EmbeddedLimits {
                recovery: recovery_limits,
                resources: crate::cli::limits(args),
                max_temp_bytes: args.max_temp,
            },
            args.strip_local,
        )?;
        let mut result = info_json(info.recovery);
        result["storage"] = json!("embedded");
        result["protected_snapshot"] = json!(info.protected_snapshot.to_string());
        return emit(args, &result, || {
            format!("Wrote {}. {}", shown(&args.paths[1]), parity(&result))
        });
    }
    let destination = Path::new(args.paths.last().unwrap());
    ensure_new_destination(destination.as_os_str())?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let scratch = Scratch::create(parent)?;
    let staged = scratch.path.join("recovery-output");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let result = if args.command == "recovery-create" {
        let percent = u16::try_from(args.recovery_percent)
            .map_err(|_| failure("Usage", "invalid recovery percentage"))?;
        let mut options = RecoveryOptions::with_percent(percent)?;
        options.block_size = u32::try_from(args.recovery_block_size)
            .map_err(|_| failure("Usage", "invalid recovery block size"))?;
        // Output quotas also bound the eventual sidecar, independently of its input cap.
        let create_limits = RecoveryLimits {
            max_record_bytes: limits.max_output_bytes,
            ..limits
        };
        info_json(recovery::create(
            &mut input.file,
            &mut output,
            options,
            &create_limits,
        )?)
    } else {
        let report = if args.embedded_recovery {
            recovery::embedded::repair(&mut input.file, &mut output, &limits)?
        } else {
            let mut records = Input::open(&args.paths[1], args)?;
            recovery::repair(&mut input.file, &mut records.file, &mut output, &limits)?
        };
        let mut result = info_json(report.info);
        result["repaired_data_shards"] = json!(report.repaired_data_shards);
        result["damaged_parity_shards"] = json!(report.damaged_parity_shards);
        result["degraded_metadata_copies"] = json!(report.degraded_metadata_copies);
        result
    };
    output.sync_all()?;
    drop(output);
    install_file(&staged, destination)?;
    emit(args, &result, || {
        let output = shown(destination.as_os_str());
        match result["repaired_data_shards"].as_u64() {
            Some(0) => format!("Wrote {output}. The archive had no damage"),
            Some(count) => format!(
                "Wrote {output}. Repaired {}",
                counted(count, "damaged block")
            ),
            None => format!("Wrote {output}. {}", parity(&result)),
        }
    })
}

/// How much damage a set of parity records can undo.
fn parity(info: &Json) -> String {
    let field = |name: &str| info[name].as_u64().unwrap_or_default();
    format!(
        "{} of parity protect {}: any {} of every {} blocks can be lost",
        bytes(field("record_bytes")),
        bytes(field("source_bytes")),
        number(field("parity_shards")),
        number(field("data_shards") + field("parity_shards")),
    )
}

fn resource_path(path: &OsStr) -> Result<Vec<Vec<u8>>> {
    let bytes = os_bytes(path)?;
    let path: Vec<Vec<u8>> = bytes.split(|b| *b == b'/').map(<[u8]>::to_vec).collect();
    // The resource reader validates raw components, including traversal names.
    Ok(path)
}

fn inspection(args: &Args, report: &Json) -> String {
    let text = |value: &Json| plain(value.as_str().unwrap_or("none"));
    let mut lines = format!(
        "{}\n\n  Snapshot    {}\n  Generation  {}\n",
        if args.paths[0] == "-" {
            "The archive".into()
        } else {
            shown(&args.paths[0])
        },
        text(&report["snapshot"]),
        text(&report["generation"])
    );
    let rows = |name: &str| report[name].as_array().cloned().unwrap_or_default();
    for profile in rows("profiles") {
        let state = match profile["validation"].as_str() {
            Some("unchecked") | None => String::new(),
            Some(state) => format!(", {state}"),
        };
        let detail = profile["detail"]
            .as_str()
            .map(|detail| format!(": {}", plain(detail)));
        lines += &format!(
            "  Profile     {} version {}{state}{}\n",
            text(&profile["id"]),
            profile["version"],
            detail.unwrap_or_default()
        );
    }
    for feature in rows("features") {
        lines += &format!(
            "  Feature     {} version {}{}\n",
            text(&feature["id"]),
            feature["version"],
            if feature["required"] == true {
                ", required"
            } else {
                ""
            }
        );
    }
    for note in rows("recovery_diagnostics") {
        lines += &format!("  Note        {}\n", text(&note));
    }
    lines
}

fn builtin_validators<'a, S: sac::v1::ObjectStore + ?Sized>()
-> [&'a dyn sac::profiles::ProfileValidator<S>; 6] {
    [
        &sac::v1::metadata::MetadataValidator,
        &sac::v1::recovery::embedded::RecoveryValidator,
        &sac::v1::indexed_table::IndexedTableValidator,
        &sac::v1::resources::live_map::LiveMapValidator,
        &sac::v1::native::MemtableValidator,
        &sac::v1::native::MemtableV1Validator,
    ]
}

fn inspect_store<S: sac::v1::ObjectStore + ?Sized>(
    args: &Args,
    store: &S,
    snapshot: Option<sac::v1::ObjectRef>,
    generation: Option<u64>,
    recovery_diagnostics: &[String],
    limits: &sac::v1::resources::Limits,
) -> Result<()> {
    use sac::profiles::{Profile, ProfileValidation, SnapshotProfiles};
    fn row(profile: &Profile, validation: ProfileValidation) -> Json {
        let (state, detail) = match validation {
            ProfileValidation::Unchecked => ("unchecked", None),
            ProfileValidation::Valid => ("valid", None),
            ProfileValidation::Unsupported(reason) => ("unsupported", Some(reason)),
            ProfileValidation::Invalid(reason) => ("invalid", Some(reason)),
        };
        let mut result = json!({"id":profile.id, "version":profile.version,
            "root":profile.root.hash.to_string(), "validation":state});
        if let Some(detail) = detail {
            result["detail"] = Json::String(detail);
        }
        result
    }
    let mut profiles = Vec::new();
    let mut features = Vec::new();
    let mut invalid = false;
    if let Some(snapshot) = snapshot {
        let declarations = SnapshotProfiles::discover(store, snapshot, limits)?;
        if args.validate_profiles {
            let validators = builtin_validators::<S>();
            let reports = declarations.validate(store, &validators, limits)?;
            for report in reports {
                invalid |= matches!(report.validation, ProfileValidation::Invalid(_));
                profiles.push(row(report.profile, report.validation));
            }
        } else {
            profiles.extend(
                declarations
                    .profiles()
                    .iter()
                    .map(|p| row(p, ProfileValidation::Unchecked)),
            );
        }
        features.extend(declarations.features().iter().map(
            |f| json!({"scope":f.scope, "id":f.id, "version":f.version, "required":f.required}),
        ));
    }
    let report = json!({"schema":"sac.inspection.v1","snapshot":snapshot.map(|r|r.hash.to_string()),
        "generation":generation.map(|g| g.to_string()),"admission":"root-integrity-only",
        "profiles":profiles,"features":features,"recovery_diagnostics":recovery_diagnostics});
    let mut output = serde_json::to_vec(&report)?;
    output.push(b'\n');
    if output.len() as u64 > args.max_output {
        return Err(failure(
            "LimitExceeded",
            "inspection output exceeds byte limit",
        ));
    }
    if Format::stdout(args.json).is_text() {
        write_result(inspection(args, &report).as_bytes())?;
    } else {
        write_result(&output)?;
    }
    if invalid {
        return Err(failure(
            "Integrity",
            "application profile validation failed",
        ));
    }
    Ok(())
}

fn inspect(args: &Args) -> Result<()> {
    let input = Input::open(&args.paths[0], args)?;
    let mut limits = limits(args);
    if input._scratch.is_some() {
        limits.max_temp_bytes = available_temp(args, input.file.metadata()?.len())?;
    }
    let reader = sac::v1::NativeReader::open_file(input.file)?;
    inspect_store(
        args,
        &reader,
        reader.reader().snapshot(),
        reader.root().map(|p| p.generation),
        &reader.reader().recovery_diagnostics,
        &limits,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_store<S: sac::v1::ObjectStore + ?Sized>(
    args: &Args,
    source: &S,
    root: sac::v1::ObjectRef,
    snapshot: sac::v1::ObjectRef,
    size_bytes: u64,
    physical: sac::v1::ValidationReport,
    graph: bool,
    recovery_diagnostics: &[String],
    read_limits: sac::v1::resources::Limits,
) -> Result<()> {
    use sac::profiles::{ProfileValidation, SnapshotProfiles};
    use sac::v1::resources::ArchiveReader;
    let declarations = SnapshotProfiles::discover(source, snapshot, &read_limits)?;
    let has_required_core = declarations
        .features()
        .iter()
        .any(|f| f.scope.is_none() && f.required);
    let mut metadata_validated_by_profiles = false;
    let profile_state = if has_required_core || args.validate_profiles {
        // Snapshots with required core features (such as `sac.live-map.v1`), or
        // callers passing `--validate-profiles`, run all built-in profile
        // validators; unknown required core features still fail closed with
        // `Unsupported`.
        let validators = builtin_validators::<S>();
        let reports = declarations.validate(source, &validators, &read_limits)?;
        let mut has_unchecked = false;
        let mut validated_any = false;
        for report in &reports {
            match &report.validation {
                ProfileValidation::Invalid(reason) => {
                    return Err(failure("Integrity", reason.clone()));
                }
                ProfileValidation::Unsupported(reason) => {
                    return Err(failure("Unsupported", reason.clone()));
                }
                ProfileValidation::Valid => {
                    validated_any = true;
                    if report.profile.id == sac::v1::metadata::PROFILE_ID {
                        metadata_validated_by_profiles = true;
                    }
                }
                ProfileValidation::Unchecked => {
                    has_unchecked = true;
                }
            }
        }
        // Still validate the core commit/directory geometry and closure.
        let reader = if has_required_core {
            ArchiveReader::from_directory_ref(
                source,
                snapshot,
                declarations.directory(),
                !declarations.profiles().is_empty(),
                read_limits.clone(),
            )
        } else {
            ArchiveReader::open(source, snapshot, read_limits.clone())?
        };
        if !graph || reader.verify_commit_namespace(root).is_err() {
            args.progress.start("Verifying", None);
            reader.verify_commit(root)?;
        }
        if declarations.profiles().is_empty() {
            "absent"
        } else if has_unchecked && validated_any {
            "partial"
        } else if has_unchecked {
            "unchecked"
        } else {
            "verified"
        }
    } else {
        let reader = ArchiveReader::open(source, snapshot, read_limits.clone())?;
        // The complete check decides, and its error names the problem.
        if !graph || reader.verify_commit_namespace(root).is_err() {
            args.progress.start("Verifying", None);
            reader.verify_commit(root)?;
        }
        "unchecked"
    };
    let metadata_state = if declarations
        .profile(sac::v1::metadata::PROFILE_ID)
        .is_none()
    {
        "absent"
    } else if metadata_validated_by_profiles {
        "verified"
    } else {
        match sac::v1::metadata::MetadataReader::open(source, snapshot, read_limits) {
            Ok(Some(metadata)) => {
                metadata.verify()?;
                "verified"
            }
            Ok(None) => "absent",
            Err(sac::v1::Error::Unsupported(_)) => "unsupported",
            Err(error) => return Err(error.into()),
        }
    };
    let commit = source.get(root)?;
    let sac::v1::cbor::Value::Array(fields) = sac::v1::cbor::decode(&commit.bytes)? else {
        return Err(failure("Malformed", "commit body is not an array"));
    };
    #[cfg_attr(not(feature = "trust"), allow(unused_mut))]
    let mut accepted_keys: Vec<String> = Vec::new();
    let attestations = if let Some(sac::v1::cbor::Value::Uint(index)) = fields.get(1) {
        let reference = *commit
            .children
            .get(
                usize::try_from(*index)
                    .map_err(|_| failure("Malformed", "attestation index overflow"))?,
            )
            .ok_or_else(|| failure("Malformed", "attestation child out of bounds"))?;
        let catalogue = source.get(reference)?;
        let outcomes = sac::v1::attestation::assess_catalogue(&catalogue, snapshot.hash)?;
        let raw_entries = if !args.trust_keys.is_empty() {
            let sac::v1::cbor::Value::Array(entries) = sac::v1::cbor::decode(&catalogue.bytes)?
            else {
                return Err(failure(
                    "Malformed",
                    "attestation catalogue is not an array",
                ));
            };
            Some(entries)
        } else {
            None
        };
        outcomes
            .into_iter()
            .map(|outcome| {
                #[cfg_attr(not(feature = "trust"), allow(unused_mut))]
                let mut sig_state = "unaccepted";
                #[cfg_attr(not(feature = "trust"), allow(unused_mut))]
                let mut matched_key: Option<String> = None;
                #[cfg(feature = "trust")]
                if let Some(entries) = &raw_entries
                    && outcome.structure == sac::v1::attestation::StructureStatus::ValidStructure
                    && let Some(sac::v1::cbor::Value::Bytes(encoded)) = entries.get(outcome.index)
                    && let Ok(parsed) = sac::v1::attestation::parse_cose_sign1(encoded)
                    && parsed.snapshot() == snapshot.hash
                    && args
                        .purpose
                        .as_deref()
                        .is_none_or(|wanted| parsed.purpose() == wanted)
                {
                    for key in &args.trust_keys {
                        if parsed.verify_ed25519(key).unwrap_or(false) {
                            let formatted = format!("ed25519:{}", hex::encode(key));
                            sig_state = "accepted";
                            if !accepted_keys.contains(&formatted) {
                                accepted_keys.push(formatted.clone());
                            }
                            matched_key = Some(formatted);
                            break;
                        }
                    }
                }
                #[cfg(not(feature = "trust"))]
                let _ = &raw_entries;
                let mut row = json!({
                    "index": outcome.index,
                    "structure": outcome.structure.as_str(),
                    "signature": sig_state,
                    "purpose": outcome.purpose,
                    "snapshot": outcome.snapshot.map(|id| id.to_string()),
                    "detail": outcome.detail,
                });
                if let Some(key) = matched_key {
                    row["key"] = Json::String(key);
                }
                row
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if !args.trust_keys.is_empty() && accepted_keys.is_empty() {
        let reason = if attestations.is_empty() {
            "archive carries no signatures".to_owned()
        } else if let Some(purpose) = &args.purpose {
            format!(
                "archive has no valid signature for purpose \"{purpose}\" from any supplied --trust-key"
            )
        } else {
            "archive has no valid signature from any supplied --trust-key".to_owned()
        };
        return Err(failure("Untrusted", reason));
    }
    let trust_state = if args.trust_keys.is_empty() {
        "unaccepted"
    } else {
        "accepted"
    };
    let signatures = |rows: &[Json]| {
        if !accepted_keys.is_empty() {
            format!(
                "{} trusted ({})",
                number(accepted_keys.len() as u64),
                accepted_keys.join(", ")
            )
        } else {
            match rows.len() as u64 {
                0 => "none".to_owned(),
                count => format!("{}, not compared with any key", number(count)),
            }
        }
    };
    let text = format!(
        "{} is intact\n\n  Size        {}\n  Objects     {}\n  Snapshot    {}\n  Metadata    {}\n  Signatures  {}",
        if args.paths[0] == "-" {
            "The archive".into()
        } else {
            shown(&args.paths[0])
        },
        bytes(size_bytes),
        number(physical.objects),
        snapshot.hash,
        if metadata_state == "absent" {
            "none"
        } else {
            metadata_state
        },
        signatures(&attestations),
    );
    emit(
        args,
        &json!({"schema":"sac.verification.v1","snapshot":snapshot.hash.to_string(),"physical":"verified","core":"verified","metadata_profile":metadata_state,"profile":profile_state,"whole_resource_digest":"unchecked","trust":trust_state,"attestations":attestations,"objects":physical.objects.to_string(),"decoded_bytes":physical.decoded_bytes.to_string(),"recovery_diagnostics":recovery_diagnostics}),
        || text,
    )
}

struct RawInput(std::sync::Mutex<File>);
impl sac::v1::ReadAt for RawInput {
    fn len(&self) -> sac::v1::Result<u64> {
        Ok(self
            .0
            .lock()
            .map_err(|_| io::Error::other("input lock poisoned"))?
            .metadata()?
            .len())
    }
    fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> sac::v1::Result<()> {
        use std::io::{Seek, SeekFrom};
        let mut file = self
            .0
            .lock()
            .map_err(|_| io::Error::other("input lock poisoned"))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(bytes)?;
        Ok(())
    }
}

fn salvage(args: &Args, input: Input) -> Result<()> {
    let spool = if input._scratch.is_some() {
        input.file.metadata()?.len()
    } else {
        0
    };
    let available = available_temp(args, spool)?;
    let budget = native_staging_budget(
        args,
        spool
            .checked_add(copy_limits(args).max_temp_bytes)
            .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
    )?;
    let scratch = Scratch::create(&std::env::temp_dir())?;
    let mut inner = sac::v1::NativeStore::create_live(
        scratch.path.join("repaired.sac"),
        sac::v1::new_incarnation()?,
    )?;
    inner.set_temporary_disk_budget(args.max_temp / 16)?;
    inner.set_total_temporary_disk_budget(budget)?;
    inner.set_decoded_cache_budget(8 << 20);
    let mut destination = BoundedStore {
        inner,
        reserved: 12_288,
        limit: available / 2,
    };
    let source = RawInput(std::sync::Mutex::new(input.file.try_clone()?));
    let report = sac::v1::resources::salvage(
        &source,
        args.expected_snapshot.map(sac::v1::ObjectHash),
        &mut destination,
        copy_limits(args),
    )
    .map_err(|error| match error {
        sac::v1::Error::Missing => failure(
            "MissingDependency",
            "a part that the snapshot needs is lost, so the archive cannot be rebuilt. `extract --skip-damaged` or `unpack --skip-damaged` writes the files that are intact",
        ),
        error => error.into(),
    })?;
    let mut verify_limits = limits(args);
    verify_limits.max_temp_bytes = available_temp(
        args,
        spool
            .checked_add(occupied_store(&destination.inner)?)
            .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?,
    )?;
    sac::v1::resources::ArchiveReader::open(&destination, report.snapshot, verify_limits)?
        .verify()?;
    let occupied = destination
        .inner
        .file_len()
        .checked_add(destination.inner.temporary_bytes()?)
        .and_then(|n| n.checked_add(spool))
        .ok_or_else(|| failure("LimitExceeded", "temporary byte count overflow"))?;
    write_archive(args, occupied, |writer| {
        sac::v1::pack_snapshot_with_limits(
            &destination,
            report.snapshot,
            writer,
            copy_limits(args),
        )?;
        Ok(())
    })?;
    args.progress.finish();
    // Standard output can hold the archive, so the report goes beside it.
    let result = json!({"schema":"sac.salvage-result.v1","snapshot":report.snapshot.hash.to_string(),"report":{"scanned_bytes":report.scanned_bytes.to_string(),"candidates":report.candidates.to_string(),"authority":report.authority,"selected_commit":report.selected_commit.map(|hash| hash.to_string()),"attachments_preserved":report.attachments_preserved,"repaired":report.repaired},"source_preserved":true,"commit_attestations_preserved":false});
    let text = Format::stderr(args.json).is_text();
    let line = if text {
        format!(
            "Rebuilt the archive from {} of data. Its signatures are not kept",
            bytes(report.scanned_bytes)
        )
    } else {
        result.to_string()
    };
    writeln!(io::stderr().lock(), "{line}")?;
    Ok(())
}

fn read_resource<S: sac::v1::ObjectStore + ?Sized>(
    reader: &sac::v1::resources::ArchiveReader<'_, S>,
    args: &Args,
) -> Result<()> {
    let path = resource_path(&args.paths[1])?;
    if let Some(length) = args.length
        && length > args.max_output
    {
        return Err(failure(
            "LimitExceeded",
            "requested range exceeds output byte budget",
        ));
    }
    let mut writer = LimitedWriter {
        inner: io::stdout().lock(),
        written: 0,
        limit: args.max_output,
    };
    if args.length.is_none() && args.offset == 0 {
        reader.read_to(&path, &mut writer)?;
    } else {
        reader.read_range_to(&path, args.offset, args.length, &mut writer)?;
    }
    writer.flush()?;
    Ok(())
}
#[cfg(feature = "http")]
fn run_http(args: &Args) -> Result<()> {
    use sac::v1::{
        PositionalStore, ReadAt,
        http::{HttpLimits, HttpSource, ReadAhead},
        resources::ArchiveReader,
    };
    if args.command == "verify" && !args.trust_keys.is_empty() && !cfg!(feature = "trust") {
        return Err(failure(
            "Unsupported",
            "signature verification requires building sac with --features trust",
        ));
    }
    let url = args.paths[0]
        .to_str()
        .ok_or_else(|| failure("Usage", "HTTP URL must be UTF-8"))?;
    let policy = HttpLimits {
        request_timeout: Duration::from_secs(args.max_seconds.min(30)),
        max_wire_bytes: args.max_input,
        ..HttpLimits::interactive()
    };
    // Naming the variable makes sending a token to this URL an explicit choice.
    let token = args
        .token_env
        .as_ref()
        .map(|name| {
            std::env::var(name)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| {
                    failure(
                        "Usage",
                        format!("--token-env: {name} is not set to UTF-8 text"),
                    )
                })
        })
        .transpose()?;
    let source = HttpSource::open_with_token(url, policy, token.as_deref().map(String::as_str))?;
    let total_bytes = source.len()?;
    if total_bytes > args.max_input {
        return Err(failure(
            "LimitExceeded",
            "HTTP representation exceeds input byte budget",
        ));
    }
    let store = PositionalStore::open(ReadAhead::new(source, 8 << 20)?)?;
    let read_limits = limits(args);
    match args.command.as_str() {
        "inspect" => {
            inspect_store(
                args,
                &store,
                store.reader().snapshot(),
                store.reader().publication.map(|p| p.generation),
                &store.reader().recovery_diagnostics,
                &read_limits,
            )?;
        }
        "list" => {
            let snapshot = store
                .reader()
                .snapshot()
                .ok_or_else(|| failure("MissingDependency", "selected commit has no snapshot"))?;
            let reader = ArchiveReader::open(&store, snapshot, read_limits)?;
            listing::list(&reader, Format::stdout(args.json), args.max_output)?;
        }
        "read" => {
            let snapshot = store
                .reader()
                .snapshot()
                .ok_or_else(|| failure("MissingDependency", "selected commit has no snapshot"))?;
            let reader = ArchiveReader::open(&store, snapshot, read_limits)?;
            read_resource(&reader, args)?;
        }
        "verify" => {
            let root = store
                .reader()
                .publication
                .ok_or_else(|| failure("MissingDependency", "no selected commit"))?
                .root;
            let snapshot = store
                .reader()
                .snapshot()
                .ok_or_else(|| failure("MissingDependency", "selected commit has no snapshot"))?;
            let physical = store.validate_physical_with_limits(&read_limits)?;
            verify_store(
                args,
                &store,
                root,
                snapshot,
                total_bytes,
                physical,
                true,
                &store.reader().recovery_diagnostics,
                read_limits,
            )?;
        }
        "metadata-list" | "metadata-get" => {
            let snapshot = store
                .reader()
                .snapshot()
                .ok_or_else(|| failure("MissingDependency", "selected commit has no snapshot"))?;
            metadata_read_store(args, &store, snapshot, read_limits)?;
        }
        _ => {
            return Err(failure(
                "Usage",
                "HTTP sources support read, list, inspect, verify, metadata list, and metadata get",
            ));
        }
    }
    if args.http_statistics {
        let stats = store.source.source().statistics();
        writeln!(
            io::stderr().lock(),
            "{}",
            json!({"schema":"sac.http-statistics.v1","discovery_requests":stats.discovery_requests,"range_requests":stats.range_requests,"logical_bytes":stats.logical_bytes,"requested_bytes":stats.requested_bytes,"response_bytes":stats.response_bytes,"cache_hits":stats.cache_hits,"cache_resident_bytes":stats.cache_resident_bytes})
        )?;
    }
    Ok(())
}

fn metadata_json(value: &sac::v1::cbor::Value) -> Json {
    use sac::v1::cbor::Value as V;
    match value {
        V::Uint(n) => json!(["uint", n.to_string()]),
        V::NInt(n) => json!(["nint", n.to_string()]),
        V::Bytes(bytes) => json!(["bytes", hex::encode(bytes)]),
        V::Text(text) => json!(["text", text]),
        V::Array(values) => json!([
            "array",
            values.iter().map(metadata_json).collect::<Vec<_>>()
        ]),
        V::Map(entries) => json!([
            "map",
            entries
                .iter()
                .map(|e| json!([metadata_json(&e.key), metadata_json(&e.value)]))
                .collect::<Vec<_>>()
        ]),
        V::Bool(b) => json!(["bool", b]),
        V::Null => json!(["null"]),
    }
}
fn metadata_from_json(value: Json) -> Result<sac::v1::cbor::Value> {
    use sac::v1::cbor::{self, Value as V};
    Ok(match value {
        Json::Null => V::Null,
        Json::Bool(b) => V::Bool(b),
        Json::Number(n) => {
            if let Some(n) = n.as_u64() {
                V::Uint(n)
            } else if let Some(n) = n.as_i64() {
                V::NInt(n.unsigned_abs() - 1)
            } else {
                return Err(failure(
                    "Usage",
                    "metadata JSON numbers must be integers; use CBOR for lossless binary values",
                ));
            }
        }
        Json::String(text) => V::Text(text),
        Json::Array(values) => V::Array(
            values
                .into_iter()
                .map(metadata_from_json)
                .collect::<Result<_>>()?,
        ),
        Json::Object(values) => {
            let mut entries = Vec::new();
            for (key, value) in values {
                entries.push((key, metadata_from_json(value)?));
            }
            cbor::text_map(
                entries
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.clone()))
                    .collect(),
            )
        }
    })
}
fn metadata_command(args: &Args) -> Result<()> {
    use sac::v1::metadata::{MAX_VALUE_BYTES, MetadataEditor};
    use sac::v1::{NativeReader, NativeStore, ObjectStore, cbor};
    let key = || {
        args.paths
            .get(1)
            .and_then(|s| s.to_str())
            .ok_or_else(|| failure("Usage", "metadata key must be UTF-8"))
    };
    if matches!(args.command.as_str(), "metadata-set" | "metadata-remove") {
        if args.paths[0] == "-" {
            return Err(failure(
                "Usage",
                "metadata edits require a named live archive",
            ));
        }
        // Read and validate input before opening the archive for mutation.
        let bytes = if args.command == "metadata-set" {
            let ceiling = (MAX_VALUE_BYTES as u64)
                .min(args.max_input)
                .min(args.max_memory / 4);
            let mut input: Box<dyn Read> = if args.paths[2] == "-" {
                Box::new(io::stdin().lock())
            } else {
                Box::new(File::open(&args.paths[2])?)
            };
            let mut bytes = Vec::new();
            input.by_ref().take(ceiling + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > ceiling {
                return Err(failure("LimitExceeded", "metadata input byte budget"));
            }
            if args.metadata_json {
                bytes = cbor::encode(&metadata_from_json(serde_json::from_slice(&bytes)?)?);
            }
            Some(bytes)
        } else {
            None
        };
        let mut store = NativeStore::open(Path::new(&args.paths[0]), true)?;
        if store.file_len() > args.max_input {
            return Err(failure("LimitExceeded", "archive input byte budget"));
        }
        store.set_decoded_cache_budget(8 << 20);
        store.set_temporary_disk_budget(args.max_temp)?;
        store.set_file_byte_limit(
            store
                .file_len()
                .checked_add(args.max_output)
                .ok_or_else(|| failure("LimitExceeded", "metadata append bound"))?,
        )?;
        let snapshot = store
            .reader()
            .snapshot()
            .ok_or_else(|| failure("MissingDependency", "no selected snapshot"))?;
        let commit = store.get(
            store
                .root()
                .ok_or_else(|| failure("MissingDependency", "no selected commit"))?
                .root,
        )?;
        let cbor::Value::Array(fields) = cbor::decode(&commit.bytes)? else {
            return Err(failure("Malformed", "commit body"));
        };
        if fields[1] != cbor::Value::Null {
            return Err(failure(
                "Unsupported",
                "metadata changes alter snapshot identity; an attested snapshot requires an application-managed transaction",
            ));
        }
        if fields[2] != cbor::Value::Null && !args.strip_local {
            return Err(failure(
                "Unsupported",
                "metadata update has a local attachment; explicitly select --strip-local",
            ));
        }
        let mut editor = MetadataEditor::open(&mut store, snapshot, limits(args))?;
        let changed = match bytes {
            Some(bytes) => editor.set_encoded(key()?, &bytes)?,
            None => editor.remove(key()?)?,
        };
        let next = editor.finish()?;
        if changed {
            store.publish(next)?;
        }
        let key = plain(key()?);
        return emit(
            args,
            &json!({"schema":"sac.metadata-update.v1","key":key,"changed":changed,"snapshot":next.hash.to_string()}),
            || match (changed, args.command.as_str()) {
                (true, "metadata-set") => format!("Set {key}"),
                (true, _) => format!("Removed {key}"),
                (false, "metadata-set") => format!("{key} already had this value"),
                (false, _) => format!("{key} was not there"),
            },
        );
    }
    let input = Input::open(&args.paths[0], args)?;
    let source = NativeReader::open_file(input.file.try_clone()?)?;
    source.set_decoded_cache_budget(8 << 20);
    let snapshot = source
        .reader()
        .snapshot()
        .ok_or_else(|| failure("MissingDependency", "no selected snapshot"))?;
    let mut policy = limits(args);
    if input._scratch.is_some() {
        policy.max_temp_bytes = policy
            .max_temp_bytes
            .saturating_sub(input.file.metadata()?.len());
    }
    metadata_read_store(args, &source, snapshot, policy)
}

fn metadata_read_store<S: sac::v1::ObjectStore + ?Sized>(
    args: &Args,
    source: &S,
    snapshot: sac::v1::ObjectRef,
    policy: sac::v1::resources::Limits,
) -> Result<()> {
    use sac::v1::cbor;
    use sac::v1::metadata::MetadataReader;
    let key = || {
        args.paths
            .get(1)
            .and_then(|s| s.to_str())
            .ok_or_else(|| failure("Usage", "metadata key must be UTF-8"))
    };
    let metadata = MetadataReader::open(source, snapshot, policy)?;
    if args.command == "metadata-list" {
        let text = Format::stdout(args.json).is_text();
        let mut count = 0;
        if let Some(metadata) = metadata {
            let mut out = LimitedWriter {
                inner: io::stdout().lock(),
                written: 0,
                limit: args.max_output,
            };
            metadata.visit_keys(&mut |key, length| {
                count += 1;
                if text {
                    writeln!(out, "{:>10}  {}", bytes(length), plain(key))?;
                    return Ok(());
                }
                serde_json::to_writer(
                    &mut out,
                    &json!({"key":key,"encoded_bytes":length.to_string()}),
                )
                .map_err(io::Error::from)?;
                out.write_all(b"\n")?;
                Ok(())
            })?;
        }
        if text {
            write_result(format!("{}\n", counted(count, "key")).as_bytes())?;
        }
        return Ok(());
    }
    let metadata =
        metadata.ok_or_else(|| failure("MissingDependency", "snapshot has no metadata profile"))?;
    if args.command == "metadata-export" {
        let report = metadata.export(Path::new(&args.paths[1]))?;
        return emit(
            args,
            &json!({"schema":"sac.metadata-export.v1","snapshot":snapshot.hash.to_string(),"entries":report.entries.to_string(),"destination":Path::new(&args.paths[1]).display().to_string()}),
            || {
                let count = counted(report.entries, "value");
                format!("Exported {count} to {}", shown(&args.paths[1]))
            },
        );
    }
    let bytes = metadata
        .get_encoded(key()?)?
        .ok_or_else(|| failure("MissingDependency", "metadata key not found"))?;
    let mut out = LimitedWriter {
        inner: io::stdout().lock(),
        written: 0,
        limit: args.max_output,
    };
    if args.metadata_json {
        serde_json::to_writer(&mut out, &metadata_json(&cbor::decode(&bytes)?))?;
        out.write_all(b"\n")?;
    } else {
        out.write_all(&bytes)?;
    }
    Ok(())
}

#[cfg(feature = "trust")]
const SECRET_PREFIX: &str = "sac-ed25519-secret:";

#[cfg(feature = "trust")]
fn load_signing_key(path: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let named = |problem: &str| failure("Io", format!("{}: {problem}", path.display()));
    let file = File::open(path).map_err(|error| in_file(path.as_os_str(), error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(failure(
                "Unsupported",
                format!(
                    "{}: other users can access this signing key; run chmod 600 on it",
                    path.display()
                ),
            ));
        }
    }
    let mut text = zeroize::Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut text)?;
    if text.len() > 4096 {
        return Err(named("signing key file is too large"));
    }
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    std::str::from_utf8(&text)
        .ok()
        .and_then(|text| {
            let mut lines = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'));
            let line = lines.next()?.strip_prefix(SECRET_PREFIX)?;
            hex::decode_to_slice(line, &mut *secret).ok()?;
            lines.next().is_none().then_some(())
        })
        .ok_or_else(|| {
            failure(
                "Usage",
                format!("{}: not a SAC signing key", path.display()),
            )
        })?;
    Ok(secret)
}

fn keygen_command(args: &Args) -> Result<()> {
    #[cfg(not(feature = "trust"))]
    {
        let _ = args;
        Err(failure(
            "Unsupported",
            "keygen requires building sac with --features trust",
        ))
    }
    #[cfg(feature = "trust")]
    {
        if args.paths[0] == "-" {
            return Err(failure(
                "Usage",
                "keygen requires a regular file path for the new secret key",
            ));
        }
        ensure_new_destination(&args.paths[0])?;
        let path = Path::new(&args.paths[0]);
        let secret = zeroize::Zeroizing::new(sac::v1::random_bytes::<32>()?);
        let public = format!(
            "ed25519:{}",
            hex::encode(sac::v1::attestation::public_key_ed25519(&secret))
        );
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                already_exists(&args.paths[0])
            } else {
                in_file(&args.paths[0], error)
            }
        })?;
        let encoded = zeroize::Zeroizing::new(hex::encode(*secret));
        writeln!(
            file,
            "# SAC signing key. Anyone who can read this file can sign as you.\n# Public key: {public}\n{SECRET_PREFIX}{}",
            encoded.as_str()
        )?;
        sac::v1::durable(&file)?;
        drop(file);
        sac::v1::native::sync_parent(path)?;
        emit(
            args,
            &json!({
                "schema": "sac.keygen-result.v1",
                "output": path.display().to_string(),
                "public_key": public,
            }),
            || {
                format!(
                    "Created {}. Keep it secret: whoever has it can sign as you.\n\nPublic key, to give to others:\n{public}",
                    shown(&args.paths[0])
                )
            },
        )
    }
}

#[cfg(feature = "trust")]
struct SignOverlay<'a, S> {
    base: &'a S,
    catalogue_ref: sac::v1::ObjectRef,
    catalogue: std::sync::Arc<sac::v1::CanonicalObject>,
    commit_ref: sac::v1::ObjectRef,
    commit: std::sync::Arc<sac::v1::CanonicalObject>,
}

#[cfg(feature = "trust")]
impl<S: sac::v1::ObjectStore> sac::v1::ObjectStore for SignOverlay<'_, S> {
    fn get(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<sac::v1::CanonicalObject> {
        if reference == self.commit_ref {
            return Ok((*self.commit).clone());
        }
        if reference == self.catalogue_ref {
            return Ok((*self.catalogue).clone());
        }
        self.base.get(reference)
    }
    fn get_shared(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<std::sync::Arc<sac::v1::CanonicalObject>> {
        if reference == self.commit_ref {
            return Ok(self.commit.clone());
        }
        if reference == self.catalogue_ref {
            return Ok(self.catalogue.clone());
        }
        self.base.get_shared(reference)
    }
    fn get_verified_shared(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<std::sync::Arc<sac::v1::CanonicalObject>> {
        if reference == self.commit_ref {
            return Ok(self.commit.clone());
        }
        if reference == self.catalogue_ref {
            return Ok(self.catalogue.clone());
        }
        self.base.get_verified_shared(reference)
    }
    fn visit_verified(
        &self,
        reference: sac::v1::ObjectRef,
        visitor: &mut dyn FnMut(sac::v1::ObjectView<'_>) -> sac::v1::Result<()>,
    ) -> sac::v1::Result<()> {
        if reference == self.commit_ref {
            return visitor(sac::v1::ObjectView::from(self.commit.as_ref()));
        }
        if reference == self.catalogue_ref {
            return visitor(sac::v1::ObjectView::from(self.catalogue.as_ref()));
        }
        self.base.visit_verified(reference, visitor)
    }
    fn visit_verified_encoded(
        &self,
        reference: sac::v1::ObjectRef,
        visitor: &mut dyn FnMut(sac::v1::VerifiedObjectView<'_>) -> sac::v1::Result<()>,
    ) -> sac::v1::Result<()> {
        if reference == self.commit_ref || reference == self.catalogue_ref {
            let object = self.get_verified_shared(reference)?;
            return sac::v1::ObjectStore::visit_verified_encoded(
                &SingleObjectStore(reference, object),
                reference,
                visitor,
            );
        }
        self.base.visit_verified_encoded(reference, visitor)
    }
    fn preserves_source_encoding(&self) -> bool {
        self.base.preserves_source_encoding()
    }
    fn verified_object(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<sac::v1::VerifiedObject> {
        if reference == self.commit_ref || reference == self.catalogue_ref {
            let object = self.get_verified_shared(reference)?;
            return sac::v1::ObjectStore::verified_object(
                &SingleObjectStore(reference, object),
                reference,
            );
        }
        self.base.verified_object(reference)
    }
    fn object_type(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<(u16, u16)> {
        if reference == self.commit_ref {
            return Ok((self.commit.kind, self.commit.version));
        }
        if reference == self.catalogue_ref {
            return Ok((self.catalogue.kind, self.catalogue.version));
        }
        self.base.object_type(reference)
    }
    fn cached_object_type(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<Option<(u16, u16)>> {
        if reference == self.commit_ref {
            return Ok(Some((self.commit.kind, self.commit.version)));
        }
        if reference == self.catalogue_ref {
            return Ok(Some((self.catalogue.kind, self.catalogue.version)));
        }
        self.base.cached_object_type(reference)
    }
    fn validate_reference(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<()> {
        if reference == self.commit_ref || reference == self.catalogue_ref {
            return Ok(());
        }
        self.base.validate_reference(reference)
    }
    fn physical_dependencies(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<Vec<sac::v1::ObjectRef>> {
        if reference == self.commit_ref {
            return Ok(self.commit.children.clone());
        }
        if reference == self.catalogue_ref {
            return Ok(Vec::new());
        }
        self.base.physical_dependencies(reference)
    }
    fn put(
        &mut self,
        _: u16,
        _: u16,
        _: &[u8],
        _: &[sac::v1::ObjectRef],
    ) -> sac::v1::Result<sac::v1::ObjectRef> {
        Err(sac::v1::Error::Unsupported(
            "sign overlay is read-only".into(),
        ))
    }
}

#[cfg(feature = "trust")]
struct SingleObjectStore(sac::v1::ObjectRef, std::sync::Arc<sac::v1::CanonicalObject>);

#[cfg(feature = "trust")]
impl sac::v1::ObjectStore for SingleObjectStore {
    fn get(&self, reference: sac::v1::ObjectRef) -> sac::v1::Result<sac::v1::CanonicalObject> {
        if reference == self.0 {
            Ok((*self.1).clone())
        } else {
            Err(sac::v1::Error::Missing)
        }
    }
    fn get_shared(
        &self,
        reference: sac::v1::ObjectRef,
    ) -> sac::v1::Result<std::sync::Arc<sac::v1::CanonicalObject>> {
        if reference == self.0 {
            Ok(self.1.clone())
        } else {
            Err(sac::v1::Error::Missing)
        }
    }
    fn put(
        &mut self,
        _: u16,
        _: u16,
        _: &[u8],
        _: &[sac::v1::ObjectRef],
    ) -> sac::v1::Result<sac::v1::ObjectRef> {
        Err(sac::v1::Error::Unsupported("read-only".into()))
    }
}

fn sign_command(
    args: &Args,
    source: &sac::v1::NativeReader,
    snapshot: sac::v1::ObjectRef,
    spool: u64,
    read_limits: sac::v1::resources::Limits,
) -> Result<()> {
    #[cfg(not(feature = "trust"))]
    {
        let _ = (args, source, snapshot, spool, read_limits);
        Err(failure(
            "Unsupported",
            "sign requires building sac with --features trust",
        ))
    }
    #[cfg(feature = "trust")]
    {
        use sac::v1::{CanonicalObject, ChunkAddress, ObjectRef, ObjectStore, cbor};
        let secrets: Vec<zeroize::Zeroizing<[u8; 32]>> = args
            .keys
            .iter()
            .map(|path| load_signing_key(path))
            .collect::<Result<_>>()?;
        let purpose = args.purpose.as_deref().unwrap_or("sac.archive.v1");
        validate(source, &read_limits, args)?;
        let commit_ref = source
            .root()
            .ok_or_else(|| failure("MissingDependency", "no selected commit"))?
            .root;
        verify_container_snapshot(source, commit_ref, snapshot, &read_limits)?;
        let commit_obj = source.get(commit_ref)?;
        let cbor::Value::Array(fields) = cbor::decode(&commit_obj.bytes)? else {
            return Err(failure("Malformed", "commit body is not an array"));
        };
        if fields.get(2) != Some(&cbor::Value::Null) && !args.strip_local {
            return Err(failure(
                "Unsupported",
                "commit has local authority; explicitly select --strip-local to sign a portable copy",
            ));
        }
        let mut entries: Vec<cbor::Value> = Vec::new();
        if let Some(cbor::Value::Uint(index)) = fields.get(1) {
            let reference = *commit_obj
                .children
                .get(
                    usize::try_from(*index)
                        .map_err(|_| failure("Malformed", "attestation index overflow"))?,
                )
                .ok_or_else(|| failure("Malformed", "attestation child out of bounds"))?;
            let existing = source.get(reference)?;
            let _ = sac::v1::attestation::assess_catalogue(&existing, snapshot.hash)?;
            let cbor::Value::Array(existing_entries) = cbor::decode(&existing.bytes)? else {
                return Err(failure(
                    "Malformed",
                    "attestation catalogue is not an array",
                ));
            };
            entries.extend(existing_entries);
        }
        let mut public_keys = Vec::with_capacity(secrets.len());
        for secret in &secrets {
            let cose = sac::v1::attestation::sign_ed25519(secret, purpose, snapshot.hash)?;
            let value = cbor::Value::Bytes(cose);
            if !entries.contains(&value) {
                entries.push(value);
            }
            public_keys.push(format!(
                "ed25519:{}",
                hex::encode(sac::v1::attestation::public_key_ed25519(secret))
            ));
        }
        let catalogue = CanonicalObject {
            kind: 9,
            version: 1,
            bytes: cbor::encode(&cbor::Value::Array(entries)),
            children: Vec::new(),
        };
        sac::v1::validate_core_object(&catalogue)?;
        let catalogue_ref = ObjectRef {
            hash: catalogue.hash(),
            address: ChunkAddress {
                offset: u64::MAX - 2,
                length: u32::try_from(catalogue.canonical_len()).unwrap_or(u32::MAX),
            },
        };
        let commit = CanonicalObject {
            kind: 1,
            version: 1,
            bytes: cbor::encode(&cbor::Value::Array(vec![
                cbor::Value::Uint(0),
                cbor::Value::Uint(1),
                cbor::Value::Null,
            ])),
            children: vec![snapshot, catalogue_ref],
        };
        sac::v1::validate_core_object(&commit)?;
        let commit_ref = ObjectRef {
            hash: commit.hash(),
            address: ChunkAddress {
                offset: u64::MAX - 1,
                length: u32::try_from(commit.canonical_len()).unwrap_or(u32::MAX),
            },
        };
        let overlay = SignOverlay {
            base: source,
            catalogue_ref,
            catalogue: std::sync::Arc::new(catalogue),
            commit_ref,
            commit: std::sync::Arc::new(commit),
        };
        let total_attestations = match cbor::decode(&overlay.catalogue.bytes)? {
            cbor::Value::Array(rows) => rows.len(),
            _ => 0,
        };
        write_archive(args, spool, |writer| {
            let options = sac::v1::SealingOptions {
                preserve_source_encoding: true,
                ..sac::v1::SealingOptions::default()
            };
            sac::v1::pack_commit_with_options(
                &overlay,
                commit_ref,
                writer,
                copy_limits(args),
                options,
            )?;
            source.clear_decoded_cache();
            Ok(())
        })?;
        if args.paths[1] == "-" {
            return Ok(());
        }
        let size = length(&args.paths[1])?;
        announce(
            args,
            &json!({
                "schema": "sac.sign-result.v1",
                "output": Path::new(&args.paths[1]).display().to_string(),
                "snapshot": snapshot.hash.to_string(),
                "purpose": purpose,
                "public_keys": public_keys,
                "attestations": total_attestations,
                "archive_bytes": size.to_string(),
            }),
            || {
                format!(
                    "Signed {} into {} ({})\n\n  Snapshot    {}\n  Purpose     {}\n  Signed by   {}",
                    shown(&args.paths[0]),
                    shown(&args.paths[1]),
                    bytes(size),
                    snapshot.hash,
                    plain(purpose),
                    public_keys.join(", "),
                )
            },
        )
    }
}
