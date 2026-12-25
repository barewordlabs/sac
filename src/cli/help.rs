//! The commands, their usage lines and their help.
use super::terminal::suggest;

pub(super) struct Command {
    /// As typed, such as `metadata get`.
    pub name: &'static str,
    pub usage: &'static [&'static str],
    pub summary: &'static str,
    /// Options and remarks. A leading line break keeps the first indentation.
    pub details: &'static str,
}

pub(super) const LIMITS: &str = "\
Limits (each takes an unsigned decimal integer):
  --max-input-bytes     64 GiB
  --max-output-bytes    64 GiB
  --max-temp-bytes      128 GiB
  --max-entries         1,000,000
  --max-seconds         3,600
  --max-memory-bytes    64 MiB
";

macro_rules! commands {
    ($($title:literal { $($name:literal [$($usage:literal)+] $summary:literal $details:literal)+ })+) => {
        pub(super) const GROUPS: &[(&str, &[Command])] = &[$(($title, &[$(Command {
            name: $name,
            usage: &[$($usage),+],
            summary: $summary,
            details: $details,
        }),+])),+];
    };
}

commands! {
    "Create and read archives" {
        "pack" ["<file-or-directory> <archive|->"] "Create an archive from a file or directory" "
  --live           Create an archive that later commands can edit
  --preserve       Record permission bits and modification times
  --chunk-size N   Bytes in one stored part of a file (default 262,144)"
        "list" ["<archive|URL|->"] "List the files in an archive" "
  --token-env NAME     Send the bearer token in this variable to the URL
  --http-statistics    Report HTTP requests and bytes on standard error"
        "read" ["<archive|URL|-> <path>"] "Write one file of an archive to standard output" "
  --offset N           Start at byte N (streams to EOF unless --length is set)
  --length N           Write this many bytes
  --token-env NAME     Send the bearer token in this variable to the URL
  --http-statistics    Report HTTP requests and bytes on standard error"
        "extract" ["<archive|-> <new-directory>"] "Restore the files, with links and permissions" "\
Use this for archives that you trust. Links can name paths outside the directory.

  --skip-damaged    Leave out what is damaged, list it, and exit with status 1"
        "unpack" ["<archive|-> <new-directory>"] "Extract safely, for archives that you do not trust" "\
Writes content/ and report.cbor. Names become portable, and links and permissions
are not applied.

  --skip-damaged    Leave out what is damaged, list it, and exit with status 1"
        "verify" ["<archive|URL|->"] "Check every byte of an archive" "
  --validate-profiles  Check the profiles that this program knows
  --trust-key KEY      Require a valid Ed25519 signature by ed25519:HEX. Repeat
  --purpose TEXT       Require this attestation purpose with --trust-key
  --token-env NAME     Send the bearer token in this variable to the URL
  --http-statistics    Report HTTP requests and bytes on standard error"
        "inspect" ["<archive|URL|->"] "Show the identity and profiles of an archive" "
  --validate-profiles    Check the profiles that this program knows
  --token-env NAME       Send the bearer token in this variable to the URL
  --http-statistics      Report HTTP requests and bytes on standard error"
    }
    "Change and compact archives" {
        "compact" ["<archive|-> <new-archive|->"] "Write a sealed copy without unused data" "
  --strip-local          Leave out data that belongs to this machine only
  --preserve-encoding    Keep the compressed form of each part"
        "compact-in-place" ["<live-archive>"] "Compact a live archive without a second copy" ""
        "reclaim" ["<live-archive>"] "Return unused space of a live archive to the disk" "
  --no-punch    Record the space for reuse, and leave the file as it is"
        "metadata list" ["<archive|URL|->"] "List metadata keys" "
  --token-env NAME     Send the bearer token in this variable to the URL
  --http-statistics    Report HTTP requests and bytes on standard error"
        "metadata get" ["<archive|URL|-> <key>"] "Write one metadata value" "
  --json               Write typed JSON instead of CBOR
  --token-env NAME     Send the bearer token in this variable to the URL
  --http-statistics    Report HTTP requests and bytes on standard error"
        "metadata set" ["<live-archive> <key> <value-file|->"] "Set one metadata value" "
  --json           Read typed JSON instead of CBOR
  --strip-local    Drop data that belongs to this machine only"
        "metadata remove" ["<live-archive> <key>"] "Remove one metadata value" "
  --strip-local    Drop data that belongs to this machine only"
        "metadata export" ["<archive|-> <new-directory>"] "Write all metadata values to files" ""
    }
    "Recover damaged archives" {
        "recover" ["<archive|-> <new-directory>"] "Extract what a damaged live archive last published" "
  --skip-damaged    Leave out what is damaged, list it, and exit with status 1"
        "recover-live" ["<archive> <new-live-archive>"] "Rebuild a live archive from its last publication" "
  --strip-local    Leave out data that belongs to this machine only"
        "salvage" ["<archive|-> <new-archive|->"] "Rebuild an archive whose structure is damaged" "
  --snapshot HEX    Accept only this snapshot ID"
        "recovery create" ["<archive> <new-records>"] "Write parity records beside an archive" "
  --redundancy-percent N    Size of the parity (default 10)
  --block-size N            Bytes in one block (default 16,384)"
        "recovery embed" ["<archive> <new-archive>"] "Write a copy that contains parity records" "
  --redundancy-percent N    Size of the parity (default 10)
  --block-size N            Bytes in one block (default 16,384)
  --strip-local             Leave out data that belongs to this machine only"
        "recovery inspect" ["<records-or-archive>"] "Show parity records" "
  --embedded    Read the records inside an archive"
        "recovery repair" ["<damaged-archive> <records> <new-archive>" "<damaged-archive> <new-archive> --embedded"] "Repair an archive with parity records" "
  --embedded    Use the records inside the archive"
    }
    "Share and protect" {
        "registry" ["<command>"] "Publish, find and fetch archives by name" ""
        "keygen" ["<new-key-file>"] "Create an Ed25519 key for signing archives" "\
Prints the public key. Keep the key file secret; it also works with sac registry.

  --output FILE    The new key file, instead of the argument"
        "sign" ["<archive|-> <new-archive|-> --key <key-file>"] "Sign an archive with an Ed25519 key" "
  --key FILE           Signing key file. Repeat to add multiple signatures
  --purpose TEXT       Attestation purpose (default sac.archive.v1)
  --strip-local        Leave out data that belongs to this machine only"
        "privacy-keygen" ["<new-key-file>"] "Create a key for encrypted archives" "\
Prints the public recipient. Keep the key file secret and do not lose it.

  --output FILE    The new key file, instead of the argument"
        "privacy-wrap" ["<archive> <new-archive> --recipient age1pq1..."] "Encrypt a sealed archive" "
  --recipient KEY    Who can open it. Repeat for more recipients"
        "privacy-open" ["<encrypted> <new-archive> --identity <key-file>"] "Decrypt an archive" "
  --identity FILE    Key file. Repeat to try more keys"
    }
    "Set up" {
        "completions" ["<bash|zsh|fish>"] "Print a script that completes arguments on Tab" "\
Add one of these lines to the configuration file of your shell:
  bash    eval \"$(sac completions bash)\"
  zsh     source <(sac completions zsh)      (after compinit)
  fish    sac completions fish | source"
    }
}

pub(super) fn all() -> impl Iterator<Item = &'static Command> {
    GROUPS.iter().flat_map(|(_, commands)| commands.iter())
}

pub(super) fn find(name: &str) -> Option<&'static Command> {
    all().find(|command| command.name == name)
}

/// Commands of a group such as `metadata`, or one command.
fn matching(words: &str) -> Vec<&'static Command> {
    match find(words) {
        Some(command) => vec![command],
        None => {
            let group = format!("{words} ");
            all().filter(|row| row.name.starts_with(&group)).collect()
        }
    }
}

pub(super) fn overview(program: &str) -> String {
    let mut text = format!(
        "SAC {} packs files into archives that can prove every byte.\n\nUsage: {program} <command> [options]\n",
        env!("CARGO_PKG_VERSION")
    );
    for (title, commands) in GROUPS {
        text += &format!("\n{title}\n");
        for command in *commands {
            text += &format!("  {:<18} {}\n", command.name, command.summary);
        }
    }
    text += &format!(
        "\n`{program} <command> --help` explains one command. `-` stands for standard input or\n\
output. Commands never replace an existing file.\n\n\
At a terminal, results are text. Otherwise they are JSON. --json selects JSON.\n"
    );
    text
}

/// Help for one command or a group of commands, if the words name any.
pub(super) fn topic(program: &str, words: &str) -> Option<String> {
    let commands = matching(words);
    let [command] = commands[..] else {
        if commands.is_empty() {
            return None;
        }
        let mut text = format!("Usage: {program} {words} <command>\n\n");
        for command in commands {
            text += &format!("  {:<18} {}\n", command.name, command.summary);
        }
        return Some(text);
    };
    let mut text = format!("{}.\n\n", command.summary);
    text += &usage(program, command);
    if !command.details.is_empty() {
        text += &format!("\n{}\n", command.details.trim_start_matches('\n'));
    }
    if !matches!(command.name, "metadata get" | "metadata set") {
        text += "\n  --json    Write results and errors as JSON\n";
    }
    Some(format!("{text}\n{LIMITS}"))
}

pub(super) fn usage(program: &str, command: &Command) -> String {
    let mut text = String::new();
    for (index, line) in command.usage.iter().enumerate() {
        let label = if index == 0 { "Usage:" } else { "      " };
        let line = format!("{} {line}", command.name);
        text += &format!("{label} {program} {} [options]\n", line.trim_end());
    }
    text
}

/// What the user may have meant by an unknown command.
pub(super) fn similar(input: &str) -> Option<&'static str> {
    suggest(input, all().map(|command| command.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_fits_a_terminal_and_covers_every_command() {
        let overview = overview("sac");
        for command in all() {
            assert!(overview.contains(command.name), "{}", command.name);
            let topic = topic("sac", command.name).unwrap();
            assert!(topic.contains(&format!("Usage: sac {}", command.name)));
            assert!(!topic.contains("\n--"), "{topic}");
            for line in topic.lines().chain(overview.lines()) {
                assert!(line.chars().count() <= 88, "{line}");
            }
        }
        assert!(
            topic("sac", "metadata")
                .unwrap()
                .contains("metadata export")
        );
        assert!(topic("sac", "nothing").is_none());
        assert!(
            topic("splice index", "pack")
                .unwrap()
                .contains("Usage: splice index pack")
        );
    }
}
