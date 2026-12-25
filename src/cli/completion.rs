//! Tab completion. The scripts ask the program that they complete, so they never
//! know fewer commands or options than it does.
use super::help::{self, LIMITS};
use std::ffi::OsString;

/// The first argument with which a script asks for candidates. All words up to
/// and including the one at the cursor follow it.
pub const REQUEST: &str = "__complete";

const BASH: &str = r#"# Tab completion of PROGRAM for bash.
_PROGRAM() {
    local rows word
    # Bash 3.2 joins the words if this follows the change of IFS.
    rows=$(PROGRAM __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null | cut -f 1)
    COMPREPLY=()
    local IFS=$'\n'
    for word in $rows; do COMPREPLY+=("$word"); done
}
complete -o bashdefault -o default -F _PROGRAM PROGRAM
"#;

const ZSH: &str = r#"#compdef PROGRAM
# Tab completion of PROGRAM for zsh.
_PROGRAM() {
    local -a rows
    rows=("${(@f)$(PROGRAM __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
    rows=("${(@)${(@)rows:#}/$'\t'/:}")
    if (( $#rows )); then
        _describe -V PROGRAM rows
    else
        _files
    fi
}
if [[ $funcstack[1] == _PROGRAM ]]; then
    _PROGRAM "$@"
else
    compdef _PROGRAM PROGRAM
fi
"#;

const FISH: &str = r#"# Tab completion of PROGRAM for fish.
function __PROGRAM_complete
    set -l words (commandline -opc)
    set -l current (commandline -ct)
    PROGRAM __complete $words[2..] "$current" 2>/dev/null
end
complete -c PROGRAM -f -k -n '__PROGRAM_complete | string length -q' -a '(__PROGRAM_complete)'
"#;

/// The script that makes a shell complete the arguments of `program`, if this
/// is a shell that has one.
pub fn script(program: &str, shell: &str) -> Option<String> {
    let script = match shell {
        "bash" => BASH,
        "zsh" => ZSH,
        "fish" => FISH,
        _ => return None,
    };
    Some(script.replace("PROGRAM", program))
}

/// Candidates for the last word, one on each line. A tab separates a candidate
/// from its description. Without candidates, the shell completes file names.
pub(super) fn candidates(words: &[OsString]) -> String {
    let words: Vec<_> = words.iter().map(|word| word.to_string_lossy()).collect();
    let words: Vec<_> = words.iter().map(|word| &**word).collect();
    let Some((current, before)) = words.split_last() else {
        return String::new();
    };
    let before = before.strip_prefix(&["help"]).unwrap_or(before);
    let mut text = String::new();
    let mut add = |name: &str, about: &str| {
        if name.starts_with(current) {
            text += &format!("{name}\t{about}\n");
        }
    };
    match before {
        [] => {
            let mut previous = "";
            for command in help::all() {
                match command.name.split_once(' ') {
                    None => add(command.name, command.summary),
                    Some((group, _)) if group == previous => (),
                    Some((group, _)) => {
                        previous = group;
                        add(group, "Several commands");
                    }
                }
            }
            add("help", "Explain a command");
        }
        [group @ ("metadata" | "recovery")] => {
            for command in help::all() {
                if let Some((_, name)) = command.name.split_once(' ')
                    && command.name.starts_with(group)
                {
                    add(name, command.summary);
                }
            }
        }
        ["completions"] => SHELLS.iter().for_each(|shell| add(shell, "")),
        [first, rest @ ..] if current.starts_with('-') && !rest.contains(&"--") => {
            let both = format!("{first} {}", rest.first().unwrap_or(&""));
            if let Some(command) = help::find(&both).or_else(|| help::find(first)) {
                let lines = command.details.lines().chain(LIMITS.lines());
                for line in lines.map(str::trim).filter(|line| line.starts_with("--")) {
                    let (name, about) = line.split_once("  ").unwrap_or((line, ""));
                    let name = name.split(' ').next().unwrap_or(name);
                    add(name, about.trim());
                }
                add("--json", "Write results and errors as JSON");
                add("--help", "Explain this command");
            }
        }
        _ => (),
    }
    text
}

pub const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

#[cfg(test)]
mod tests {
    use super::*;

    fn names(words: &[&str]) -> Vec<String> {
        let words: Vec<_> = words.iter().map(OsString::from).collect();
        candidates(&words)
            .lines()
            .map(|line| line.split('\t').next().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn candidates_cover_commands_groups_and_options() {
        assert_eq!(names(&["ver"]), ["verify"]);
        assert_eq!(
            names(&["re"]),
            [
                "read",
                "reclaim",
                "recover",
                "recover-live",
                "recovery",
                "registry"
            ]
        );
        assert_eq!(names(&["metadata", "ex"]), ["export"]);
        assert_eq!(
            names(&["recovery", ""]),
            ["create", "embed", "inspect", "repair"]
        );
        assert_eq!(names(&["help", "pa"]), ["pack"]);
        assert_eq!(names(&["pack", "x", "--c"]), ["--chunk-size"]);
        assert_eq!(names(&["recovery", "create", "--b"]), ["--block-size"]);
        assert_eq!(names(&["verify", "--max-e"]), ["--max-entries"]);
        assert_eq!(names(&["completions", "f"]), ["fish"]);
        // The shell completes file names here.
        for words in [
            &["pack", ""][..],
            &["pack", "--", "--"],
            &["none", "--"],
            &["read", "a", "b"],
            &[],
        ] {
            assert!(names(words).is_empty(), "{words:?}");
        }
        // Every option of every help text is one word that starts the line.
        for command in help::all() {
            let words: Vec<_> = command.name.split(' ').chain(["--"]).collect();
            let found = names(&words);
            for word in command
                .details
                .split_whitespace()
                .filter(|word| word.starts_with("--"))
            {
                assert!(
                    found.iter().any(|name| name == word),
                    "{} {word}",
                    command.name
                );
            }
        }
    }
}
