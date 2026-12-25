//! Presentation shared by the `sac` and `sac-registry` commands.
//!
//! A person at a terminal gets text. A program that captures stdout gets
//! documented JSON, and `--json` selects JSON at a terminal too. Captured errors
//! are `sac.cli-error.v1` JSON for every `sac` command, `sac registry` included.
//! Only the `sac-registry` executable itself keeps them as text without `--json`,
//! because programs that run it show its messages to people. `sac` tells it which
//! of the two it is; no setting of the user changes the format.
use std::{
    io::{IsTerminal, Write},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Text,
    Json,
}

impl Format {
    fn choose(json: bool, terminal: bool) -> Self {
        if terminal && !json {
            Self::Text
        } else {
            Self::Json
        }
    }

    pub fn stdout(json: bool) -> Self {
        Self::choose(json, std::io::stdout().is_terminal())
    }

    pub fn stderr(json: bool) -> Self {
        Self::choose(json, std::io::stderr().is_terminal())
    }

    pub fn is_text(self) -> bool {
        self == Self::Text
    }
}

/// `1.2 GB`, in decimal units.
pub fn bytes(count: u64) -> String {
    let mut value = count as f64;
    for unit in ["bytes", "KB", "MB", "GB", "TB"] {
        // Rounding must not print 1000 of a unit.
        if value < 999.5 || unit == "TB" {
            return match unit {
                "bytes" if count == 1 => "1 byte".into(),
                "bytes" => format!("{count} bytes"),
                _ if value < 9.95 => format!("{value:.1} {unit}"),
                _ => format!("{value:.0} {unit}"),
            };
        }
        value /= 1000.0;
    }
    unreachable!("the last unit returns")
}

/// `1,234,567`.
pub fn number(count: u64) -> String {
    let digits = count.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// `1 file` or `2,000 files`.
pub fn counted(count: u64, singular: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{} {singular}{plural}", number(count))
}

/// Remove control characters, so that a name from an archive or a registry
/// cannot move the cursor, change colors or forge lines.
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Whether an error only says that the reader of the output, such as `head`,
/// has all that it wanted.
pub fn output_was_closed(error: &(dyn std::error::Error + 'static)) -> bool {
    let io = match error.downcast_ref() {
        Some(crate::v1::Error::Io(error)) => Some(error),
        _ => error.downcast_ref::<std::io::Error>(),
    };
    io.is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe)
}

/// The known word that `input` most likely misspells.
pub fn suggest<'a>(input: &str, known: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    known
        .into_iter()
        .map(|word| (distance(input, word), word))
        .filter(|(distance, word)| *distance <= (word.len() / 3).clamp(1, 3))
        .min()
        .map(|(_, word)| word)
}

/// Edits between two words. Exchanging neighbors counts as one.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![(0..=b.len()).collect::<Vec<_>>()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let mut best = (rows[i - 1][j] + 1)
                .min(row[j - 1] + 1)
                .min(rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]));
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(rows[i - 2][j - 2] + 1);
            }
            row.push(best);
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

#[derive(Default)]
struct State {
    /// What is happening, when it started, and its total number of bytes.
    step: Mutex<Option<(String, Instant, Option<u64>)>>,
    done: AtomicU64,
    stop: AtomicBool,
}

impl State {
    fn step(&self) -> MutexGuard<'_, Option<(String, Instant, Option<u64>)>> {
        self.step
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn line(&self) -> Option<String> {
        let step = self.step();
        let (label, started, total) = step.as_ref()?;
        let elapsed = started.elapsed();
        // Short work needs no progress, and a flash of it is distracting.
        if elapsed < Duration::from_millis(500) {
            return None;
        }
        let done = self.done.load(Relaxed);
        let seconds = elapsed.as_secs_f64();
        let speed = || format!("{}/s", bytes((done as f64 / seconds) as u64));
        Some(match total {
            Some(total) if *total > 0 => {
                let percent = (done.min(*total) as u128 * 100 / u128::from(*total)) as u64;
                let total = bytes(*total);
                format!("{label} {percent}% of {total}, {}", speed())
            }
            _ if done > 0 => format!("{label} {}, {}", bytes(done), speed()),
            _ if elapsed.as_secs() == 0 => format!("{label}..."),
            _ => format!("{label}, {} s", elapsed.as_secs()),
        })
    }
}

/// One line on standard error that shows what a long command is doing. It
/// appears only at a terminal, and disappears when the work ends.
#[derive(Default)]
pub struct Progress {
    state: Arc<State>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Progress {
    pub fn new(json: bool) -> Self {
        let dumb = std::env::var_os("TERM").is_some_and(|term| term == "dumb");
        let visible = std::io::stderr().is_terminal() && !dumb && Format::stderr(json).is_text();
        let state = Arc::new(State::default());
        let thread = visible.then(|| {
            let state = state.clone();
            std::thread::spawn(move || {
                let mut shown = false;
                while !state.stop.load(Relaxed) {
                    std::thread::park_timeout(Duration::from_millis(100));
                    let line = state.line();
                    if line.is_some() || shown {
                        shown = line.is_some();
                        let mut stderr = std::io::stderr().lock();
                        let _ = write!(stderr, "\r\x1b[2K{}", line.unwrap_or_default());
                        let _ = stderr.flush();
                    }
                }
                if shown {
                    let _ = write!(std::io::stderr().lock(), "\r\x1b[2K");
                }
            })
        });
        Self {
            state,
            thread: Mutex::new(thread),
        }
    }

    /// Begin a step, with its total number of bytes if that is known.
    pub fn start(&self, label: &str, total: Option<u64>) {
        let mut step = self.state.step();
        self.state.done.store(0, Relaxed);
        *step = Some((label.into(), Instant::now(), total));
    }

    pub fn advance(&self, bytes: u64) {
        self.state.done.fetch_add(bytes, Relaxed);
    }

    /// Write a complete line to standard error, above the progress line.
    pub fn message(&self, text: &str) {
        let thread = self.thread();
        let clear = if thread.is_some() { "\r\x1b[2K" } else { "" };
        let _ = writeln!(std::io::stderr().lock(), "{clear}{text}");
    }

    fn thread(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Remove the line. Call this before writing any other output.
    pub fn finish(&self) {
        self.state.stop.store(true, Relaxed);
        let thread = self.thread().take();
        if let Some(thread) = thread {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_read_naturally() {
        for (count, text) in [
            (0, "0 bytes"),
            (1, "1 byte"),
            (999, "999 bytes"),
            (1000, "1.0 KB"),
            (9_949, "9.9 KB"),
            (9_960, "10 KB"),
            (999_499, "999 KB"),
            (999_500, "1.0 MB"),
            (508_875_928, "509 MB"),
            (8 << 30, "8.6 GB"),
            (u64::MAX, "18446744 TB"),
        ] {
            assert_eq!(bytes(count), text);
        }
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1_234_567), "1,234,567");
        assert_eq!(counted(1, "file"), "1 file");
        assert_eq!(counted(2000, "file"), "2,000 files");
    }

    #[test]
    fn suggestions_need_a_close_word() {
        let known = ["verify", "list", "unpack", "pack", "privacy-wrap"];
        for (input, expected) in [
            ("verfy", Some("verify")),
            ("vreify", Some("verify")),
            ("lsit", Some("list")),
            ("pakc", Some("pack")),
            ("privacywrap", Some("privacy-wrap")),
            ("delete", None),
            ("x", None),
        ] {
            assert_eq!(suggest(input, known), expected, "{input}");
        }
    }

    #[test]
    fn names_cannot_control_the_terminal() {
        assert_eq!(
            plain("a\x1b[2Jb\nc\u{9b}d é"),
            "a\u{fffd}[2Jb\u{fffd}c\u{fffd}d é"
        );
    }

    #[test]
    fn progress_describes_known_and_unknown_totals() {
        let progress = Progress::default();
        assert_eq!(progress.state.line(), None);
        let begin = |total| {
            progress.start("Sending", total);
            assert_eq!(progress.state.line(), None, "too early to show");
            progress.state.step().as_mut().unwrap().1 -= Duration::from_secs(2);
        };
        begin(None);
        assert_eq!(progress.state.line().unwrap(), "Sending, 2 s");
        progress.advance(3_000_000);
        let line = progress.state.line().unwrap();
        assert!(line.starts_with("Sending 3.0 MB, 1."), "{line}");
        begin(Some(4_000_000));
        progress.advance(1_000_000);
        let line = progress.state.line().unwrap();
        assert!(line.starts_with("Sending 25% of 4.0 MB, "), "{line}");
        progress.advance(9_000_000);
        assert!(progress.state.line().unwrap().contains("100%"));
        begin(Some(0));
        assert_eq!(progress.state.line().unwrap(), "Sending, 2 s");
    }
}
