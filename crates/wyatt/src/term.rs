//! Terminal colour, only when writing to a terminal and NO_COLOR is unset.

use std::io::IsTerminal;
use std::sync::OnceLock;

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
            && std::env::var("TERM").map_or(true, |t| t != "dumb")
    })
}

fn paint(code: &str, s: &str) -> String {
    if enabled() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

/// Colours a verdict word the same way everywhere.
pub fn verdict(v: &str) -> String {
    match v {
        "allow" | "approved" | "ok" => green(v),
        "deny" | "denied" | "error" | "refused" | "timeout" | "stopped" | "frozen" => red(v),
        "approve" => yellow(v),
        _ => v.to_string(),
    }
}

/// Text from a file can hold escape codes that would drive the terminal, so
/// every control character but newline and tab is shown as a mark.
pub fn printable(s: &str) -> String {
    let mark = |c: char| if c.is_control() && c != '\n' && c != '\t' { '\u{fffd}' } else { c };
    s.replace("\r\n", "\n").chars().map(mark).collect()
}

/// Pads to `w` columns, counting characters, not bytes.
pub fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w { s.to_string() } else { format!("{s}{}", " ".repeat(w - n)) }
}

pub fn ago(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m{}s", secs / 60, secs % 60),
        3600..86_400 => format!("{}h{}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d{}h", secs / 86_400, secs % 86_400 / 3600),
    }
}
