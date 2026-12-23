//! The fuzz properties on a few thousand seeded inputs, so they run on stable.

#[path = "../../../fuzz/properties.rs"]
mod properties;

use std::time::{Duration, Instant};

use wyatt_core::dlp::{Dlp, Findings};

/// Pieces that the parser and the detectors care about.
const PIECES: &[&str] = &[
    "version: 1\n",
    "rules:\n",
    "  - id: a\n",
    "    effect: deny\n",
    "    tools: [\"*\"]\n",
    "    when: ",
    "args.path == \"/etc\"",
    "&&",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "*a",
    "&a ",
    "<<: ",
    "? ",
    "- ",
    ": ",
    "\"",
    "'",
    "\n",
    " ",
    "\t",
    "\0",
    "\\",
    "é",
    "\u{202e}",
    "\u{2028}",
    "🔑",
    "9999999999999999999",
    "-----BEGIN ",
    "PRIVATE KEY-----",
    "-----END ",
    "ghp_",
    "AKIA",
    "sk-ant-",
    "sk-proj-",
    "eyJ",
    "xoxb-",
    "password",
    "secret_",
    "_TOKEN",
    "=",
    "://",
    "@",
    "bearer ",
    "4111111111111111",
    "AAAAAAAAAAAAAAAAAAAA",
    "[REDACTED:",
    "os.environ",
    ";",
    ",",
];

struct Rng(u64);

impl Rng {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }

    fn input(&mut self) -> Vec<u8> {
        let mut out = vec![self.next(256) as u8, self.next(256) as u8];
        for _ in 0..self.next(60) {
            match self.next(10) {
                0 => out.push(self.next(256) as u8),
                _ => out.extend_from_slice(PIECES[self.next(PIECES.len())].as_bytes()),
            }
        }
        out
    }
}

#[test]
fn the_policy_parser_holds_on_seeded_input() {
    let mut rng = Rng(0x5eed);
    for _ in 0..4000 {
        properties::policy(&rng.input());
    }
}

#[test]
fn the_redactor_holds_on_seeded_input() {
    let mut rng = Rng(0xfeed);
    for _ in 0..600 {
        properties::redactor(&rng.input());
    }
}

/// A hook that runs past its timeout does not block the call, so hostile
/// output must not make redaction slow: four times the text may cost about
/// four times as long, never sixteen.
fn redacts_in_linear_time(units: &[&str]) {
    let dlp = Dlp::new(None, &[]).unwrap();
    let time = |unit: &str, len: usize| {
        let text = unit.repeat(len / unit.len());
        let start = Instant::now();
        dlp.redact_str(&text, &mut Findings::new());
        start.elapsed()
    };
    for unit in units {
        let (small, big) = (time(unit, 16 * 1024), time(unit, 64 * 1024));
        assert!(big < small * 9 + Duration::from_millis(100), "{unit:?}: {small:?} then {big:?}");
    }
}

#[test]
fn redaction_takes_linear_time() {
    redacts_in_linear_time(&[
        "-----BEGIN PRIVATE KEY-----\n",
        "eyJaaaaaaaa.eyJaaaaaaaa",
        "a://b:",
        "password = a ",
        "1 ",
        "secret_",
    ]);
}

#[test]
fn redaction_of_cut_off_keys_takes_linear_time() {
    redacts_in_linear_time(&["-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAA\n"]);
}

#[test]
fn labels_come_back_on_seeded_inputs() {
    for input in
        ["id,name\n1,Ada Lovelace\n\0Ada Lovelace [[NAME_1]] ADA", "[[\0]] [[X_99999999999999]] é\u{301}", "", "\0"]
    {
        properties::labels(input.as_bytes());
    }
}
