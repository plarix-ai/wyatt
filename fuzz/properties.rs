//! What must hold for any input. The fuzz targets and
//! `crates/wyatt/tests/properties.rs` both check these.

use wyatt_core::Policy;
use wyatt_core::dlp::{Dlp, Findings};

/// Fake secrets, one per kind of detector that is all but never wrong, plus a
/// password that only an assignment gives away.
pub const PLANTED: &[(&str, &str)] = &[
    ("", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    ("", "AKIAIOSFODNN7EXAMPLE"),
    ("", "sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKE"),
    ("", "-----BEGIN PRIVATE KEY-----\nRkFLRUZBS0VGQUtF\n-----END PRIVATE KEY-----"),
    ("password=", "FAKEhunter2FAKE"),
];

/// The parser answers any text with a policy or with at least one error.
pub fn policy(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Err(e) = Policy::from_yaml(&text) {
        assert!(!e.0.is_empty(), "rejected without a reason");
    }
}

/// The redactor only ever takes text away.
fn only_removes(input: &str, output: &str) {
    let mut rest = input;
    let mut kept = output;
    while !kept.is_empty() {
        let (before, after) = match kept.find("[REDACTED:") {
            Some(i) => (&kept[..i], kept[i..].split_once(']').map_or("", |(_, a)| a)),
            None => (kept, ""),
        };
        match rest.find(before) {
            Some(i) => rest = &rest[i + before.len()..],
            None => panic!("the output holds text the input did not: {before:?}"),
        }
        kept = after;
    }
}

/// Redacting never panics, never adds text, and takes out a planted secret
/// wherever it stands between hostile lines.
pub fn redactor(data: &[u8]) {
    let dlp = Dlp::new(None, &[]).expect("built-in detectors");
    let text = String::from_utf8_lossy(data);
    let mut found = Findings::new();
    only_removes(&text, &dlp.redact_str(&text, &mut found));

    let (pick, at) = match data {
        [p, a, ..] => (*p as usize, *a as usize),
        _ => (0, 0),
    };
    let (key, secret) = PLANTED[pick % PLANTED.len()];
    let mut at = at * text.len() / 256;
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let input = format!("{}\n{key}{secret}\n{}", &text[..at], &text[at..]);
    let out = dlp.redact_str(&input, &mut found);
    assert!(!out.contains(secret), "{secret} survived");
}

/// A table and a text, split at the first zero byte: masked text comes back
/// exactly, whatever is in it.
pub fn labels(data: &[u8]) {
    use wyatt_core::labels::{Cells, Form, Masker, Seen, Vault, as_is};

    let input = String::from_utf8_lossy(data);
    let (table, text) = input.split_once('\0').unwrap_or((&input, &input));
    let mut cells = Cells::default();
    cells.read("t.csv", table);
    let masker = Masker::new(&cells, &Vault::default());
    for form in [Form::Table, Form::Text] {
        let mut vault = Vault::default();
        let out = masker.mask_output(&mut vault, text, form, &Seen::default());
        assert_eq!(vault.reveal(&out, as_is), text, "{out:?}");
    }
}
