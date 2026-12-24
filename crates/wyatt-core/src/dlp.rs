//! Secret detection and redaction for tool output and audit records.
//!
//! Detectors target formats with a fixed shape (provider key prefixes, PEM
//! blocks, JWTs, card numbers that pass Luhn) plus `key = value` assignments
//! whose key names a secret. Where a detector has a capture group, only the
//! group is replaced, so `password: hunter2` becomes `password: [REDACTED:...]`
//! and the model still sees which field was there.
//!
//! Values the caller already knows are secret (from an env file) are matched
//! exactly, also base64, hex, URL-encoded and reversed. See `with_values`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use regex::Regex;
use serde_json::Value;

use crate::error::PolicyError;

#[derive(Debug, Clone)]
struct Detector {
    name: String,
    re: Regex,
    group: usize,
    luhn: bool,
    key: Option<PrivateKey>,
}

/// The END line and the body of a key that lost it. One pattern for the whole
/// key would search to the end of the text for every BEGIN line.
#[derive(Debug, Clone)]
struct PrivateKey {
    end: Regex,
    cut_off: Regex,
}

impl PrivateKey {
    fn new() -> PrivateKey {
        let re = |r| Regex::new(r).expect("private key regex");
        PrivateKey {
            end: re(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            cut_off: re(r"\A(?:\s|\\n|[A-Za-z-]+:[^\n]*\n)*[A-Za-z0-9+/=]{16,}[A-Za-z0-9+/=\s\\]*"),
        }
    }

    /// The keys that start at the BEGIN lines `begin` finds, in one pass.
    fn spans(&self, begin: &Regex, text: &str) -> Vec<(usize, usize)> {
        let begins: Vec<_> = begin.find_iter(text).collect();
        let mut ends = self.end.find_iter(text).peekable();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (i, b) in begins.iter().enumerate() {
            if spans.last().is_some_and(|s| b.start() < s.1) {
                continue;
            }
            while ends.next_if(|e| e.start() < b.end()).is_some() {}
            if let Some(e) = ends.peek() {
                spans.push((b.start(), e.end()));
                continue;
            }
            // Cut off: the body stops before the next BEGIN line at the latest.
            let next = begins.get(i + 1).map_or(text.len(), |n| n.start());
            if let Some(m) = self.cut_off.find(&text[b.end()..next]) {
                spans.push((b.start(), b.end() + m.end()));
            }
        }
        spans
    }
}

impl Detector {
    /// The byte ranges to replace, in order and apart.
    fn spans(&self, text: &str) -> Vec<(usize, usize)> {
        if let Some(key) = &self.key {
            return key.spans(&self.re, text);
        }
        self.re
            .captures_iter(text)
            .filter_map(|caps| caps.get(self.group))
            .filter(|m| !(self.luhn && !luhn(m.as_str())))
            .filter(|m| !(self.name == "secret_assignment" && is_code(m.as_str())))
            .map(|m| (m.start(), m.end()))
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Dlp {
    detectors: Vec<Detector>,
    /// Longest first, so a whole encoding goes before a part of it.
    values: Vec<Known>,
    /// Texts that no detector may take for a secret.
    safe: Vec<String>,
}

/// One written form of a secret value.
#[derive(Debug, Clone)]
struct Known {
    text: String,
    /// High-confidence detectors the value itself matches, so that a provider
    /// token keeps its name when it is also a known value.
    also: Vec<String>,
}

const ENV_VALUE: &str = "env_value";
/// Shorter values are too often ordinary text.
const MIN_VALUE: usize = 6;

/// True for detectors that are all but never wrong: fixed-format provider
/// tokens and private keys.
pub fn is_high_confidence(name: &str) -> bool {
    matches!(
        name,
        "private_key"
            | "aws_access_key"
            | "github_token"
            | "gitlab_token"
            | "slack_token"
            | "anthropic_key"
            | "openai_key"
            | "stripe_key"
            | "google_api_key"
    )
}

pub type Findings = BTreeMap<String, usize>;

const BUILTIN: &[(&str, &str, usize)] = &[
    // Only the BEGIN line; `PrivateKey` finds where the key stops.
    ("private_key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", 0),
    ("aws_access_key", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", 0),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b", 0),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20,}\b", 0),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", 0),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", 0),
    (
        "openai_key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|\bsk-proj-[A-Za-z0-9_-]{40,}",
        0,
    ),
    ("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b", 0),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", 0),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", 0),
    // A password may hold `/` only if what precedes it is not a port number.
    (
        "connection_string",
        r#"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']*:([^\s/"']+|[^\s/"']*[^\s/"'0-9][^\s/"']*/[^\s"']+)@"#,
        1,
    ),
    ("bearer_token", r"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/=-]{20,})", 1),
    // A password of several words, alone on its line.
    (
        "secret_assignment",
        r#"(?im)^[ \t-]*(?:export[ \t]+)?[a-z0-9_.-]*(?:passwords?|passwd|passphrase)[ \t]*[:=][ \t]*([^\s"'=(){}\[\]<>$]+(?:[ \t]+[^\s"'=(){}\[\]<>$]+)+)[ \t\r]*$"#,
        1,
    ),
    (
        "secret_assignment",
        r#"(?i)(?:(?:\b|_)(?:passwords?|passwd|passphrase|secret(?:[_-][a-z0-9_-]*)?|api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)|_pwd|(?-i:_TOKEN))\b["']?\s*[:=]\s*("[^"\n]{3,}"|'[^'\n]{3,}'|[^\s"',;](?:;?[^\s"',;]){2,})"#,
        1,
    ),
    ("card_number", r"\b(?:\d[ -]?){12,18}\d\b", 0),
];

pub fn builtin_names() -> Vec<&'static str> {
    BUILTIN.iter().map(|(n, _, _)| *n).collect()
}

impl Dlp {
    /// `names: None` enables every built-in detector.
    pub fn new(names: Option<&[String]>, custom: &[(String, String)]) -> Result<Dlp, PolicyError> {
        let mut detectors = Vec::new();
        let wanted = |n: &str| names.is_none_or(|ns| ns.iter().any(|x| x == n));
        if let Some(ns) = names {
            for n in ns {
                if !BUILTIN.iter().any(|(b, _, _)| b == n) {
                    return Err(PolicyError {
                        at: "redact.detectors".into(),
                        msg: format!("unknown detector `{n}`; built-in: {}", builtin_names().join(", ")),
                    });
                }
            }
        }
        for (name, re, group) in BUILTIN {
            if wanted(name) {
                detectors.push(Detector {
                    name: name.to_string(),
                    re: Regex::new(re).expect("built-in detector regex"),
                    group: *group,
                    luhn: *name == "card_number",
                    key: (*name == "private_key").then(PrivateKey::new),
                });
            }
        }
        for (i, (name, re)) in custom.iter().enumerate() {
            let re = Regex::new(re)
                .map_err(|e| PolicyError { at: format!("redact.patterns[{i}]"), msg: format!("bad regex: {e}") })?;
            let group = usize::from(re.captures_len() > 1);
            detectors.push(Detector { name: name.clone(), re, group, luhn: false, key: None });
        }
        Ok(Dlp { detectors, values: Vec::new(), safe: Vec::new() })
    }

    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }

    /// Also redacts these exact values, as `env_value`.
    pub fn with_values(mut self, values: Vec<String>) -> Dlp {
        for v in values.iter().filter(|v| v.chars().count() >= MIN_VALUE) {
            let mut hits = Findings::new();
            self.redact_str(v, &mut hits);
            let also: Vec<String> = hits.into_keys().filter(|n| is_high_confidence(n)).collect();
            self.values.extend(forms(v).into_iter().map(|text| Known { text, also: also.clone() }));
        }
        self.values.sort_by(|a, b| b.text.len().cmp(&a.text.len()).then_with(|| a.text.cmp(&b.text)));
        self.values.dedup_by(|a, b| a.text == b.text);
        self
    }

    /// Leaves these texts alone: made-up values that look like real ones.
    pub fn with_safe(mut self, texts: Vec<String>) -> Dlp {
        self.safe = texts;
        self
    }

    /// Whether this is one of the safe texts, a piece of one, or one in quotes.
    fn is_safe(&self, hit: &str) -> bool {
        let around = |t: &String| hit.contains(t.as_str()) && hit.len() <= t.len() + 2;
        self.safe.iter().any(|t| (hit.len() >= 8 && t.contains(hit)) || around(t))
    }

    pub fn redact_str<'a>(&self, input: &'a str, found: &mut Findings) -> Cow<'a, str> {
        let mut text = Cow::Borrowed(input);
        // Before the detectors: one of them could cut a known value in half.
        for k in &self.values {
            let hits = text.matches(k.text.as_str()).count();
            if hits > 0 {
                text = Cow::Owned(text.replace(k.text.as_str(), "[REDACTED:env_value]"));
                for name in std::iter::once(ENV_VALUE).chain(k.also.iter().map(String::as_str)) {
                    *found.entry(name.to_string()).or_default() += hits;
                }
            }
        }
        for d in &self.detectors {
            let mut spans = d.spans(&text);
            spans.retain(|(start, end)| !self.is_safe(&text[*start..*end]));
            if spans.is_empty() {
                continue;
            }
            let mut out = String::new();
            let mut last = 0;
            for (start, end) in &spans {
                out.push_str(&text[last..*start]);
                out.push_str("[REDACTED:");
                out.push_str(&d.name);
                out.push(']');
                last = *end;
            }
            out.push_str(&text[last..]);
            *found.entry(d.name.clone()).or_default() += spans.len();
            text = Cow::Owned(out);
        }
        text
    }

    /// Redacts every string inside a JSON value, keys included.
    pub fn redact_value(&self, v: &mut Value, found: &mut Findings) {
        match v {
            Value::String(s) => {
                if let Cow::Owned(r) = self.redact_str(s, found) {
                    *s = r;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|i| self.redact_value(i, found)),
            Value::Object(map) => {
                let old = std::mem::take(map);
                for (k, mut val) in old {
                    self.redact_value(&mut val, found);
                    map.insert(self.redact_str(&k, found).into_owned(), val);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn base64(data: &[u8], last_two: &[u8; 2]) -> String {
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            let six = (n >> (18 - 6 * i)) as usize & 63;
            out.push(char::from(if six < 62 { abc[six] } else { last_two[six - 62] }));
        }
    }
    out
}

fn percent(v: &str, space: &str, upper: bool) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            b' ' => space.to_string(),
            b if upper => format!("%{b:02X}"),
            b => format!("%{b:02x}"),
        })
        .collect()
}

/// Every form of a value that is searched for.
fn forms(v: &str) -> Vec<String> {
    let mut out = vec![v.to_string(), v.chars().rev().collect(), hex::encode(v), hex::encode_upper(v)];
    for (space, upper) in [("%20", true), ("%20", false), ("+", true), ("+", false)] {
        out.push(percent(v, space, upper));
    }
    for abc in [b"+/", b"-_"] {
        let whole = base64(v.as_bytes(), abc);
        let pad = "=".repeat((4 - whole.len() % 4) % 4);
        out.push(whole + &pad);
        // Inside a longer encoding the value starts at any of three offsets.
        // Keep the characters that depend on the value alone.
        for offset in 0..3 {
            let data = [&[0u8; 2][..offset], v.as_bytes()].concat();
            let (from, to) = ((offset * 8).div_ceil(6), data.len() * 8 / 6);
            out.push(base64(&data, abc)[from..to].to_string());
        }
    }
    out
}

/// `os.environ["X"]` and `read_password()` name a secret, they are not one.
fn is_code(v: &str) -> bool {
    let rest = v.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    rest.len() < v.len() && rest.starts_with(['(', '['])
}

fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|d| *d == digits[0]) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Dlp {
        Dlp::new(None, &[]).unwrap()
    }

    fn red(s: &str) -> (String, Findings) {
        let mut f = Findings::new();
        let out = all().redact_str(s, &mut f).into_owned();
        (out, f)
    }

    #[test]
    fn redacts_known_formats() {
        let (out, f) = red("key AKIAIOSFODNN7EXAMPLE and ghp_abcdefghijklmnopqrstuvwxyz0123456789");
        assert_eq!(out, "key [REDACTED:aws_access_key] and [REDACTED:github_token]");
        assert_eq!(f.len(), 2);
        let (out, _) = red("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\nok");
        assert_eq!(out, "[REDACTED:private_key]\nok");
    }

    #[test]
    fn keeps_field_names() {
        let (out, _) = red("DB_PASSWORD=hunter22\npassword: \"s3cr3t value\"");
        assert_eq!(out, "DB_PASSWORD=[REDACTED:secret_assignment]\npassword: [REDACTED:secret_assignment]");
        let (out, _) =
            red("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG\naws_secret_access_key = abc123\nsecretary: Bob");
        assert_eq!(
            out,
            "AWS_SECRET_ACCESS_KEY=[REDACTED:secret_assignment]\naws_secret_access_key = [REDACTED:secret_assignment]\nsecretary: Bob"
        );
        let (out, _) = red("max_tokens: 4096");
        assert_eq!(out, "max_tokens: 4096");
        let (out, _) = red("postgres://app:pa55word@db:5432/x");
        assert_eq!(out, "postgres://app:[REDACTED:connection_string]@db:5432/x");
    }

    #[test]
    fn card_numbers_need_luhn() {
        assert_eq!(red("card 4111 1111 1111 1111").0, "card [REDACTED:card_number]");
        assert_eq!(red("order 1234 5678 9012 3456").0, "order 1234 5678 9012 3456");
        assert_eq!(red("ts 1700000000000").0, "ts 1700000000000");
    }

    #[test]
    fn walks_json() {
        let mut v = serde_json::json!({"env": ["API_KEY=abcdef123"], "n": 1});
        let mut f = Findings::new();
        all().redact_value(&mut v, &mut f);
        assert_eq!(v["env"][0], "API_KEY=[REDACTED:secret_assignment]");
        assert_eq!(f["secret_assignment"], 1);
    }

    #[test]
    fn unknown_detector_is_an_error() {
        assert!(Dlp::new(Some(&["nope".to_string()]), &[]).is_err());
    }

    #[test]
    fn connection_strings_in_every_shape() {
        for (input, secret) in [
            ("redis://:pw12345@h/0", "pw12345"),
            ("POSTGRES://app:pa55word@db/x", "pa55word"),
            ("postgres://app:pa/ss@db/x", "pa/ss"),
            ("postgres://app:p@ss@db/x", "p@ss"),
        ] {
            assert_eq!(red(input).0, input.replace(secret, "[REDACTED:connection_string]"));
        }
        assert_eq!(red("http://localhost:3000/a@b").0, "http://localhost:3000/a@b");
    }

    #[test]
    fn each_private_key_ends_where_it_should() {
        let whole = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----";
        let cut = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n";
        let (out, f) = red(&format!("{whole} a {whole} b\n{cut}{cut}"));
        assert_eq!(
            out,
            "[REDACTED:private_key] a [REDACTED:private_key] b\n[REDACTED:private_key][REDACTED:private_key]"
        );
        assert_eq!(f["private_key"], 4);
        // A BEGIN line with no key after it stays, and so does a stray END line.
        let text = "-----END PRIVATE KEY----- then -----BEGIN PRIVATE KEY----- in prose";
        assert_eq!(red(text).0, text);
        // The first END line closes the key, whatever lies between.
        let nested = format!("-----BEGIN PRIVATE KEY-----\n{whole} z");
        assert_eq!(red(&nested).0, "[REDACTED:private_key] z");
    }

    #[test]
    fn a_private_key_cut_short_is_still_redacted() {
        let (out, _) = red("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\nabcdefghijkl");
        assert!(out.contains("[REDACTED:private_key]") && !out.contains("MIIEvQ"), "{out}");
    }

    #[test]
    fn assignments_in_every_shape() {
        for (input, leak) in [
            ("passwords: hunter2hunter2", "hunter2"),
            ("api_token: abcdef123456", "abcdef"),
            ("Authorization: Bearer abcdefghijklmnop1234567890", "abcdefgh"),
            ("password=ab;cdef-leaks", "cdef"),
            ("password: correct horse battery staple", "staple"),
        ] {
            let out = red(input).0;
            assert!(!out.contains(leak), "{input} -> {out}");
        }
        for fine in ["password = os.environ[\"X\"]", "max_tokens: 4096", "PWD=/home/user/project"] {
            assert_eq!(red(fine).0, fine);
        }
    }

    #[test]
    fn known_values_in_every_form() {
        // Fake, with characters that URL and base64 encodings change.
        let value = "Zq7 pa/ss+w?rd&9~x>";
        let d = all().with_values(vec![value.to_string(), "short".to_string()]);
        let b64 = |s: &str| base64(s.as_bytes(), b"+/");
        let forms = [
            value.to_string(),
            value.chars().rev().collect(),
            hex::encode(value),
            hex::encode_upper(value),
            percent(value, "%20", true),
            percent(value, "+", false),
            b64(value),
            b64(&format!("{value}\n")),
            b64(&format!("K={value}\n")),
            b64(&format!("KE={value}")),
            base64(value.as_bytes(), b"-_"),
        ];
        for form in forms {
            let mut f = Findings::new();
            let out = d.redact_str(&format!("a {form} z"), &mut f).into_owned();
            assert!(out.contains("[REDACTED:env_value]"), "{form} -> {out}");
            assert_eq!(f["env_value"], 1, "{form}");
            assert!(out.len() < "a [REDACTED:env_value] z".len() + 8, "{form} -> {out}");
        }
        assert_eq!(d.redact_str("short", &mut Findings::new()), "short");
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b"foobar", b"+/"), "Zm9vYmFy");
        assert_eq!(base64(b"fo", b"+/"), "Zm8");
        assert_eq!(base64(&[0xfb, 0xff], b"+/"), "+/8");
    }

    #[test]
    fn a_known_token_keeps_its_high_confidence_name() {
        let token = format!("ghp_{}", "a1".repeat(18));
        let mut f = Findings::new();
        let d = all().with_values(vec![token.clone()]);
        assert_eq!(d.redact_str(&token, &mut f), "[REDACTED:env_value]");
        assert!(f.keys().any(|n| is_high_confidence(n)), "{f:?}");
        for low in ["env_value", "secret_assignment", "card_number", "jwt", "connection_string", "bearer_token"] {
            assert!(!is_high_confidence(low));
        }
    }
}
