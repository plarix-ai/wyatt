//! Stand-ins: made-up values that take the place of real keys in front of an
//! agent. A stand-in has the length and the shape of the value it stands for,
//! so programs that check their settings accept it, and swapping one for the
//! other never changes the length of a request.

use sha2::{Digest, Sha256};

/// What says who issued a key and which kind it is. This part stays.
const PREFIXES: &[&str] = &[
    // Laravel: how to read the rest.
    "base64:",
    "sk_test_",
    "sk_live_",
    "rk_test_",
    "rk_live_",
    "pk_test_",
    "pk_live_",
    "whsec_",
    "sk-ant-api03-",
    "sk-ant-admin01-",
    "sk-ant-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-or-v1-",
    "sk-",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "AKIA",
    "ASIA",
    "AIza",
    "GOCSPX-",
    "ya29.",
    "re_",
    "SG.",
    "hf_",
    "gsk_",
    "r8_",
    "npm_",
    "pypi-",
    "phx_",
    "phc_",
    "lin_api_",
    "pplx-",
    "xai-",
    "tvly-",
    "fc-",
    "sbp_",
    "sb_secret_",
    "sb_publishable_",
    "ntn_",
    "secret_",
    "key-",
    "pat-",
    "dop_v1_",
    "sntrys_",
    "sntryu_",
    "pcsk_",
    "csk-",
    "lsv2_pt_",
    "lsv2_sk_",
    "pk-lf-",
    "sk-lf-",
    "vercel_blob_rw_",
    "nvapi-",
    "tr_dev_",
    "tr_prod_",
    "polar_oat_",
    "shpat_",
    "shpss_",
];

/// Shown at the start of a stand-in, where the value has room for it.
const MARK: &str = "wyatt";

/// The part of `value` that names its issuer.
pub fn prefix(value: &str) -> &'static str {
    let fits = |p: &&&str| value.strip_prefix(**p).is_some_and(|rest| rest.len() >= 8);
    PREFIXES.iter().filter(fits).max_by_key(|p| p.len()).copied().unwrap_or("")
}

/// Bytes that only the holder of `key` can work out.
struct Stream<'a> {
    key: &'a [u8; 32],
    value: &'a str,
    block: [u8; 32],
    used: usize,
    count: u64,
}

impl<'a> Stream<'a> {
    fn new(key: &'a [u8; 32], value: &'a str, round: u64) -> Stream<'a> {
        Stream { key, value, block: [0; 32], used: 32, count: round << 32 }
    }

    /// One of `n` choices. `n` is small, so the bias of the remainder is too.
    fn pick(&mut self, n: u8) -> u8 {
        if self.used + 2 > self.block.len() {
            let inner = Sha256::new().chain_update(self.key).chain_update(self.count.to_le_bytes());
            let inner = inner.chain_update(self.value).finalize();
            self.block = Sha256::new().chain_update(self.key).chain_update(inner).finalize().into();
            self.count += 1;
            self.used = 0;
        }
        let two = u16::from_le_bytes([self.block[self.used], self.block[self.used + 1]]);
        self.used += 2;
        (two % u16::from(n)) as u8
    }

    fn letter(&mut self) -> char {
        (b'a' + self.pick(26)) as char
    }
}

/// A long random token, as opposed to a word, a model name or a password
/// someone chose.
pub fn is_token(value: &str) -> bool {
    let start = prefix(value);
    let rest = &value[start.len()..];
    let ok = |c: char| c.is_ascii_alphanumeric() || "_-+/=.:~".contains(c);
    if rest.len() < 16 || !rest.chars().all(ok) {
        return false;
    }
    let mixed = |w: &str, least: usize| {
        let kinds = [char::is_lowercase as fn(char) -> bool, char::is_uppercase, |c| c.is_ascii_digit()];
        kinds.iter().filter(|k| w.chars().any(**k)).count() >= least
    };
    let mut pieces = rest.split(|c: char| !c.is_ascii_alphanumeric());
    !start.is_empty()
        || is_uuid(rest)
        || pieces.any(|w| (w.len() >= 16 && mixed(w, 2)) || (rest.len() >= 32 && w.len() >= 8 && mixed(w, 3)))
}

fn is_uuid(v: &str) -> bool {
    let dash = |i: usize| matches!(i, 8 | 13 | 18 | 23);
    v.len() == 36 && v.bytes().enumerate().all(|(i, b)| if dash(i) { b == b'-' } else { b.is_ascii_hexdigit() })
}

/// The parts of a JSON web token before its signature. Anyone may read them,
/// and programs do; without the signature they open nothing.
fn jwt_head(value: &str) -> Option<usize> {
    let mut dots = value.match_indices('.').map(|(i, _)| i);
    let (_, second) = (dots.next()?, dots.next()?);
    (value.starts_with("eyJ") && dots.next().is_none() && value.len() > second + 8).then_some(second + 1)
}

/// A private key keeps its frame and its line breaks, wherever it lies.
fn pem(value: &str, random: &mut Stream) -> Option<String> {
    let begin = value.find("-----BEGIN ")?;
    let from = begin + 11 + value[begin + 11..].find("-----")? + 5;
    let to = value[from..].find("-----END").map_or(value.len(), |n| from + n);
    let mut out = String::from(&value[..from]);
    let mut escaped = false;
    for c in value[from..to].chars() {
        let keep = escaped || !c.is_ascii_alphanumeric();
        escaped = c == '\\' && !escaped;
        out.push(if keep { c } else { random.letter() });
    }
    out.push_str(&value[to..]);
    Some(out)
}

fn once(key: &[u8; 32], value: &str, round: u64) -> String {
    let mut random = Stream::new(key, value, round);
    if let Some(out) = pem(value, &mut random) {
        return out;
    }
    if !is_token(value) {
        // A password someone chose: its pattern would help to guess it.
        return (0..value.len()).map(|_| random.letter()).collect();
    }
    let keep = jwt_head(value).unwrap_or(prefix(value).len());
    let (head, rest) = value.split_at(keep);
    let uuid = is_uuid(rest);
    let hex = uuid || rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let hex = hex || rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'));
    // The last character before the padding of base64 must keep its low bits.
    let pad = rest.trim_end_matches('=').len();
    let fixed = |i: usize| (uuid && matches!(i, 14 | 19)) || (pad < rest.len() && i + 1 == pad);
    let mut out = String::from(head);
    for (i, c) in rest.chars().enumerate() {
        let letters = if hex { 6 } else { 26 };
        out.push(match c {
            c if fixed(i) => c,
            'a'..='z' => (b'a' + random.pick(letters)) as char,
            'A'..='Z' => (b'A' + random.pick(letters)) as char,
            '0'..='9' => (b'0' + random.pick(10)) as char,
            c => c,
        });
    }
    let room = rest.bytes().take(MARK.len()).all(|b| b.is_ascii_alphanumeric()) && rest.len() >= 24;
    if room && !hex && rest.bytes().any(|b| b.is_ascii_lowercase()) {
        out.replace_range(keep..keep + MARK.len(), MARK);
    }
    out
}

/// The stand-in for `value` on this computer: the same each time, and of no
/// use to whoever does not hold `key`.
pub fn stand_in(key: &[u8; 32], value: &str) -> String {
    (0..64).map(|round| once(key, value, round)).find(|s| s != value).unwrap_or_else(|| "x".repeat(value.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    /// Made up. In two parts, so that nobody's scanner takes it for a real one.
    const STRIPE: &str = concat!("sk_", "test_aB3dE6gH9jK2mN5pQ8sT1vW4");

    fn s(v: &str) -> String {
        stand_in(&KEY, v)
    }

    #[test]
    fn keeps_length_issuer_and_alphabet() {
        for (v, start) in [
            (STRIPE, "sk_test_wyatt"),
            ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_wyatt"),
            ("sk-ant-api03-Abcdefghijklmnopqrstuvwxyz0123", "sk-ant-api03-wyatt"),
            ("AKIAIOSFODNN7EXAMPLE", "AKIA"),
            ("base64:q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=", "base64:wyatt"),
            ("AIzaSyA1234567890abcdefghijklmnopqrstuvw", "AIza"),
        ] {
            let got = s(v);
            assert!(got.len() == v.len() && got.starts_with(start) && got != v, "{v} -> {got}");
        }
        let hex = "0123456789abcdef0123456789abcdef";
        assert!(s(hex).bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && s(hex) != hex);
        let uuid = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
        assert!(is_uuid(&s(uuid)) && s(uuid)[14..15] == *"4" && s(uuid)[19..20] == *"9");
        assert!(s("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=").ends_with("A="));
    }

    #[test]
    fn a_web_token_stays_readable_and_loses_its_signature() {
        let v = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWc";
        let (got, head) = (s(v), v.rfind('.').unwrap() + 1);
        assert_eq!((&got[..head], got.len()), (&v[..head], v.len()));
        assert_ne!(got[head..], v[head..]);
    }

    #[test]
    fn the_same_each_time_and_different_for_every_value_and_key() {
        let v = STRIPE;
        assert_eq!(s(v), s(v));
        assert_ne!(s(v), stand_in(&[8; 32], v));
        assert_ne!(s(v), s(&STRIPE.replace("T1vW4", "T1vW5")));
    }

    #[test]
    fn a_chosen_password_shows_only_its_length() {
        for v in ["Tr0ub4dor&3", "a", "correct horse battery staple", "pässwort"] {
            let got = s(v);
            assert!(got.len() == v.len() && got.bytes().all(|b| b.is_ascii_lowercase()) && got != v, "{v} -> {got}");
        }
    }

    #[test]
    fn tokens_and_words() {
        for v in [STRIPE, "0123456789abcdef0123456789abcdef", "aB3dE6gH9jK2mN5pQ8sT"] {
            assert!(is_token(v), "{v}");
        }
        for v in [
            "production",
            "my-great-app-name-here",
            "claude-sonnet-5-5-20260101",
            "gpt-4o-mini-2024-07-18",
            "us-east-1",
            "hello world this is text",
            "changeme",
            "https://api.example.com/v1/things",
        ] {
            assert!(!is_token(v), "{v}");
        }
    }

    #[test]
    fn a_private_key_keeps_its_frame() {
        let v = r#"{"id":"abc","key":"-----BEGIN PRIVATE KEY-----\nMIIEvQ+/=\nAbc1\n-----END PRIVATE KEY-----\n"}"#;
        let got = s(v);
        assert_eq!(got.len(), v.len());
        assert!(got.starts_with(r#"{"id":"abc","key":"-----BEGIN PRIVATE KEY-----\n"#), "{got}");
        assert!(got.ends_with(r#"\n-----END PRIVATE KEY-----\n"}"#) && !got.contains("MIIEvQ"), "{got}");
    }
}
