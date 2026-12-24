//! A valid private key in place of a real one: the same kind, written the same
//! way. An app that checks its key at the start still starts.

use crate::swap::{decode, encode};

/// In `../made-up`: they protect nothing, and everybody can read them.
const RSA_2048: &[u8] = include_bytes!("../made-up/rsa-2048.der");
const RSA_4096: &[u8] = include_bytes!("../made-up/rsa-4096.der");
const P_256: &[u8] = include_bytes!("../made-up/p-256.der");
const P_256_SEC1: &[u8] = include_bytes!("../made-up/p-256-sec1.der");
const ED25519: &[u8] = include_bytes!("../made-up/ed25519.der");

/// The older RSA form (PKCS#1) lies in the newer one (PKCS#8) from here on.
const PKCS1: usize = 26;

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const OID_P_256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// `None` for a kind there is no made-up key for: encrypted, OpenSSH, other
/// curves, or a text that is no key.
fn made_up(real: &[u8]) -> Option<&'static [u8]> {
    // A key is a sequence that starts with a small version number.
    let start = &real[..real.len().min(40)];
    let version = start.windows(3).position(|w| matches!(w, [2, 1, 0 | 1]))?;
    if start[0] != 0x30 || version > 4 {
        return None;
    }
    let has = |oid: &[u8]| start.windows(oid.len()).any(|w| w == oid);
    let rsa = if real.len() > 2000 { RSA_4096 } else { RSA_2048 };
    match start[version + 3..] {
        [0x30, ..] if has(OID_RSA) => Some(rsa),
        [0x30, ..] if has(OID_P_256) => Some(P_256),
        [0x30, ..] if has(OID_ED25519) => Some(ED25519),
        // The modulus follows at once.
        [2, 0x81 | 0x82, ..] => Some(&rsa[PKCS1..]),
        // The older form for curves names its curve after the key.
        [4, 32, ..] if real.windows(OID_P_256.len()).any(|w| w == OID_P_256) => Some(P_256_SEC1),
        _ => None,
    }
}

/// `value` with a made-up private key in place of the first one in it.
pub fn stand_in(value: &str) -> Option<String> {
    let (from, to) = match value.find("-----BEGIN ") {
        Some(begin) => {
            let from = begin + 11 + value[begin + 11..].find("-----")? + 5;
            (from, from + value[from..].find("-----END")?)
        }
        None => (0, value.len()),
    };
    let body = &value[from..to];
    // Line breaks are written out in an env file with one line per value.
    let gap = ["\\\\n", "\\r\\n", "\\n", "\r\n", "\n", " "].into_iter().find(|g| body.contains(g)).unwrap_or("");
    let bare = if gap.is_empty() { body.to_string() } else { body.replace(gap, "") };
    let made = encode(made_up(&decode(bare.trim().as_bytes())?)?);
    let mut out = String::from(&value[..from]);
    if !gap.is_empty() && body.starts_with(gap) {
        out.push_str(gap);
    }
    let width = if gap.is_empty() { made.len() } else { 64 };
    let lines: Vec<&str> = (0..made.len()).step_by(width).map(|i| &made[i..made.len().min(i + width)]).collect();
    out.push_str(&lines.join(gap));
    if !gap.is_empty() && body.ends_with(gap) {
        out.push_str(gap);
    }
    out.push_str(&value[to..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key of the same kind as `made`, which is not `made`.
    fn other(made: &[u8]) -> Vec<u8> {
        let mut real = made.to_vec();
        *real.last_mut().unwrap() ^= 1;
        real
    }

    fn framed(label: &str, der: &[u8], gap: &str) -> String {
        let text = encode(der);
        let lines: Vec<&str> = (0..text.len()).step_by(64).map(|i| &text[i..text.len().min(i + 64)]).collect();
        let (dashes, body) = ("-----", lines.join(gap));
        format!("{dashes}BEGIN {label}{dashes}{gap}{body}{gap}{dashes}END {label}{dashes}{gap}")
    }

    #[test]
    fn the_same_kind_written_the_same_way() {
        for (label, made) in [
            ("PRIVATE KEY", RSA_2048),
            ("PRIVATE KEY", RSA_4096),
            ("RSA PRIVATE KEY", &RSA_2048[PKCS1..]),
            ("RSA PRIVATE KEY", &RSA_4096[PKCS1..]),
            ("PRIVATE KEY", P_256),
            ("EC PRIVATE KEY", P_256_SEC1),
            ("PRIVATE KEY", ED25519),
        ] {
            for gap in ["\n", "\\n", "\r\n", "\\r\\n", "\\\\n"] {
                let real = framed(label, &other(made), gap);
                assert_eq!(stand_in(&real).unwrap(), framed(label, made, gap), "{label} {gap:?}");
            }
            // The way supabase wants it: no frame and no lines.
            assert_eq!(stand_in(&encode(&other(made))).unwrap(), encode(made), "{label}");
        }
        let real = format!(r#"{{"id":"a","private_key":"{}"}}"#, framed("PRIVATE KEY", &other(RSA_2048), "\\n"));
        assert!(stand_in(&real).unwrap().starts_with(r#"{"id":"a","private_key":"-----"#));
    }

    #[test]
    fn other_kinds_are_left_to_the_caller() {
        let mut p_384 = other(P_256);
        p_384[24] = 0x22;
        for real in [
            framed("PRIVATE KEY", &p_384, "\n"),
            framed("OPENSSH PRIVATE KEY", b"openssh-key-v1\0\0\0\0\x04none", "\n"),
            framed("PRIVATE KEY", b"0", "\n"),
            "-----BEGIN PRIVATE KEY-----".into(),
            "MIIabc".into(),
            String::new(),
        ] {
            assert_eq!(stand_in(&real), None, "{real}");
        }
    }
}
