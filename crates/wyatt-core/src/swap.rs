//! Puts real values in the place of stand-ins on the way out, and stand-ins in
//! the place of real values on the way back.

use std::borrow::Cow;

use aho_corasick::{AhoCorasick, MatchKind};

use crate::dlp::base64;

/// Texts and what replaces each of them, in every spelling a request uses.
#[derive(Debug)]
pub struct Swap {
    find: Option<AhoCorasick>,
    from: Vec<Vec<u8>>,
    to: Vec<Vec<u8>>,
}

fn percent(v: &str, lower: bool) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ if lower => out.push_str(&format!("%{b:02x}")),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// As it is, in a URL or a form, and in JSON with every slash escaped.
fn spellings(v: &str) -> [String; 4] {
    [v.to_string(), percent(v, false), percent(v, true), v.replace('/', "\\/")]
}

impl Swap {
    /// With `same_length`, only spellings that do not change the length of the
    /// text, for a stream whose length was already announced.
    pub fn new<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>, same_length: bool) -> Swap {
        let (mut from, mut to): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
        for (a, b) in pairs {
            for (a, b) in spellings(a).into_iter().zip(spellings(b)) {
                let fits = !a.is_empty() && (!same_length || a.len() == b.len());
                if fits && !from.iter().any(|f| f == a.as_bytes()) {
                    from.push(a.into_bytes());
                    to.push(b.into_bytes());
                }
            }
        }
        let build = || AhoCorasick::builder().match_kind(MatchKind::LeftmostLongest).build(&from).ok();
        Swap { find: if from.is_empty() { None } else { build() }, from, to }
    }

    pub fn is_empty(&self) -> bool {
        self.from.is_empty()
    }

    pub fn is_in(&self, text: &[u8]) -> bool {
        self.find.as_ref().is_some_and(|f| f.is_match(text))
    }

    pub fn all(&self, text: &[u8]) -> Vec<u8> {
        match &self.find {
            Some(f) => f.replace_all_bytes(text, &self.to),
            None => text.to_vec(),
        }
    }

    pub fn text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        match String::from_utf8(self.all(text.as_bytes())) {
            Ok(new) if new != text => Cow::Owned(new),
            _ => Cow::Borrowed(text),
        }
    }

    /// The value of a header. A login (`Basic`) holds it in base64.
    pub fn header(&self, value: &[u8]) -> Vec<u8> {
        match self.login(value) {
            Some((_, new)) => [&value[..6], new.as_bytes()].concat(),
            None => self.all(value),
        }
    }

    /// The base64 of a login before and after `header`, if that changes it. A
    /// site that repeats a login repeats it like this.
    pub fn login(&self, value: &[u8]) -> Option<(String, String)> {
        let text = basic(value).filter(|t| self.is_in(t))?;
        Some((encode(&text), encode(&self.all(&text))))
    }

    pub fn is_in_header(&self, value: &[u8]) -> bool {
        self.is_in(value) || basic(value).is_some_and(|t| self.is_in(&t))
    }

    pub fn stream(&self) -> Stream<'_> {
        Stream { swap: self, held: Vec::new() }
    }

    /// How much of the end of `text` could be the start of something to replace.
    fn open_end(&self, text: &[u8]) -> usize {
        let most = self.from.iter().map(Vec::len).max().unwrap_or(1) - 1;
        let starts = |n: &usize| self.from.iter().any(|f| f.len() > *n && f.starts_with(&text[text.len() - n..]));
        (1..=most.min(text.len())).rev().find(starts).unwrap_or(0)
    }
}

fn basic(value: &[u8]) -> Option<Vec<u8>> {
    let (scheme, rest) = value.split_at_checked(6)?;
    if scheme.eq_ignore_ascii_case(b"basic ") { decode(rest.trim_ascii()) } else { None }
}

/// Base64 in the standard alphabet, with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = base64(data, b"+/");
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Base64 in the standard or the URL alphabet, with or without padding.
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut have) = (0u32, 0);
    for &c in text.trim_ascii_end().strip_suffix(b"==").or(text.strip_suffix(b"=")).unwrap_or(text) {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(six);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Some(out)
}

/// Text that arrives in pieces. What might be the start of a match is held
/// back until the next piece, everything else goes on at once.
pub struct Stream<'a> {
    swap: &'a Swap,
    held: Vec<u8>,
}

impl Stream<'_> {
    pub fn push(&mut self, piece: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(piece);
        let Some(find) = &self.swap.find else { return std::mem::take(&mut self.held) };
        let (mut out, mut at) = (Vec::with_capacity(self.held.len()), 0);
        for m in find.find_iter(&self.held) {
            out.extend_from_slice(&self.held[at..m.start()]);
            out.extend_from_slice(&self.swap.to[m.pattern()]);
            at = m.end();
        }
        let end = self.held.len() - self.swap.open_end(&self.held[at..]);
        out.extend_from_slice(&self.held[at..end]);
        self.held.drain(..end);
        out
    }

    pub fn finish(self) -> Vec<u8> {
        self.held
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn swap() -> Swap {
        Swap::new([("fake/one+1", "real/two+2"), ("abcabd", "ABCABD")], false)
    }

    #[test]
    fn every_spelling_of_a_request() {
        for (from, to) in [
            ("Bearer fake/one+1", "Bearer real/two+2"),
            ("?key=fake%2Fone%2B1&x", "?key=real%2Ftwo%2B2&x"),
            ("k=fake%2fone%2b1", "k=real%2ftwo%2b2"),
            (r#"{"a":"fake\/one+1"}"#, r#"{"a":"real\/two+2"}"#),
            ("nothing here", "nothing here"),
        ] {
            assert_eq!(String::from_utf8(swap().all(from.as_bytes())).unwrap(), to);
        }
    }

    #[test]
    fn a_login_is_swapped_inside_its_base64() {
        let header = |t: &str| format!("Basic {}", encode(t.as_bytes())).into_bytes();
        assert_eq!(swap().header(&header("me:fake/one+1")), header("me:real/two+2"));
        assert_eq!(swap().header(&header("me:other")), header("me:other"));
        assert!(swap().is_in_header(&header("fake/one+1:")) && !swap().is_in_header(b"Basic !!"));
        assert_eq!(swap().header(b"token fake/one+1"), b"token real/two+2");
    }

    #[test]
    fn decode_undoes_encode() {
        for n in 0..40u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37) ^ n).collect();
            assert_eq!(decode(base64(&data, b"+/").as_bytes()).unwrap(), data);
            assert_eq!(decode(base64(&data, b"-_").trim_end_matches('=').as_bytes()).unwrap(), data);
        }
    }

    #[test]
    fn a_stream_cut_anywhere_gives_the_same_text() {
        let text = b"x abcabcabd fake/one+1 abcab fake/one abcabdabcabd fake/one+";
        let (swap, whole) = (swap(), swap().all(text));
        for size in 1..text.len() {
            let mut stream = swap.stream();
            let mut out: Vec<u8> = text.chunks(size).flat_map(|c| stream.push(c)).collect();
            out.extend(stream.finish());
            assert_eq!(out, whole, "pieces of {size}");
        }
    }

    #[test]
    fn a_stream_does_not_hold_back_what_cannot_match() {
        let swap = swap();
        let mut stream = swap.stream();
        assert_eq!(stream.push(b"data: hello\n\n"), b"data: hello\n\n");
        assert_eq!(stream.push(b"data: abc"), b"data: ");
    }

    #[test]
    fn same_length_leaves_out_what_would_grow() {
        let s = Swap::new([("abcd", "a/+d")], true);
        assert_eq!(s.all(b"abcd"), b"a/+d");
        assert_eq!(Swap::new([("a/+d", "abcd")], true).all(b"a%2F%2Bd"), b"a%2F%2Bd");
    }
}
