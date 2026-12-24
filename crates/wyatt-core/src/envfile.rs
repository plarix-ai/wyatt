//! Env files: where each value lies, byte for byte, so that a value can be
//! replaced and everything around it stays as it is.

use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// The value without its quotes.
    pub value: Range<usize>,
    /// Commented out. People keep old keys that way.
    pub comment: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvFile {
    pub entries: Vec<Entry>,
    /// Text that belongs to no value: lines that are not assignments, and comments.
    pub rest: Vec<Range<usize>>,
}

/// `NAME`, and how many bytes the name and what is before it take.
fn name(line: &str) -> Option<(&str, usize)> {
    let start = line.len() - line.trim_start().len();
    let after = &line[start..];
    let export = after.strip_prefix("export").filter(|r| r.starts_with([' ', '\t'])).map(str::trim_start);
    let body = export.unwrap_or(after);
    let start = line.len() - body.len();
    let len = body.find(|c: char| !(c.is_ascii_alphanumeric() || "_.-".contains(c))).unwrap_or(body.len());
    (len > 0 && !body.starts_with(|c: char| c.is_ascii_digit())).then(|| (&body[..len], start + len))
}

/// Where the closing quote is. A backslash escapes only in double quotes.
fn closing(text: &str, quote: u8) -> Option<usize> {
    let mut escaped = false;
    text.bytes().position(|b| {
        let end = b == quote && !escaped;
        escaped = quote == b'"' && b == b'\\' && !escaped;
        end
    })
}

/// The value that starts at `at`, on one line unless it is quoted.
fn value(text: &str, at: usize, one_line: bool) -> Range<usize> {
    let line_end = text[at..].find('\n').map_or(text.len(), |n| at + n);
    let line = &text[at..line_end];
    let start = at + (line.len() - line.trim_start_matches([' ', '\t']).len());
    let quote = text[start..line_end].bytes().next().filter(|b| matches!(b, b'"' | b'\'' | b'`'));
    if let Some(quote) = quote {
        let within = &text[start + 1..if one_line { line_end } else { text.len() }];
        if let Some(n) = closing(within, quote) {
            return start + 1..start + 1 + n;
        }
    }
    let line = &text[start..line_end];
    let comment = line.match_indices('#').find(|(n, _)| line[..*n].ends_with([' ', '\t'])).map(|(n, _)| n);
    let line = line[..comment.unwrap_or(line.len())].trim_end();
    start..start + line.len()
}

pub fn parse(text: &str) -> EnvFile {
    let mut out = EnvFile::default();
    let mut at = 0;
    while at < text.len() {
        let end = text[at..].find('\n').map_or(text.len(), |n| at + n);
        let line = &text[at..end];
        let bare = line.trim_start();
        let body = bare.trim_start_matches(['#', ' ', '\t']);
        let comment = bare.starts_with('#');
        let start = if comment { end - body.len() } else { at };
        // In a comment only `NAME=value` without spaces: the rest is prose.
        let sign = |rest: &str| {
            let gap = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            let rest = &rest[gap..];
            let yes = rest.starts_with('=') || (!comment && rest.starts_with(": "));
            (yes && (gap == 0 || !comment)).then_some(gap + 1)
        };
        let found =
            name(&text[start..end]).and_then(|(n, len)| Some((n, start + len + sign(&text[start + len..end])?)));
        let mut next = end;
        if let Some((name, from)) = found {
            let value = value(text, from, comment);
            next = next.max(text[value.end..].find('\n').map_or(text.len(), |n| value.end + n));
            let tail = value.end..next;
            out.entries.push(Entry { name: name.into(), value, comment });
            if text[tail.clone()].contains('#') {
                out.rest.push(tail);
            }
        } else if !line.trim().is_empty() {
            out.rest.push(at..end);
        }
        at = next + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<(String, &str)> {
        parse(text).entries.into_iter().map(|e| (e.name, &text[e.value])).collect()
    }

    #[test]
    fn values_in_every_shape() {
        let text =
            "A=1\nexport B = \"two words\" # note\nC='x#y'\n  D=a#b\nE=v # c\nF=\nG: yaml\r\nH=\"a\\\"b\"\nI=last";
        let want = [("A", "1"), ("B", "two words"), ("C", "x#y"), ("D", "a#b"), ("E", "v"), ("F", ""), ("G", "yaml")];
        let got = read(text);
        assert_eq!(got[..7].iter().map(|(n, v)| (n.as_str(), *v)).collect::<Vec<_>>(), want);
        assert_eq!((got[7].1, got[8].1), ("a\\\"b", "last"));
    }

    #[test]
    fn a_quoted_value_may_span_lines_and_an_open_quote_may_not() {
        let text = "K=\"-----BEGIN\nabc\n-----END\"\nN=1\nO=\"open\nP=2\n";
        let got = read(text);
        assert_eq!(got[0].1, "-----BEGIN\nabc\n-----END");
        assert_eq!(got[1..].iter().map(|g| g.1).collect::<Vec<_>>(), ["1", "\"open", "2"]);
    }

    #[test]
    fn old_keys_in_comments_are_entries_and_prose_is_rest() {
        let text = "# OLD_KEY=abc\n#X=1\n# set A = b here\nuse flake\nA=1 # was 2\n";
        let file = parse(text);
        assert_eq!(read(text)[..2], [("OLD_KEY".into(), "abc"), ("X".into(), "1")]);
        assert!(file.entries[0].comment && !file.entries[2].comment);
        let rest: Vec<&str> = file.rest.iter().map(|r| &text[r.clone()]).collect();
        assert_eq!(rest, ["# set A = b here", "use flake", " # was 2"]);
    }

    #[test]
    fn every_byte_outside_a_value_is_outside_its_range() {
        for text in ["", "\n\n", "=x", "A", "é=ü\n", "A=\"", "A='é'\nB=`x\ny`", "export", "export =", "1A=2", "A=\r\n"]
        {
            let file = parse(text);
            let mut last = 0;
            for e in &file.entries {
                assert!(e.value.start >= last && text.is_char_boundary(e.value.end), "{text:?}");
                last = e.value.end;
            }
        }
    }
}
