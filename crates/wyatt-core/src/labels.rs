//! Labels such as `[[NAME_3]]` that stand in for private values.
//!
//! The [`Vault`] remembers which label stands for which value. A [`Masker`]
//! knows what the private files of a project hold and puts labels into text.
//! Masking never guesses which files are private: a person names them.
//!
//! What stays visible on purpose: column names, JSON keys, punctuation, and the
//! common words of a private text. Every other word and number of it is labeled,
//! so a name nobody listed does not get through.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::words;

/// The kind of a value a command worked out, such as a sum.
pub const RESULT: &str = "RESULT";
const NAME: &str = "NAME";
const NUMBER: &str = "NUMBER";
const WORD: &str = "WORD";
/// Shorter values are ordinary text outside a command that reads private files.
const MIN_OUTSIDE: usize = 6;
const MIN_IN_TEXT: usize = 4;
const MIN_NAME_PART: usize = 3;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a fixed pattern")
}

static LABEL: LazyLock<Regex> = LazyLock::new(|| re(r"\[\[([A-Z][A-Z0-9_]*_[0-9]+)\]\]"));
static TOKEN: LazyLock<Regex> = LazyLock::new(|| re(r"\d+(?:[.,]\d+)*|[\p{L}\p{M}\p{N}_]+"));
/// A word, or a number with its decimals, separators and date or time parts.
static PIECE: LazyLock<Regex> = LazyLock::new(|| re(r"\d+(?:[.,/:-]\d+)*|[\p{L}\p{M}]+"));
/// Values with a shape of their own. Only used in a private text.
static SHAPES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    vec![
        ("EMAIL", re(r"[\p{L}0-9._%+-]+@[\p{L}0-9-]+(?:\.[\p{L}0-9-]+)+")),
        ("IBAN", re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")),
        ("PHONE", re(r"(?:\+|\b0)\d(?:[ ()/.-]*\d){6,}\b")),
        ("NUMBER", re(r"\b\d(?:[ -]?\d){7,}\b")),
    ]
});
static NAME_COLUMN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)name|person|customer|client|patient|contact|employee|owner|author|kunde|isim|m[uü][sş]teri|nom\b")
});

/// Words of interpreters and shells, so that an error message stays readable.
const PROGRAM_WORDS: &str = "traceback most recent call last file line in module error warning exception none true false nan \
    null keyerror valueerror typeerror indexerror nameerror attributeerror filenotfounderror permissionerror syntaxerror \
    importerror modulenotfounderror zerodivisionerror unicodedecodeerror assertionerror oserror runtimeerror \
    invalid syntax no such or directory cannot access permission denied command not found is a an the of to for from at \
    on with and by bash sh python python3 awk sed grep cat usage unexpected end near token expected got object has \
    attribute defined key index out range division zero list dict str int float bool tuple set could convert string \
    unterminated literal import read only system stdin stdout stderr exit code status rows columns total";

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Stored {
    /// Label to value, without the brackets.
    labels: BTreeMap<String, String>,
    /// Values a person named with `wyatt private add`.
    #[serde(default)]
    added: BTreeSet<String>,
}

/// Which label stands for which value, in one project.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(from = "Stored", into = "Stored")]
pub struct Vault {
    stored: Stored,
    by_value: HashMap<String, String>,
    last: HashMap<String, u32>,
}

impl From<Stored> for Vault {
    fn from(stored: Stored) -> Vault {
        let mut vault = Vault { stored, ..Vault::default() };
        for (label, value) in &vault.stored.labels {
            vault.by_value.insert(value.clone(), label.clone());
            count(&mut vault.last, label);
        }
        vault
    }
}

/// Keeps `label` from being given out again.
fn count(last: &mut HashMap<String, u32>, label: &str) {
    let Some((kind, n)) = label.rsplit_once('_') else { return };
    // Text can hold any number; one near the limit would overflow the counter.
    let n = n.parse().ok().filter(|n| *n < u32::MAX / 2).unwrap_or(0);
    let last = last.entry(kind.into()).or_default();
    *last = (*last).max(n);
}

impl From<Vault> for Stored {
    fn from(vault: Vault) -> Stored {
        vault.stored
    }
}

impl Vault {
    /// The label of `value`, made now if it has none. Labels are counters: a
    /// hash of a short value could be guessed.
    pub fn label(&mut self, kind: &str, value: &str) -> String {
        if let Some(label) = self.by_value.get(value) {
            return format!("[[{label}]]");
        }
        let kind = kind_name(kind);
        let n = self.last.entry(kind.clone()).or_default();
        *n += 1;
        let label = format!("{kind}_{n}");
        self.by_value.insert(value.into(), label.clone());
        self.stored.labels.insert(label.clone(), value.into());
        format!("[[{label}]]")
    }

    /// Makes `value` private everywhere, whatever file it is in.
    pub fn add(&mut self, kind: &str, value: &str) -> String {
        self.stored.added.insert(value.into());
        self.label(kind, value)
    }

    /// How many labels there are. It only grows.
    pub fn len(&self) -> usize {
        self.stored.labels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stored.labels.is_empty()
    }

    /// Whether `text` holds a label of this vault.
    pub fn holds_label(&self, text: &str) -> bool {
        LABEL.captures_iter(text).any(|c| self.stored.labels.contains_key(&c[1]))
    }

    /// Puts the values back. `write` says how a value is written at that place;
    /// a label it returns `None` for stays.
    pub fn reveal<'a>(&self, text: &'a str, write: impl Fn(&str) -> Option<String>) -> Cow<'a, str> {
        LABEL.replace_all(text, |c: &Captures| {
            self.stored.labels.get(&c[1]).and_then(|v| write(v)).unwrap_or_else(|| c[0].to_string())
        })
    }
}

/// `Kunden-Name` becomes `KUNDEN_NAME`.
fn kind_name(column: &str) -> String {
    let mut out = String::new();
    for c in column.chars().take(24) {
        match c.to_ascii_uppercase() {
            c if c.is_ascii_uppercase() || (c.is_ascii_digit() && !out.is_empty()) => out.push(c),
            _ if !out.is_empty() && !out.ends_with('_') => out.push('_'),
            _ => {}
        }
    }
    let out = out.trim_end_matches('_');
    if out.is_empty() { "VALUE".into() } else { out.into() }
}

/// For [`Vault::reveal`]: the value as it is.
pub fn as_is(value: &str) -> Option<String> {
    Some(value.into())
}

/// For [`Vault::reveal`] in a shell command. A value such as `$(rm -rf .)` came
/// from outside and would run, so only plain ones are put in.
pub fn in_shell(value: &str) -> Option<String> {
    let plain = |c: char| c.is_alphanumeric() || " @._+-".contains(c);
    (value.starts_with(char::is_alphanumeric) && value.chars().all(plain)).then(|| value.into())
}

/// For [`Vault::reveal`] inside a JSON string.
pub fn in_json(value: &str) -> Option<String> {
    let quoted = Value::from(value).to_string();
    Some(quoted[1..quoted.len() - 1].into())
}

/// For [`Vault::reveal`] in a file, by its name. A script may be run later, so
/// any name that is not data or prose takes only what [`in_shell`] allows.
pub fn in_file(file_name: &str) -> fn(&str) -> Option<String> {
    const PROSE: &[&str] = &["txt", "md", "log", "eml", "csv", "tsv", "rst", "tex", "srt", "vtt"];
    let ext = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    };
    match ext.as_str() {
        "json" | "jsonl" => in_json,
        e if PROSE.contains(&e) => as_is,
        _ => in_shell,
    }
}

/// How a private file is read, by its name. Unknown means a table, because
/// there every word of the output is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Wording stays visible; names and numbers with a known shape do not.
    Text,
    /// Every cell is private.
    Table,
}

impl Form {
    pub fn of(file_name: &str) -> Form {
        const TEXT: &[&str] = &["txt", "md", "log", "eml", "html", "htm", "rst", "tex", "srt", "vtt"];
        match file_name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => {
                if TEXT.iter().any(|t| ext.eq_ignore_ascii_case(t)) {
                    Form::Text
                } else {
                    Form::Table
                }
            }
            _ => Form::Text,
        }
    }
}

/// What the private tables of a project hold.
#[derive(Debug, Default)]
pub struct Cells {
    /// Value to column.
    values: BTreeMap<String, String>,
    columns: HashSet<String>,
}

impl Cells {
    /// Reads a `.csv`, `.tsv`, `.json` or `.jsonl` table. Of any other format
    /// nothing is known, so all its output is hidden.
    pub fn read(&mut self, file_name: &str, text: &str) {
        let ext = file_name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
        match ext.as_str() {
            "csv" | "tsv" => self.csv(text),
            "json" => {
                if let Ok(v) = serde_json::from_str::<Value>(text) {
                    self.json("VALUE", &v);
                }
            }
            "jsonl" | "ndjson" => {
                for v in text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
                    self.json("VALUE", &v);
                }
            }
            _ => {}
        }
    }

    fn cell(&mut self, column: &str, value: &str) {
        let value = value.trim();
        if value.contains(char::is_alphanumeric) && !self.values.contains_key(value) {
            self.values.insert(value.into(), column.into());
        }
    }

    fn csv(&mut self, text: &str) {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let first = text.lines().next().unwrap_or_default();
        let delimiter =
            b",;\t|".iter().copied().max_by_key(|d| first.bytes().filter(|b| b == d).count()).unwrap_or(b',');
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .has_headers(false)
            .flexible(true)
            .from_reader(text.as_bytes());
        let mut rows = reader.records().filter_map(Result::ok);
        let Some(top) = rows.next() else { return };
        // A first row with a number or an address in it is data, not a header.
        let header = !top.iter().any(|c| c.contains('@') || c.trim().starts_with(|c: char| c.is_ascii_digit()));
        let columns: Vec<String> =
            (0..top.len()).map(|i| if header { top[i].trim().into() } else { format!("COL{}", i + 1) }).collect();
        if header {
            self.columns.extend(columns.iter().flat_map(|c| words(c)));
        }
        let data = (!header).then_some(top).into_iter().chain(rows);
        for row in data {
            for (i, cell) in row.iter().enumerate() {
                self.cell(columns.get(i).map_or("VALUE", String::as_str), cell);
            }
        }
    }

    fn json(&mut self, key: &str, v: &Value) {
        match v {
            Value::String(s) => self.cell(key, s),
            Value::Number(n) => self.cell(key, &n.to_string()),
            Value::Array(a) => a.iter().for_each(|v| self.json(key, v)),
            Value::Object(o) => {
                for (k, v) in o {
                    self.columns.extend(words(k));
                    self.json(k, v);
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }
}

fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    TOKEN.find_iter(text).map(|m| m.as_str().to_lowercase())
}

/// Lower case that keeps every byte position, so that a match in the result is a
/// match at the same place in `text`. Turkish names need more than ASCII here.
fn fold(text: &str) -> String {
    text.chars().map(|c| c.to_lowercase().next().filter(|low| low.len_utf8() == c.len_utf8()).unwrap_or(c)).collect()
}

/// Whether nothing that belongs to the same word touches `text[start..end]`. An
/// underscore joins an ordinary word, but not a `telling` value: a file name such
/// as `letter_Marta Vexley.txt` must not show it.
fn stands_alone(text: &str, start: usize, end: usize, telling: bool) -> bool {
    // Chinese and Japanese put no space between a name and the next word.
    let cjk = |c: char| matches!(c, '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}');
    let word = |c: char| (c.is_alphanumeric() && !cjk(c)) || (c == '_' && !telling);
    let inside = |edge: Option<char>, next: Option<char>| edge.is_some_and(word) && next.is_some_and(word);
    !inside(text[start..end].chars().next(), text[..start].chars().next_back())
        && !inside(text[start..end].chars().next_back(), text[end..].chars().next())
}

/// Finds the private values of a project in text.
#[derive(Debug)]
pub struct Masker {
    finder: AhoCorasick,
    /// Column and shortest use of each pattern of `finder`.
    known: Vec<(String, Reach)>,
    cells: HashSet<String>,
    columns: HashSet<String>,
}

/// Where a known value is looked for. Each place includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    Everywhere,
    PrivateText,
    PrivateTable,
}

impl Masker {
    pub fn new(cells: &Cells, vault: &Vault) -> Masker {
        let mut found: BTreeMap<String, (String, Reach)> = BTreeMap::new();
        let mut put = |value: &str, kind: &str, reach: Reach| {
            let slot = found.entry(fold(value)).or_insert_with(|| (kind.into(), reach));
            slot.1 = slot.1.min(reach);
        };
        for (value, column) in &cells.values {
            put(value, column, reach(value));
            if NAME_COLUMN.is_match(column) {
                for part in value.split(|c: char| !c.is_alphanumeric()) {
                    if part.chars().count() >= MIN_NAME_PART && part.chars().all(char::is_alphabetic) {
                        put(part, column, Reach::PrivateText);
                    }
                }
            }
        }
        for (label, value) in &vault.stored.labels {
            let kind = label.rsplit_once('_').map_or(RESULT, |l| l.0);
            let added = vault.stored.added.contains(value);
            put(value, kind, if added { Reach::Everywhere } else { reach(value) });
        }
        let finder = AhoCorasick::new(found.keys()).expect("a list that fits in memory");
        Masker {
            finder,
            known: found.into_values().collect(),
            cells: cells.values.keys().flat_map(|v| words(v)).collect(),
            columns: cells.columns.clone(),
        }
    }

    /// Text from anywhere: labels whole private values that cannot be ordinary
    /// words, such as a full name or an address.
    pub fn mask<'a>(&self, vault: &mut Vault, text: &'a str) -> Cow<'a, str> {
        self.replace(vault, text, Reach::Everywhere)
    }

    /// The output of a command that could read private files. `seen` is all the
    /// model already knows: the command, scripts it runs, file names. Any other
    /// word or number becomes a label, so a value that was split, reversed or
    /// encoded is hidden too.
    pub fn mask_output(&self, vault: &mut Vault, text: &str, form: Form, seen: &Seen) -> String {
        let known = match form {
            Form::Text => self.text(vault, text, seen),
            Form::Table => self.replace(vault, text, Reach::PrivateTable).into_owned(),
        };
        outside_labels(vault, &known, |vault, part, out| {
            let mut from = 0;
            for m in TOKEN.find_iter(part) {
                out.push_str(&part[from..m.start()]);
                from = m.end();
                let word = m.as_str().to_lowercase();
                let private = form == Form::Table && self.cells.contains(&word) && !seen.command.contains(&word);
                // Single characters spell anything, one per line, so naming
                // them in the command does not make them known.
                let read = seen.text.contains(&word) || PROGRAM.contains(word.as_str());
                let shown = if word.chars().nth(1).is_none() {
                    form == Form::Text && read
                } else {
                    read || seen.command.contains(&word) || self.columns.contains(&word)
                };
                if shown && !private {
                    out.push_str(m.as_str());
                } else {
                    out.push_str(&vault.label(RESULT, m.as_str()));
                }
            }
            out.push_str(&part[from..]);
        })
    }

    /// A private text as the model may read it: its common words and the words it
    /// already knows from `seen`. Known values, shapes such as an address, every
    /// name nobody listed and every number of two digits or more are labeled.
    pub fn text(&self, vault: &mut Vault, text: &str, seen: &Seen) -> String {
        outside_labels(vault, text, |vault, part, out| {
            put_labels(vault, part, self.hidden(part, seen), out);
        })
    }

    fn replace<'a>(&self, vault: &mut Vault, text: &'a str, place: Reach) -> Cow<'a, str> {
        if self.hits(text, place).is_empty() {
            return Cow::Borrowed(text);
        }
        Cow::Owned(outside_labels(vault, text, |vault, part, out| {
            put_labels(vault, part, self.hits(part, place), out);
        }))
    }

    /// Start, end and kind of what a private text may not show.
    fn hidden<'a>(&'a self, text: &str, seen: &Seen) -> Vec<Span<'a>> {
        // Each with whether it joins the words next to it into one name.
        let mut found = Vec::new();
        let mut from = 0;
        let end_of_text = (text.len(), text.len(), ("", false));
        let known = self.hits(text, Reach::PrivateText).into_iter();
        for (start, end, kind) in known.map(|(s, e, k)| (s, e, (k, is_nameish(&text[s..e])))).chain([end_of_text]) {
            self.unlisted(text, from..start, seen, &mut found);
            found.push((start, end, kind));
            from = end;
        }
        found.retain(|&(start, end, _)| start < end);
        let mut names: Vec<Span> = Vec::new();
        let mut before = false;
        for (start, end, (kind, joins)) in found {
            match names.last_mut() {
                Some(last) if joins && before && matches!(&text[last.1..start], "" | " " | "'" | "’" | "-") => {
                    last.1 = end;
                    // A known part gives the whole run its kind.
                    if last.2 == NAME {
                        last.2 = kind;
                    }
                }
                _ => names.push((start, end, kind)),
            }
            before = joins;
        }
        names
    }

    /// What of `text[range]`, between known values, the model may not see: a
    /// shaped value, a number or a word nobody knows.
    fn unlisted<'a>(&'a self, text: &str, range: Range<usize>, seen: &Seen, found: &mut Vec<Hidden<'a>>) {
        let shaped = SHAPES.iter().flat_map(|(kind, shape)| {
            shape
                .find_iter(&text[range.clone()])
                .map(|m| (range.start + m.start(), range.start + m.end(), (*kind, false)))
        });
        let mut from = range.start;
        for (start, end, kind) in disjoint(shaped.collect()).into_iter().chain([(range.end, range.end, ("", false))]) {
            for piece in PIECE.find_iter(&text[from..start]) {
                let (at, to) = (from + piece.start(), from + piece.end());
                found.extend(self.unknown(text, at, to, seen).map(|kind| (at, to, kind)));
            }
            found.push((start, end, kind));
            from = end;
        }
    }

    /// The kind of label for the word or number `text[start..end]` and whether it
    /// joins the words next to it, unless the model may see it.
    fn unknown(&self, text: &str, start: usize, end: usize, seen: &Seen) -> Option<(&'static str, bool)> {
        let piece = &text[start..end];
        if piece.starts_with(char::is_numeric) {
            let digits = piece.chars().filter(|c| c.is_numeric()).count();
            return (digits >= 2 && !seen.knows(piece)).then_some((NUMBER, false));
        }
        let lower = piece.to_lowercase();
        // The end of a word the model can read: "n't", "'s".
        let ending = ["s", "t", "d", "m", "ll", "re", "ve"].contains(&lower.as_str())
            && text[..start].strip_suffix(['\'', '’']).is_some_and(|rest| rest.ends_with(char::is_alphabetic));
        // A word with a digit stuck to it is not an English word, and once the number
        // is a label a known value next to it would be found only the second time.
        let glued = text[..start].ends_with(char::is_numeric) || text[end..].starts_with(char::is_numeric);
        let common = piece.is_ascii() && words::is_word(&lower) && (piece == lower || !words::is_name(&lower));
        let column = lower.chars().nth(1).is_some() && self.columns.contains(&lower);
        if !glued && (ending || common || column || seen.knows(&lower)) {
            return None;
        }
        let name = is_nameish(piece);
        Some((if name { NAME } else { WORD }, name))
    }

    /// Start, end and kind of each value of `text` to label, the longest first.
    fn hits(&self, text: &str, place: Reach) -> Vec<(usize, usize, &str)> {
        // Every match is looked at: a long one that is part of another word
        // must not hide a shorter one that stands alone.
        let hits: Vec<_> =
            self.finder
                .find_overlapping_iter(&fold(text))
                .filter_map(|m| {
                    let (kind, reach) = &self.known[m.pattern().as_usize()];
                    (*reach <= place && stands_alone(text, m.start(), m.end(), *reach == Reach::Everywhere))
                        .then_some((m.start(), m.end(), kind.as_str()))
                })
                .collect();
        disjoint(hits)
    }
}

/// A place in a text and the kind of label it gets.
type Span<'a> = (usize, usize, &'a str);
/// A span with whether it joins the words next to it into one name.
type Hidden<'a> = (usize, usize, (&'a str, bool));

/// Of the spans that overlap, keeps the longest one at the earliest start.
fn disjoint<T>(mut spans: Vec<(usize, usize, T)>) -> Vec<(usize, usize, T)> {
    spans.sort_by_key(|&(start, end, _)| (start, Reverse(end)));
    let mut from = 0;
    spans.retain(|&(start, end, _)| {
        let free = start >= from;
        if free {
            from = end;
        }
        free
    });
    spans
}

/// Puts a label of the vault in place of each span of `part`.
fn put_labels(vault: &mut Vault, part: &str, spans: Vec<Span>, out: &mut String) {
    let mut from = 0;
    for (start, end, kind) in spans {
        out.push_str(&part[from..start]);
        // The text as it is here, so that it comes back exactly.
        out.push_str(&vault.label(kind, &part[start..end]));
        from = end;
    }
    out.push_str(&part[from..]);
}

/// Whether a word starts with a capital or has a letter outside ASCII: it may be
/// a name, and a name has several words.
fn is_nameish(word: &str) -> bool {
    word.starts_with(char::is_uppercase) || !word.is_ascii()
}

/// A value of several words or with a digit or `@` in it is no ordinary word.
fn reach(value: &str) -> Reach {
    let chars = value.chars().count();
    let telling = value.contains(|c: char| c.is_whitespace() || c.is_ascii_digit() || c == '@');
    match chars {
        MIN_OUTSIDE.. if telling => Reach::Everywhere,
        MIN_IN_TEXT.. => Reach::PrivateText,
        _ => Reach::PrivateTable,
    }
}

/// Runs `change` on the parts of `text` between the labels of this vault.
fn outside_labels(vault: &mut Vault, text: &str, mut change: impl FnMut(&mut Vault, &str, &mut String)) -> String {
    // A text may already hold something shaped like a label. It must not come to
    // stand for another value, or the text would not come back as it was.
    for c in LABEL.captures_iter(text) {
        if !vault.stored.labels.contains_key(&c[1]) {
            count(&mut vault.last, &c[1]);
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for c in LABEL.captures_iter(text) {
        if !vault.stored.labels.contains_key(&c[1]) {
            continue;
        }
        let label = c.get(0).expect("the whole match");
        change(vault, &text[from..label.start()], &mut out);
        out.push_str(label.as_str());
        from = label.end();
    }
    change(vault, &text[from..], &mut out);
    out
}

static PROGRAM: LazyLock<HashSet<&str>> = LazyLock::new(|| PROGRAM_WORDS.split_whitespace().collect());

/// The words the model already knows when it reads a command's output.
#[derive(Debug, Default)]
pub struct Seen {
    command: HashSet<String>,
    text: HashSet<String>,
}

impl Seen {
    /// The command line, as the model wrote it.
    pub fn command(&mut self, text: &str) {
        self.command.extend(words(text));
    }

    /// Anything else the model may read: a script it runs, a path, or a private
    /// text after [`Masker::text`].
    pub fn text(&mut self, text: &str) {
        self.text.extend(words(text));
    }

    /// Whether the model knows `word`, in lower case. A single character spells
    /// anything, so naming it in the command does not make it known.
    fn knows(&self, word: &str) -> bool {
        PROGRAM.contains(word)
            || self.text.contains(word)
            || (word.chars().nth(1).is_some() && self.command.contains(word))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "id,name,email,iban,balance,note\n\
        1,Marta Vexley,marta.vexley@example.com,DE89370400440532013000,1840.50,line\n\
        2,Oren Talbrook,oren@example.com,DE12500105170648489890,92.10,paid\n\
        3,$(touch pwned),x'; rm -rf .@example.com,DE75512108001245126199,27310.00,paid\n";

    fn setup() -> (Masker, Vault) {
        let mut cells = Cells::default();
        cells.read("customers.csv", TABLE);
        let vault = Vault::default();
        (Masker::new(&cells, &vault), vault)
    }

    fn strict(command: &str, output: &str) -> (String, Vault) {
        let (m, mut v) = setup();
        let mut seen = Seen::default();
        seen.command(command);
        let out = m.mask_output(&mut v, output, Form::Table, &seen);
        (out, v)
    }

    #[test]
    fn a_table_shows_its_columns_and_nothing_else() {
        let (out, v) = strict("cat customers.csv", TABLE);
        assert!(
            out.starts_with(
                "id,name,email,iban,balance,note\n[[ID_1]],[[NAME_1]],[[EMAIL_1]],[[IBAN_1]],[[BALANCE_1]],[[NOTE_1]]\n"
            ),
            "{out}"
        );
        for cell in TABLE.lines().skip(1).flat_map(|l| l.split(',')).filter(|c| c.len() > 1) {
            assert!(!out.contains(cell), "{cell} in {out}");
        }
        assert_eq!(v.reveal(&out, as_is), TABLE);
    }

    #[test]
    fn a_value_cannot_be_smuggled_out_in_another_form() {
        for leak in
            ["M a r t a", "yelxeV", "4d61727461", "TWFydGEgVmV4bGV5", "marta-vexley", "MARTA", "1840", "3", "Mar\nta"]
        {
            let (out, _) = strict("python3 -c '...'", leak);
            let left: String = LABEL.replace_all(&out, "").chars().filter(|c| c.is_alphanumeric()).collect();
            // Only the English word "a" is a program word.
            assert!(left.chars().all(|c| c == 'a'), "{leak} gave {out}");
        }
    }

    #[test]
    fn output_the_model_wrote_itself_stays_readable() {
        let (out, _) = strict("python3 -c 'print(\"highest balance\", x)'", "highest balance 27310.00");
        assert_eq!(out, "highest balance [[BALANCE_1]]");
        let (out, _) = strict("x", "Traceback (most recent call last):\nKeyError");
        assert_eq!(out, "Traceback (most recent call last):\nKeyError");
        // A cell wins over a program word.
        assert_eq!(strict("x", "line").0, "[[NOTE_1]]");
    }

    #[test]
    fn a_text_keeps_its_wording() {
        let (m, mut v) = setup();
        let letter = "Dear Ms Vexley, MARTA VEXLEY owes 92.10. Write to kim@corp.example or +49 170 1234567.";
        let out = m.text(&mut v, letter, &Seen::default());
        assert_eq!(out, "Dear Ms [[NAME_1]], [[NAME_2]] owes [[BALANCE_1]]. Write to [[EMAIL_1]] or [[PHONE_1]].");
        assert_eq!(v.reveal(&out, as_is), letter);
        let mut seen = Seen::default();
        seen.text(&out);
        assert_eq!(m.mask_output(&mut v, letter, Form::Text, &seen), out);
        assert_eq!(m.mask_output(&mut v, "yelxeV", Form::Text, &seen), "[[WORD_1]]");
    }

    fn private_text(table: &str, command: &str, text: &str) -> (String, Vault) {
        let mut cells = Cells::default();
        cells.read("c.csv", table);
        let mut vault = Vault::default();
        let masker = Masker::new(&cells, &vault);
        let mut seen = Seen::default();
        seen.command(command);
        let out = masker.text(&mut vault, text, &seen);
        assert_eq!(vault.reveal(&out, as_is), text);
        (out, vault)
    }

    #[test]
    fn a_name_and_an_amount_nobody_listed_are_labeled() {
        let (out, _) =
            private_text(TABLE, "cat letter.txt", "Ravi O'Pamiriw owed 98640.54 to Oren Zemebiw and 王刚娟.");
        assert_eq!(out, "[[NAME_1]] owed [[NUMBER_1]] to [[NAME_2]] and [[NAME_3]].");
        // The same name twice is the same label.
        let (out, _) = private_text("", "cat a.txt", "Zemebiw met Zemebiw, zemebiw not.");
        assert_eq!(out, "[[NAME_1]] met [[NAME_1]], [[WORD_1]] not.");
    }

    #[test]
    fn neighbouring_name_words_are_one_value() {
        let (out, v) =
            private_text("id,name\n1,Emre Müller-Disulix\n", "cat a.txt", "Dear Emre Müller-Disulix, hello.");
        assert_eq!(out, "Dear [[NAME_1]], hello.");
        let (again, w) = private_text("", "cat a.txt", "Dear Emre Müller-Disulix, hello.");
        assert_eq!(again, out);
        assert_eq!(v.reveal("[[NAME_1]]", as_is), w.reveal("[[NAME_1]]", as_is));
        // A word of the table inside a run labels the whole run.
        let (out, _) =
            private_text(TABLE, "cat a.txt", "Oren Zemebiw-Xyl signed. Oren's note. Then Oren Talbrook left.");
        assert_eq!(out, "[[NAME_1]] signed. [[NAME_2]]'s note. Then [[NAME_3]] left.");
        // A common word between two names ends the run.
        let (out, _) = private_text("", "cat a.txt", "Zemebiw and Qorvix, Uvlon  Pelx");
        assert_eq!(out, "[[NAME_1]] and [[NAME_2]], [[NAME_3]]  [[NAME_4]]");
    }

    #[test]
    fn numbers_are_one_value_and_a_digit_stays() {
        let (out, _) =
            private_text("", "cat a.txt", "On 2026-12-13 at 12:30 she paid 1,840.50 or 1.840,50 for 5 items, 3.5 kg.");
        assert_eq!(
            out,
            "On [[NUMBER_1]] at [[NUMBER_2]] she paid [[NUMBER_3]] or [[NUMBER_4]] for 5 items, [[NUMBER_5]] [[WORD_1]]."
        );
    }

    #[test]
    fn a_word_with_a_digit_stuck_to_it_is_labeled() {
        // Known limit: "5th" and "10am" lose their ending, and "5" stays.
        let (out, _) = private_text("", "cat a.txt", "On the 5th, at 10am, abc123.");
        assert_eq!(out, "On the 5[[WORD_1]], at [[NUMBER_1]][[WORD_2]], [[WORD_3]][[NUMBER_2]].");
    }

    #[test]
    fn a_capital_hides_a_word_that_is_a_name() {
        let (out, _) =
            private_text("", "cat a.txt", "I will go. Will is here. Mark the page. On Monday, in May. grace");
        assert_eq!(out, "I will go. [[NAME_1]] is here. [[NAME_2]] the page. On Monday, in May. grace");
        let (out, _) =
            private_text("", "cat a.txt", "WILL we? The MEETING is NOW. Müller said it's fine, don't worry.");
        assert_eq!(out, "[[NAME_1]] we? The MEETING is NOW. [[NAME_2]] said it's fine, don't worry.");
    }

    #[test]
    fn what_the_model_already_knows_stays_visible() {
        let (out, _) = private_text("", "python3 count.py Zemebiw", "Zemebiw and Qorvix, total 12");
        assert_eq!(out, "Zemebiw and [[NAME_1]], total [[NUMBER_1]]");
        let (m, mut v) = setup();
        let mut seen = Seen::default();
        seen.text("def Count(x): return 12 + Zemebiw");
        assert_eq!(m.text(&mut v, "Count(x) Zemebiw 12 Qorvix y", &seen), "Count(x) Zemebiw 12 [[NAME_1]] [[WORD_1]]");
    }

    #[test]
    fn an_ordinary_letter_stays_readable() {
        let (out, _) = private_text(
            "",
            "cat a.txt",
            "Dear team, thank you for your email. The invoice is due on Monday. Best regards, OK? Re: contract",
        );
        assert_eq!(
            out,
            "Dear team, thank you for your email. The invoice is due on Monday. Best regards, OK? Re: contract"
        );
    }

    #[test]
    fn ordinary_words_stay_outside_private_files() {
        let (m, mut v) = setup();
        let code = "if note == 'paid': balance = 92.10 # Marta";
        assert_eq!(m.mask(&mut v, code), code);
        assert_eq!(m.mask(&mut v, "cc Marta Vexley"), "cc [[NAME_1]]");
        assert_eq!(m.mask(&mut v, "Marta Vexleyson"), "Marta Vexleyson");
        v.add("NAME", "Bo");
        let m = Masker::new(&Cells::default(), &v);
        assert_eq!(m.mask(&mut v, "Bo and Bob"), "[[NAME_2]] and Bob");
    }

    #[test]
    fn hostile_values_do_not_reach_a_shell() {
        let (m, mut v) = setup();
        let out = m.mask(&mut v, "$(touch pwned)").into_owned();
        assert_eq!(v.reveal(&out, in_shell), out);
        assert_eq!(v.reveal(&out, as_is), "$(touch pwned)");
        for bad in ["-rf", "a;b", "a'b", "a\"b", "a`b", "a\nb", "a$b", "a|b", "a/b", "a*b", ""] {
            assert!(in_shell(bad).is_none(), "{bad:?}");
        }
        assert_eq!(in_json("a\"b\n").unwrap(), "a\\\"b\\n");
    }

    #[test]
    fn a_hostile_name_is_not_filled_into_a_script() {
        let (m, mut v) = setup();
        let out = m.mask(&mut v, "$(touch pwned)").into_owned();
        for script in ["run.sh", "page.html", "Makefile", ".bashrc", "a.py"] {
            assert_eq!(v.reveal(&out, in_file(script)), out, "{script}");
        }
        assert_eq!(v.reveal(&out, in_file("Letter.TXT")), "$(touch pwned)");
        assert_eq!(v.reveal(&out, in_file("a.json")), "$(touch pwned)");
    }

    #[test]
    fn a_vault_survives_being_saved() {
        let mut v = Vault::default();
        let a = v.label("Kunden-Name", "Ada");
        assert_eq!(a, "[[KUNDEN_NAME_1]]");
        let mut w: Vault = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
        assert_eq!(w.label("other", "Ada"), a);
        assert_eq!(w.label("Kunden-Name", "Eve"), "[[KUNDEN_NAME_2]]");
        assert!(w.holds_label("x [[KUNDEN_NAME_1]]") && !w.holds_label("[[LINK_1]]"));
        assert_eq!(w.reveal("[[LINK_1]]", as_is), "[[LINK_1]]");
    }

    #[test]
    fn a_table_without_a_header_shows_nothing() {
        let mut c = Cells::default();
        c.read("x.csv", "Ada Lovelace;1815;ada@example.com\n");
        assert!(c.columns.is_empty() && c.values.contains_key("Ada Lovelace"));
        assert_eq!(Form::of("x.xlsx"), Form::Table);
        assert_eq!(Form::of("NOTES"), Form::Text);
        assert_eq!(Form::of(".hidden"), Form::Text);
    }
}
