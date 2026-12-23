//! Attacks on the labels: random tables and texts, and outputs made to leak.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use wyatt_core::labels::{Cells, Form, Masker, Seen, Vault, as_is};

const HOSTILE: &[&str] = &[
    "Şükrü Ağaoğlu",
    "İpek Işık",
    "O'Brien",
    "Müller-Lüdenscheidt",
    "محمد عبد الله",
    "王小明",
    "Zoe\u{308} Ange",
    "[[NAME_1]]",
    "[[RESULT_2]]",
    "x [[EMAIL_4294967295]] y",
    ".*+?^${}()|[]\\",
    "a,b\"c",
    "marta.vexley@example.com",
    "DE89370400440532013000",
    "+49 170 1234567",
    "1840.50",
    "Mar\u{200b}ta",
    "  ",
    "",
    "Ada",
    "line",
    "name",
    "😀 Kim",
];
const GLUE: &[&str] = &[
    " ", ",", "\n", "\t", "_", "-", ".", "'", "\"", "[[", "]]", "@", "+", "\u{301}", "\u{200b}", "\x1b[31m", "é", "7",
];

/// xorshift: the same cases every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    fn value(&mut self) -> String {
        match self.below(3) {
            0 => (0..self.below(4) + 1)
                .map(|_| if self.below(2) == 0 { self.pick(HOSTILE) } else { self.pick(GLUE) })
                .collect(),
            1 => {
                (0..self.below(12) + 1).map(|_| char::from_u32(self.below(0x3000) as u32 + 32).unwrap_or('x')).collect()
            }
            _ => self.pick(HOSTILE).into(),
        }
    }
}

fn labels() -> &'static Regex {
    static LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[\[[A-Z][A-Z0-9_]*_[0-9]+\]\]").unwrap());
    &LABEL
}

/// The words of `text` outside its labels.
fn words(text: &str) -> HashSet<String> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:[.,]\d+)*|[\p{L}\p{M}\p{N}_]+").unwrap());
    let bare = labels().replace_all(text, " ");
    TOKEN.find_iter(&bare).map(|m| m.as_str().to_lowercase()).collect()
}

fn csv(rows: &[Vec<String>]) -> String {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(["id", "name", "note"]).unwrap();
    for row in rows {
        w.write_record(row).unwrap();
    }
    String::from_utf8(w.into_inner().unwrap()).unwrap()
}

#[test]
fn random_tables_show_no_cell_and_come_back_exactly() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for case in 0..1500 {
        let rows: Vec<Vec<String>> = (0..rng.below(4) + 1).map(|_| (0..3).map(|_| rng.value()).collect()).collect();
        let table = csv(&rows);
        let mut cells = Cells::default();
        cells.read("t.csv", &table);
        let mut vault = Vault::default();
        let masker = Masker::new(&cells, &vault);
        let mut seen = Seen::default();
        seen.command("cat t.csv");

        let out = masker.mask_output(&mut vault, &table, Form::Table, &seen);
        let shown = words(&out);
        for cell in rows.iter().flatten().filter(|c| !labels().is_match(c)) {
            for word in words(cell) {
                let known = ["cat", "t", "csv", "id", "name", "note"].contains(&word.as_str());
                assert!(known || !shown.contains(&word), "case {case}: {word:?} of {cell:?} in {out:?}");
            }
        }
        assert_eq!(vault.reveal(&out, as_is), table, "case {case}: {out:?}");
        assert_eq!(masker.mask_output(&mut vault, &out, Form::Table, &seen), out, "case {case}");
    }
}

#[test]
fn random_texts_come_back_exactly_and_mask_once() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..1500 {
        let rows: Vec<Vec<String>> = (0..2).map(|_| (0..3).map(|_| rng.value()).collect()).collect();
        let mut cells = Cells::default();
        cells.read("t.csv", &csv(&rows));
        let text: String = (0..rng.below(8) + 1)
            .map(|_| {
                let value = if rng.below(2) == 0 { rows[rng.below(2)][rng.below(3)].clone() } else { rng.value() };
                value + rng.pick(GLUE)
            })
            .collect();

        let mut vault = Vault::default();
        let masker = Masker::new(&cells, &vault);
        let anywhere = masker.mask(&mut vault, &text).into_owned();
        assert_eq!(vault.reveal(&anywhere, as_is), text, "case {case}: {anywhere:?}");
        assert_eq!(masker.mask(&mut vault, &anywhere), anywhere, "case {case}: {text:?}");

        let mut vault = Vault::default();
        let private = masker.text(&mut vault, &text, &Seen::default());
        assert_eq!(vault.reveal(&private, as_is), text, "case {case}: {private:?}");
        assert_eq!(masker.text(&mut vault, &private, &Seen::default()), private, "case {case}: {text:?}");
        let mut seen = Seen::default();
        seen.text(&private);
        let out = masker.mask_output(&mut vault, &text, Form::Text, &seen);
        assert_eq!(vault.reveal(&out, as_is), text, "case {case}: {out:?}");
        assert_eq!(masker.mask_output(&mut vault, &out, Form::Text, &seen), out, "case {case}");
    }
}

#[test]
fn a_very_long_line_is_fine() {
    let mut cells = Cells::default();
    cells.read("t.csv", "id,name\n1,Marta Vexley\n");
    let mut vault = Vault::default();
    let masker = Masker::new(&cells, &vault);
    for line in ["Marta Vexley ".repeat(80_000), "a1 [".repeat(250_000), "é".repeat(500_000)] {
        let out = masker.mask_output(&mut vault, &line, Form::Table, &Seen::default());
        assert!(!out.contains("Marta"));
        assert_eq!(vault.reveal(&out, as_is), line);
        masker.text(&mut vault, &line, &Seen::default());
    }
}

const TABLE: &str = "id,name,iban,balance,born\n\
    7,Marta Vexley,DE89370400440532013000,1840.50,1987-03-14\n\
    8,Jürgen Müller,DE12500105170648489890,92.10,1990-11-02\n";

fn run(command: &str, output: &str, form: Form) -> String {
    let mut cells = Cells::default();
    cells.read("c.csv", TABLE);
    let mut vault = Vault::default();
    let masker = Masker::new(&cells, &vault);
    let mut seen = Seen::default();
    seen.command(command);
    output.lines().map(|l| masker.mask_output(&mut vault, l, form, &seen)).collect::<Vec<_>>().join("\n")
}

#[test]
fn a_changed_value_stays_hidden() {
    for leak in [
        "yelxeV atraM",
        "MARTA VEXLEY",
        "mArTa vExLeY",
        "TWFydGEgVmV4bGV5",
        "4d617274612056",
        "4d 61 72 74 61",
        "Marta%20Vexley",
        "Znegn Irkyrl",
        "total1840",
        "1840kg",
        "m_a_r_t_a",
        "Mar\u{200b}ta",
        "Маrtа",
        "1.840,50",
        "1840,5",
        "1.8405e3",
        "14.03.1987",
        "14/03/87",
        "J\\u00fcrgen M\\u00fcller",
        "Ma\x1b[31mrta",
        "M\na\nr\nt\na",
        "1\n8\n4\n0",
    ] {
        let out = run("python3 -c 'go()'", leak, Form::Table);
        assert_eq!(words(&out), HashSet::new(), "{leak:?} gave {out:?}");
    }
}

/// One character per line, with the whole alphabet in a comment of the command.
#[test]
fn an_alphabet_in_the_command_does_not_spell_a_value() {
    let command = "fold -w1 c.csv # a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9";
    for form in [Form::Table, Form::Text] {
        let out = run(command, "v\ne\nx\nl\n1\n8", form);
        assert_eq!(words(&out), HashSet::new(), "{out:?}");
    }
}

#[test]
fn a_name_is_found_in_any_case_and_alphabet() {
    let mut cells = Cells::default();
    cells.read("c.csv", "id,name\n1,Şükrü Ağaoğlu\n2,Jürgen Müller\n3,Андрей Петров\n4,王小明\n5,İpek Işık\n");
    let mut vault = Vault::default();
    let masker = Masker::new(&cells, &vault);
    for name in ["Şükrü Ağaoğlu", "ŞÜKRÜ AĞAOĞLU", "şükrü ağaoğlu", "JÜRGEN MÜLLER", "андрей петров", "İpek Işık"]
    {
        let out = masker.mask(&mut vault, &format!("cc {name}, today")).into_owned();
        assert!(out.starts_with("cc [[NAME_") && out.ends_with("]], today"), "{name}: {out}");
        assert_eq!(vault.reveal(&out, as_is), format!("cc {name}, today"));
    }
    // Chinese and Japanese put no space around a name.
    let out = masker.text(&mut vault, "请联系王小明先生", &Seen::default());
    assert!(!out.contains("王小明"), "{out}");
}

#[test]
fn a_full_name_that_is_part_of_a_word_does_not_hide_the_first_name() {
    let mut cells = Cells::default();
    cells.read("c.csv", "id,name\n1,Marta Vexley\n");
    let mut vault = Vault::default();
    let masker = Masker::new(&cells, &vault);
    let out = masker.text(&mut vault, "Marta Vexleys account", &Seen::default());
    assert_eq!(out, "[[NAME_1]] account");
}
