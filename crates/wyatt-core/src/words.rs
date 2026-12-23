//! The English words a private text may show. Both lists are sorted, one word per
//! line, and made by `words/make.py`; a binary search needs no table in memory.

/// SCOWL, lowercase ASCII, and a few of our own.
static WORDS: &str = include_str!("../words/words.txt");
/// The words of `WORDS` that are also a common first or last name.
static NAMES: &str = include_str!("../words/names.txt");

/// Whether `word`, in lower case, is an ordinary English word.
pub fn is_word(word: &str) -> bool {
    listed(WORDS, word)
}

/// Whether `word`, in lower case, is also a common name, so that it is hidden
/// when it starts with a capital.
pub fn is_name(word: &str) -> bool {
    listed(NAMES, word)
}

fn listed(list: &str, word: &str) -> bool {
    let (mut low, mut high) = (0, list.len());
    // Both ends are always the start of a line.
    while low < high {
        let middle = (low + high) / 2;
        let start = list[low..middle].rfind('\n').map_or(low, |i| low + i + 1);
        let end = list[middle..high].find('\n').map_or(high, |i| middle + i);
        match list[start..end].cmp(word) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => low = (end + 1).min(high),
            std::cmp::Ordering::Greater => high = start,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_word_is_found_and_nothing_else() {
        for list in [WORDS, NAMES] {
            assert!(list.lines().is_sorted() && list.ends_with('\n'));
            assert!(list.lines().all(|w| listed(list, w)));
        }
        assert!(is_word("will") && is_word("a") && is_word("monday") && is_word("table"));
        assert!(is_name("will") && !is_name("monday") && !is_name("table"));
        for not in ["", "zemebiw", "aa", "zzzz", "wil", "willx", "\n", "b", "Will"] {
            assert!(!is_word(not), "{not:?}");
        }
    }
}
