//! The English word list of BIP-39, which the phrases use, as defined in the specification of phrases.
//!
//! The list is read from `data/english.txt` when the crate is compiled. Words of a phrase are secret, so
//! a lookup reads every word of the list and compares in constant time through `subtle`, as required by
//! CORE-103.

use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// Number of words in the list.
pub(crate) const COUNT: usize = 2048;

/// Length of the longest word in bytes.
pub(crate) const MAX_LEN: usize = 8;

/// Fills the bytes of a word after its last letter. It never occurs in UTF-8, so no padded input
/// equals a padded word unless the input is that word.
const PAD: u8 = 0xff;

/// The words in the order of the list, each padded with [`PAD`] to [`MAX_LEN`] bytes.
static WORDS: [[u8; MAX_LEN]; COUNT] = parse(include_bytes!("../data/english.txt"));

/// Reads the list while the crate is compiled. The build fails unless the file has exactly [`COUNT`]
/// lines, each of 3 to [`MAX_LEN`] lowercase ASCII letters followed by `0x0a`.
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated during compilation, where an index out of range fails the build"
)]
const fn parse(file: &[u8]) -> [[u8; MAX_LEN]; COUNT] {
    let mut words = [[PAD; MAX_LEN]; COUNT];
    let mut i = 0;
    let mut word = 0;
    let mut len = 0;
    while i < file.len() {
        let byte = file[i];
        if byte == b'\n' {
            assert!(len >= 3, "a word of the list is shorter than 3 letters");
            word += 1;
            len = 0;
        } else {
            assert!(
                byte.is_ascii_lowercase(),
                "a word of the list has a character other than a-z"
            );
            words[word][len] = byte;
            len += 1;
        }
        i += 1;
    }
    assert!(word == COUNT && len == 0, "the list does not have 2048 lines");
    words
}

/// Returns the number of `word` in the list, or `None` if it is not in the list.
pub(crate) fn index(word: &str) -> Option<u16> {
    if word.len() > MAX_LEN {
        return None;
    }
    let mut padded = Zeroizing::new([PAD; MAX_LEN]);
    for (p, b) in padded.iter_mut().zip(word.as_bytes()) {
        *p = *b;
    }
    let mut found = subtle::Choice::from(0);
    let mut number = Zeroizing::new(0u16);
    for (i, w) in (0u16..).zip(WORDS.iter()) {
        let equal = padded.as_slice().ct_eq(w.as_slice());
        number.conditional_assign(&i, equal);
        found |= equal;
    }
    bool::from(found).then_some(*number)
}

/// Appends the word with number `number` to `text`. Numbers from 2048 append nothing.
pub(crate) fn push_word(number: u16, text: &mut alloc::string::String) {
    let mut word = Zeroizing::new([PAD; MAX_LEN]);
    for (i, w) in (0u16..).zip(WORDS.iter()) {
        let selected = number.ct_eq(&i);
        for (o, b) in word.iter_mut().zip(w) {
            o.conditional_assign(b, selected);
        }
    }
    // The length of a phrase depends on its words. It is shown to the owner right after.
    for b in word.iter().take_while(|b| **b != PAD) {
        text.push(char::from(*b));
    }
}

#[cfg(test)]
mod tests {
    use super::{COUNT, MAX_LEN, PAD, WORDS, index, push_word};
    use alloc::string::String;
    use alloc::vec::Vec;
    use sha2::{Digest, Sha256};

    fn word(n: usize) -> &'static str {
        let w = &WORDS[n];
        core::str::from_utf8(&w[..w.iter().position(|b| *b == PAD).unwrap_or(MAX_LEN)]).unwrap()
    }

    /// The check of the copy of the list that the specification requires.
    #[test]
    fn matches_the_hash_of_the_specification() {
        let mut hash = Sha256::new();
        for n in 0..COUNT {
            hash.update(word(n));
            hash.update(b"\n");
        }
        let expected = crate::tests::hex("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
        assert_eq!(hash.finalize().as_slice(), expected);
        assert_eq!(
            (word(0), word(256), word(511), word(2047)),
            ("abandon", "cactus", "divide", "zoo")
        );
    }

    #[test]
    fn words_have_3_to_8_letters_and_unique_first_four_letters() {
        let mut prefixes: Vec<&str> = (0..COUNT).map(|n| &word(n)[..4.min(word(n).len())]).collect();
        assert!((0..COUNT).all(|n| (3..=8).contains(&word(n).len())));
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(prefixes.len(), COUNT);
    }

    #[test]
    fn index_and_push_word_are_inverse() {
        for n in 0..COUNT {
            let mut text = String::new();
            push_word(n as u16, &mut text);
            assert_eq!(text, word(n));
            assert_eq!(index(&text), Some(n as u16));
        }
    }

    #[test]
    fn other_words_are_not_in_the_list() {
        for w in [
            "",
            "a",
            "abando",
            "abandons",
            "Abandon",
            "ABANDON",
            "abandon ",
            " zoo",
            "zoo\0",
            "zoozoozoo",
            "żółw",
        ] {
            assert_eq!(index(w), None, "{w}");
        }
        let mut text = String::new();
        push_word(2048, &mut text);
        assert_eq!(text, "");
    }
}
