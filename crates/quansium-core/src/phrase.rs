//! Backup phrase and recovery phrase, as defined in the specification of phrases.
//!
//! A phrase is 25 words of the BIP-39 list that encode `B = version || secret || checksum`: 3 bits of
//! version 1, the 256 bits of the secret and 16 bits of `SHA-256(label || u8(version) || secret)`, where
//! the label names the kind of the phrase.

use alloc::string::String;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::secret::{LEN, MasterSecret, RecoverySecret};
use crate::{Error, labels, random, wordlist};

/// Number of words of a phrase.
const WORDS: usize = 25;

/// Version of the format of phrases.
const VERSION: u8 = 1;

/// Length of the longest phrase in bytes: 25 words of 8 letters and 24 spaces.
const MAX_LEN: usize = WORDS * wordlist::MAX_LEN + WORDS - 1;

/// How often generation draws a new secret before it gives up. A working source gives a secret that
/// must be discarded once in 65,536 draws, so eight in a row mark a broken source.
const ATTEMPTS: usize = 8;

/// A new backup phrase or recovery phrase, to be shown to the owner once.
///
/// It erases its memory when it is dropped and implements neither `Debug`, `Display` nor `Clone`, as
/// required by CORE-102:
///
/// ```compile_fail,E0599
/// fn copy(phrase: &quansium_core::Phrase) -> quansium_core::Phrase {
///     phrase.clone()
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn print(phrase: &quansium_core::Phrase) -> String {
///     format!("{phrase:?}")
/// }
/// ```
pub struct Phrase(Zeroizing<String>);

impl Phrase {
    /// Returns the 25 words of the phrase, separated by single spaces.
    ///
    /// Whoever knows a backup phrase controls the accounts, and whoever knows a recovery phrase can start
    /// their recovery. A copy of the text is not erased by this type.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Kind of a phrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Backup phrase, which encodes the master secret.
    Backup,
    /// Recovery phrase, which encodes the recovery secret.
    Recovery,
}

impl Kind {
    /// Label of the checksum of the kind.
    const fn label(self) -> &'static [u8; labels::LEN] {
        match self {
            Self::Backup => labels::BACKUP_PHRASE,
            Self::Recovery => labels::RECOVERY_PHRASE,
        }
    }

    /// The other kind.
    const fn other(self) -> Self {
        match self {
            Self::Backup => Self::Recovery,
            Self::Recovery => Self::Backup,
        }
    }
}

impl MasterSecret {
    /// Generates a master secret from the random source of the operating system or browser, and returns
    /// it with its backup phrase.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the random source fails.
    pub fn generate() -> Result<(Self, Phrase), Error> {
        let (secret, phrase) = generate(Kind::Backup, random::fill)?;
        Ok((Self::from_bytes(*secret), phrase))
    }

    /// Restores a master secret from its backup phrase.
    ///
    /// The phrase must be in lowercase, with its words separated by single spaces, as the extension
    /// passes it.
    ///
    /// # Errors
    ///
    /// The error of the first check of the specification that the phrase fails, in this order:
    /// [`Error::OtherWalletPhrase`], [`Error::InvalidWordCount`], [`Error::UnknownWord`],
    /// [`Error::UnknownPhraseVersion`], [`Error::MistypedPhrase`] or [`Error::AmbiguousPhrase`], and
    /// [`Error::UnexpectedRecoveryPhrase`] for a recovery phrase.
    pub fn from_backup_phrase(phrase: &str) -> Result<Self, Error> {
        match parse(phrase)? {
            (Kind::Backup, secret) => Ok(Self::from_bytes(*secret)),
            (Kind::Recovery, _) => Err(Error::UnexpectedRecoveryPhrase),
        }
    }
}

impl RecoverySecret {
    /// Generates a recovery secret from the random source of the operating system or browser, and
    /// returns it with its recovery phrase.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the random source fails.
    pub fn generate() -> Result<(Self, Phrase), Error> {
        let (secret, phrase) = generate(Kind::Recovery, random::fill)?;
        Ok((Self::from_bytes(*secret), phrase))
    }

    /// Restores a recovery secret from its recovery phrase.
    ///
    /// The phrase must be in lowercase, with its words separated by single spaces, as the extension
    /// passes it.
    ///
    /// # Errors
    ///
    /// The error of the first check of the specification that the phrase fails, in this order:
    /// [`Error::OtherWalletPhrase`], [`Error::InvalidWordCount`], [`Error::UnknownWord`],
    /// [`Error::UnknownPhraseVersion`], [`Error::MistypedPhrase`] or [`Error::AmbiguousPhrase`], and
    /// [`Error::UnexpectedBackupPhrase`] for a backup phrase.
    pub fn from_recovery_phrase(phrase: &str) -> Result<Self, Error> {
        match parse(phrase)? {
            (Kind::Recovery, secret) => Ok(Self::from_bytes(*secret)),
            (Kind::Backup, _) => Err(Error::UnexpectedBackupPhrase),
        }
    }
}

/// Generates a secret of `kind` with bytes from `fill`, and its phrase.
fn generate(
    kind: Kind,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<(Zeroizing<[u8; LEN]>, Phrase), Error> {
    let mut secret = Zeroizing::new([0; LEN]);
    for _ in 0..ATTEMPTS {
        fill(secret.as_mut_slice())?;
        // A secret with equal checksums under both labels is discarded, so no generated phrase is valid
        // as both kinds.
        let own = Zeroizing::new(checksum(kind.label(), &secret));
        let other = Zeroizing::new(checksum(kind.other().label(), &secret));
        if !bool::from(own.as_slice().ct_eq(other.as_slice())) {
            let phrase = encode(kind, &secret);
            return Ok((secret, phrase));
        }
    }
    Err(Error::RandomSource)
}

/// Encodes `secret` as a phrase of `kind`.
pub(crate) fn encode(kind: Kind, secret: &[u8; LEN]) -> Phrase {
    let check = Zeroizing::new(checksum(kind.label(), secret));
    let mut bits = (0..3)
        .rev()
        .map(|i| (u16::from(VERSION) >> i) & 1)
        .chain(bits_of(secret))
        .chain(bits_of(check.as_slice()));
    let mut numbers = Zeroizing::new([0; WORDS]);
    for number in numbers.iter_mut() {
        *number = take(&mut bits, 11);
    }
    let mut text = Zeroizing::new(String::with_capacity(MAX_LEN));
    for (i, number) in numbers.iter().enumerate() {
        if i > 0 {
            text.push(' ');
        }
        wordlist::push_word(*number, &mut text);
    }
    Phrase(text)
}

/// Checks `phrase` in the order of the specification, and returns its kind and secret.
fn parse(phrase: &str) -> Result<(Kind, Zeroizing<[u8; LEN]>), Error> {
    if is_bip39(phrase) {
        return Err(Error::OtherWalletPhrase);
    }
    if phrase.split(' ').count() != WORDS {
        return Err(Error::InvalidWordCount);
    }
    let mut numbers = Zeroizing::new([0; WORDS]);
    for (number, word) in numbers.iter_mut().zip(phrase.split(' ')) {
        *number = wordlist::index(word).ok_or(Error::UnknownWord)?;
    }
    let mut bits = numbers
        .iter()
        .flat_map(|n| (0..11).rev().map(move |i| (n >> i) & 1));
    let version = take(&mut bits, 3);
    let mut secret = Zeroizing::new([0; LEN]);
    for byte in secret.iter_mut() {
        *byte = low_byte(take(&mut bits, 8));
    }
    let mut check = Zeroizing::new([0; 2]);
    for byte in check.iter_mut() {
        *byte = low_byte(take(&mut bits, 8));
    }
    if version != u16::from(VERSION) {
        return Err(Error::UnknownPhraseVersion);
    }
    let backup = check.as_slice().ct_eq(&checksum(Kind::Backup.label(), &secret));
    let recovery = check.as_slice().ct_eq(&checksum(Kind::Recovery.label(), &secret));
    match (bool::from(backup), bool::from(recovery)) {
        (true, false) => Ok((Kind::Backup, secret)),
        (false, true) => Ok((Kind::Recovery, secret)),
        (false, false) => Err(Error::MistypedPhrase),
        (true, true) => Err(Error::AmbiguousPhrase),
    }
}

/// Whether `phrase` has 12, 15, 18, 21 or 24 words of the list and a valid checksum of BIP-39.
fn is_bip39(phrase: &str) -> bool {
    let count = phrase.split(' ').count();
    if !matches!(count, 12 | 15 | 18 | 21 | 24) {
        return false;
    }
    let mut numbers = Zeroizing::new([0; 24]);
    for (number, word) in numbers.iter_mut().zip(phrase.split(' ')) {
        let Some(n) = wordlist::index(word) else {
            return false;
        };
        *number = n;
    }
    // Every 3 words carry 32 bits of entropy and 1 bit of checksum.
    let entropy_len = count / 3 * 4;
    let checksum_len = count / 3;
    let mut bits = numbers
        .iter()
        .flat_map(|n| (0..11).rev().map(move |i| (n >> i) & 1));
    let mut entropy = Zeroizing::new([0; 32]);
    for byte in entropy.iter_mut().take(entropy_len) {
        *byte = low_byte(take(&mut bits, 8));
    }
    let check = take(&mut bits, checksum_len);
    let Some((entropy, _)) = entropy.split_at_checked(entropy_len) else {
        return false;
    };
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(entropy).into());
    let [first, ..] = *digest;
    bool::from(check.ct_eq(&(u16::from(first) >> (8 - checksum_len))))
}

/// The two bytes of the checksum of `secret` under `label`.
fn checksum(label: &[u8; labels::LEN], secret: &[u8; LEN]) -> [u8; 2] {
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(
        Sha256::new()
            .chain_update(label)
            .chain_update([VERSION])
            .chain_update(secret)
            .finalize()
            .into(),
    );
    let [a, b, ..] = *digest;
    [a, b]
}

/// The bits of `bytes`, the most significant first.
fn bits_of(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| u16::from((b >> i) & 1)))
}

/// Reads the next `n` bits as an unsigned integer, the first as the most significant.
fn take(bits: &mut impl Iterator<Item = u16>, n: usize) -> u16 {
    (0..n).fold(0, |acc, _| (acc << 1) | bits.next().unwrap_or(0))
}

/// The low 8 bits of `value`.
const fn low_byte(value: u16) -> u8 {
    let [_, low] = value.to_be_bytes();
    low
}

#[cfg(test)]
mod tests {
    use super::{ATTEMPTS, Kind, encode, generate, parse};
    use crate::{Error, MasterSecret, RecoverySecret};
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    const SEQUENCE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
        28, 29, 30, 31,
    ];
    /// Values from an independent script written from the specification.
    const BACKUP: &str = "cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lamp hire";
    const RECOVERY: &str = "cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor latin pigeon";
    const BACKUP_ONES: &str = "divide zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo yard brass";
    const RECOVERY_ZEROS: &str = "cactus abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon absurd federal";
    /// The first secret, counting from 0 as a 256-bit integer, whose checksums under both labels are
    /// equal: 33,990, and its phrase, which is the same for both kinds.
    const AMBIGUOUS: u16 = 33_990;
    const AMBIGUOUS_PHRASE: &str = "cactus abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon draw boring ketchup";

    fn ambiguous() -> [u8; 32] {
        let mut s = [0; 32];
        s[30..].copy_from_slice(&AMBIGUOUS.to_be_bytes());
        s
    }

    fn restore_backup(phrase: &str) -> Result<[u8; 32], Error> {
        MasterSecret::from_backup_phrase(phrase).map(|s| *s.as_bytes())
    }

    fn restore_recovery(phrase: &str) -> Result<[u8; 32], Error> {
        RecoverySecret::from_recovery_phrase(phrase).map(|s| *s.as_bytes())
    }

    #[test]
    fn encodes_as_the_specification() {
        assert_eq!(encode(Kind::Backup, &SEQUENCE).as_str(), BACKUP);
        assert_eq!(encode(Kind::Recovery, &SEQUENCE).as_str(), RECOVERY);
        assert_eq!(encode(Kind::Backup, &[0xff; 32]).as_str(), BACKUP_ONES);
        assert_eq!(encode(Kind::Recovery, &[0; 32]).as_str(), RECOVERY_ZEROS);
        assert_eq!(encode(Kind::Backup, &ambiguous()).as_str(), AMBIGUOUS_PHRASE);
        assert_eq!(encode(Kind::Recovery, &ambiguous()).as_str(), AMBIGUOUS_PHRASE);
    }

    #[test]
    fn restores_each_kind() {
        assert_eq!(restore_backup(BACKUP), Ok(SEQUENCE));
        assert_eq!(restore_recovery(RECOVERY), Ok(SEQUENCE));
        assert_eq!(restore_backup(BACKUP_ONES), Ok([0xff; 32]));
        assert_eq!(restore_recovery(RECOVERY_ZEROS), Ok([0; 32]));
    }

    #[test]
    fn refuses_a_phrase_of_the_other_kind() {
        assert_eq!(restore_backup(RECOVERY), Err(Error::UnexpectedRecoveryPhrase));
        assert_eq!(restore_recovery(BACKUP), Err(Error::UnexpectedBackupPhrase));
    }

    #[test]
    fn rejects_a_phrase_valid_as_both_kinds() {
        assert_eq!(restore_backup(AMBIGUOUS_PHRASE), Err(Error::AmbiguousPhrase));
        assert_eq!(restore_recovery(AMBIGUOUS_PHRASE), Err(Error::AmbiguousPhrase));
    }

    #[test]
    fn rejects_a_mistyped_phrase() {
        // The last word of BACKUP replaced by the next word of the list.
        let phrase = BACKUP.replace(" hire", " history");
        assert_eq!(restore_backup(&phrase), Err(Error::MistypedPhrase));
        assert_eq!(restore_recovery(&phrase), Err(Error::MistypedPhrase));
    }

    #[test]
    fn rejects_unknown_versions() {
        // BACKUP encoded with versions 0, 2 and 7 and the checksum computed with that version.
        let tails = [
            ("abandon", "leader client"),
            ("divorce", "left upon"),
            ("theme", "lend smooth"),
        ];
        for (first, last) in tails {
            let phrase = format!(
                "{first}{}",
                &BACKUP["cactus".len()..BACKUP.len() - "lamp hire".len()]
            ) + last;
            assert_eq!(restore_backup(&phrase), Err(Error::UnknownPhraseVersion));
        }
    }

    #[test]
    fn detects_phrases_of_other_wallets() {
        let bip39 = [
            // Entropy 00 01 02 ... of 16, 20, 24, 28 and 32 bytes.
            "abandon amount liar amount expire adjust cage candy arch gather drum buyer",
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math exhibit",
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rib",
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch saddle",
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware",
            // Vectors of the reference implementation of BIP-39.
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
        ];
        for phrase in bip39 {
            assert_eq!(restore_backup(phrase), Err(Error::OtherWalletPhrase), "{phrase}");
            assert_eq!(
                restore_recovery(phrase),
                Err(Error::OtherWalletPhrase),
                "{phrase}"
            );
        }
    }

    #[test]
    fn rejects_other_word_counts() {
        let abandon = |n: usize| core::iter::repeat_n("abandon", n).collect::<Vec<_>>().join(" ");
        let mut unknown_word =
            String::from("abandon amount liar amount expire adjust cage candy arch gather drum");
        unknown_word.push_str(" quansium");
        for phrase in [
            String::new(),
            String::from("cactus"),
            // A checksum of BIP-39 that does not match, and a word that is not in the list.
            abandon(12),
            abandon(24),
            unknown_word,
            abandon(26),
            format!("{BACKUP} "),
            format!(" {BACKUP}"),
            BACKUP.replacen(' ', "  ", 1),
            BACKUP.replacen(' ', "\n", 1),
        ] {
            assert_eq!(restore_backup(&phrase), Err(Error::InvalidWordCount), "{phrase}");
        }
    }

    #[test]
    fn rejects_unknown_words() {
        let mut words: Vec<&str> = BACKUP.split(' ').collect();
        for (i, other) in [
            (0, "Cactus"),
            (5, "gathers"),
            (24, "hi"),
            (12, ""),
            (3, "scissors\u{a0}"),
        ] {
            let original = words[i];
            words[i] = other;
            assert_eq!(restore_backup(&words.join(" ")), Err(Error::UnknownWord));
            words[i] = original;
        }
        assert_eq!(restore_backup(&words.join(" ")), Ok(SEQUENCE));
    }

    #[test]
    fn discards_secrets_valid_as_both_kinds() {
        for kind in [Kind::Backup, Kind::Recovery] {
            let mut calls = 0;
            let (secret, phrase) = generate(kind, |buf| {
                calls += 1;
                let value = if calls == 1 { ambiguous() } else { SEQUENCE };
                buf.copy_from_slice(&value);
                Ok(())
            })
            .unwrap();
            assert_eq!((calls, *secret), (2, SEQUENCE));
            assert_eq!(
                phrase.as_str(),
                if kind == Kind::Backup { BACKUP } else { RECOVERY }
            );
        }
    }

    /// Compiles only if the text of a phrase erases its memory when it is dropped.
    #[test]
    fn a_phrase_erases_its_memory_on_drop() {
        fn erases<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        erases(&encode(Kind::Backup, &SEQUENCE).0);
    }

    #[test]
    fn gives_up_on_a_broken_source() {
        let mut calls = 0;
        let result = generate(Kind::Backup, |buf| {
            calls += 1;
            buf.copy_from_slice(&ambiguous());
            Ok(())
        });
        assert_eq!((result.err(), calls), (Some(Error::RandomSource), ATTEMPTS));
        let result = generate(Kind::Recovery, |_| Err(Error::RandomSource));
        assert_eq!(result.err(), Some(Error::RandomSource));
    }

    #[test]
    fn generates_phrases_that_restore_their_secret() {
        let (master, backup) = MasterSecret::generate().unwrap();
        let (recovery, phrase) = RecoverySecret::generate().unwrap();
        assert_eq!(restore_backup(backup.as_str()), Ok(*master.as_bytes()));
        assert_eq!(restore_recovery(phrase.as_str()), Ok(*recovery.as_bytes()));
        assert_ne!(master.as_bytes(), recovery.as_bytes());
        for p in [&backup, &phrase] {
            let first = p.as_str().split(' ').next().unwrap();
            assert!(("cactus"..="divide").contains(&first), "{first}");
            assert_eq!(p.as_str().split(' ').count(), 25);
        }
        assert_eq!(parse(backup.as_str()).unwrap().0, Kind::Backup);
    }
}
