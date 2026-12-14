//! The test vectors of the project in `core/vectors`, as set in the design of Core and in decision 0045.
//!
//! Core produces every value with fixed inputs in place of random values, as required by CORE-204. This
//! code is part of the tests and not of the public interface. The test checks that Core accepts every
//! valid case and rejects every invalid case for the reason it names, and that the files hold exactly
//! the values that Core produces. With `QUANSIUM_WRITE_VECTORS=1` it writes the files instead.
//!
//! Hexadecimal strings have no prefix. Numbers that can exceed `2^53 - 1`, such as chain IDs and
//! counters, are decimal strings, so that every JSON parser reads them exactly.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use quansium_verify::{
    Address, Context, ExpandedKey, KeyCommitment, MlDsaPublicKey, P256PublicKey, Purpose, RecoveryPublicKey,
    RecoveryRequest, SignatureField, UserOperation, account, chains, events, message_sha512,
};
use sha2::{Digest, Sha256, Sha512};

use crate::backend::{HkdfSha512, Kdf};
use crate::derivation::{
    ALGORITHM_ECDSA_P256, ALGORITHM_MLDSA65, P256_INPUT_LEN, p256_private_key, p256_public_key,
};
use crate::phrase::{Kind, encode};
use crate::random::Rng;
use crate::signing::representative;
use crate::vault::{Params, seal};
use crate::{AccountKeyId, Error, MasterSecret, RecoverySecret, VAULT_LEN, labels, wordlist};

// JSON

/// A JSON value. Objects keep the order of their members.
enum Json {
    Str(String),
    Num(u64),
    Null,
    Arr(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

fn hex(bytes: &[u8]) -> Json {
    Json::Str(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn text(value: &str) -> Json {
    Json::Str(value.to_owned())
}

/// A number that can exceed `2^53 - 1`, as a decimal string.
fn big(value: u64) -> Json {
    Json::Str(value.to_string())
}

fn render(value: &Json, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent + 1);
    match value {
        Json::Str(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c if c.is_ascii_graphic() || c == ' ' => out.push(c),
                    c => {
                        let mut units = [0u16; 2];
                        for unit in c.encode_utf16(&mut units) {
                            out.push_str(&format!("\\u{unit:04x}"));
                        }
                    }
                }
            }
            out.push('"');
        }
        Json::Num(n) => out.push_str(&n.to_string()),
        Json::Null => out.push_str("null"),
        Json::Arr(items) if items.is_empty() => out.push_str("[]"),
        Json::Arr(items) => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&pad);
                render(item, indent + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            out.push_str(&"  ".repeat(indent));
            out.push(']');
        }
        Json::Obj(members) => {
            out.push_str("{\n");
            for (i, (name, item)) in members.iter().enumerate() {
                out.push_str(&format!("{pad}\"{name}\": "));
                render(item, indent + 1, out);
                out.push_str(if i + 1 < members.len() { ",\n" } else { "\n" });
            }
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
}

/// A file of vectors for a specification and its version.
fn file(
    specification: &'static str,
    description: &str,
    groups: Vec<(&'static str, Json)>,
) -> (String, String) {
    let mut members = vec![
        ("specification", text(specification)),
        ("version", Json::Num(1)),
        ("description", text(description)),
    ];
    members.extend(groups);
    let mut out = String::new();
    render(&Json::Obj(members), 0, &mut out);
    out.push('\n');
    (format!("{specification}-v1.json"), out)
}

// Fixed inputs

/// 32 bytes named by `name`: `SHA-256("QUANSIUM-VECTORS" || name)`.
fn fixed(name: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"QUANSIUM-VECTORS")
        .chain_update(name)
        .finalize()
        .into()
}

/// A random source that gives `SHA-512("QUANSIUM-VECTORS" || name || u64(i))` for `i` from 0 in place
/// of random values.
fn source(name: &str) -> impl FnMut(&mut [u8]) -> Result<(), Error> + use<> {
    let name = name.to_owned();
    let mut counter = 0u64;
    let mut block: Vec<u8> = Vec::new();
    move |out: &mut [u8]| {
        for byte in out.iter_mut() {
            if block.is_empty() {
                block = Sha512::new()
                    .chain_update(b"QUANSIUM-VECTORS")
                    .chain_update(&name)
                    .chain_update(counter.to_be_bytes())
                    .finalize()
                    .to_vec();
                block.reverse();
                counter += 1;
            }
            *byte = block.pop().unwrap();
        }
        Ok(())
    }
}

fn bytes<const N: usize>(name: &str) -> [u8; N] {
    let mut out = [0u8; N];
    source(name)(&mut out).unwrap();
    out
}

fn address(name: &str) -> Address {
    Address::new(bytes(name))
}

/// `n` of P-256.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
    0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `p` of P-256.
const PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// `a - b` of big-endian numbers of the same length, with `a >= b`.
fn sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(d < 0);
        if d < 0 {
            d += 256;
        }
        out[i] = u8::try_from(d).unwrap();
    }
    assert_eq!(borrow, 0);
    out
}

// Reasons of the invalid cases

fn verify_reason(error: quansium_verify::Error) -> &'static str {
    use quansium_verify::Error as E;
    match error {
        E::InvalidLength => "invalid-length",
        E::FieldTooLong => "field-too-long",
        E::InvalidPaymasterSignatureLength => "invalid-paymaster-signature-length",
        E::InvalidPublicKey => "invalid-public-key",
        E::UnsupportedVersion => "unsupported-version",
        E::InvalidSignatureEncoding => "invalid-signature-encoding",
        E::CommitmentMismatch => "commitment-mismatch",
        E::KeyMismatch => "key-mismatch",
        E::InvalidSignature => "invalid-signature",
        _ => panic!("unexpected error {error:?}"),
    }
}

fn core_reason(error: Error) -> &'static str {
    match error {
        Error::OtherWalletPhrase => "other-wallet",
        Error::InvalidWordCount => "word-count",
        Error::UnknownWord => "unknown-word",
        Error::UnknownPhraseVersion => "unknown-version",
        Error::MistypedPhrase => "mistyped",
        Error::AmbiguousPhrase => "both-kinds",
        Error::UnexpectedRecoveryPhrase => "recovery-phrase-not-expected",
        Error::UnexpectedBackupPhrase => "backup-phrase-not-expected",
        Error::UnknownVaultVersion => "unknown-version",
        Error::CannotOpenVault => "cannot-open",
        Error::Verify(error) => verify_reason(error),
        _ => panic!("unexpected error {error:?}"),
    }
}

// Inputs shared by the files

/// Master secrets and the account keys derived from them.
fn account_key_inputs() -> Vec<([u8; 32], AccountKeyId)> {
    let id = |chain_id, account_index, key_index| AccountKeyId {
        chain_id,
        account_index,
        key_index,
    };
    vec![
        (fixed("master secret 1"), id(chains::ELYSIUM_TESTNET, 0, 0)),
        (fixed("master secret 1"), id(chains::ELYSIUM_MAINNET, 0, 0)),
        (fixed("master secret 1"), id(chains::ELYSIUM_TESTNET, 1, 0)),
        (fixed("master secret 1"), id(chains::ELYSIUM_TESTNET, 0, 1)),
        (fixed("master secret 2"), id(1, 7, 3)),
        ([0; 32], id(0, 0, 0)),
        ([0xff; 32], id(u64::MAX, u32::MAX, u32::MAX)),
    ]
}

fn recovery_secrets() -> Vec<[u8; 32]> {
    vec![
        fixed("recovery secret 1"),
        fixed("recovery secret 2"),
        [0; 32],
        [0xff; 32],
    ]
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Backup => "backup",
        Kind::Recovery => "recovery",
    }
}

// Key derivation

fn key_derivation() -> (String, String) {
    let mut account_keys = Vec::new();
    for (secret, id) in account_key_inputs() {
        let master = MasterSecret::from_bytes(secret);
        let mut x = [0u8; P256_INPUT_LEN];
        master.expand(&id, ALGORITHM_ECDSA_P256, &mut x).unwrap();
        let public = master.account_public_key(&id).unwrap();
        let phrase = encode(Kind::Backup, &secret);
        assert_eq!(
            MasterSecret::from_backup_phrase(phrase.as_str())
                .unwrap()
                .account_public_key(&id)
                .unwrap(),
            public
        );
        account_keys.push(Json::Obj(vec![
            ("masterSecret", hex(&secret)),
            ("backupPhrase", text(phrase.as_str())),
            ("chainId", big(id.chain_id)),
            ("accountIndex", Json::Num(id.account_index.into())),
            ("keyIndex", Json::Num(id.key_index.into())),
            ("mldsaInfo", hex(&id.info(ALGORITHM_MLDSA65))),
            ("mldsaSeed", hex(&*master.mldsa_seed(&id).unwrap())),
            ("p256Info", hex(&id.info(ALGORITHM_ECDSA_P256))),
            ("p256Input", hex(&x)),
            ("p256PrivateKey", hex(&*master.p256_private_key(&id).unwrap())),
            ("mldsaPublicKey", hex(public.mldsa_public_key().as_bytes())),
            ("p256PublicKey", hex(public.p256_public_key().as_bytes())),
            ("commitment", hex(public.commitment().as_bytes())),
        ]));
    }

    // The bounds of the reduction `d = (x mod (n - 1)) + 1`: 0, n - 2, n - 1 and 2^384 - 1.
    let mut one = [0u8; 48];
    one[47] = 1;
    let mut m = [0u8; 48];
    m[16..].copy_from_slice(&ORDER);
    let m: [u8; 48] = sub(&m, &one).try_into().unwrap();
    let below: [u8; 48] = sub(&m, &one).try_into().unwrap();
    let mut reductions = Vec::new();
    for x in [[0; 48], below, m, [0xff; 48]] {
        let d = p256_private_key(&x);
        let q = p256_public_key(&d, crate::random::fill).unwrap();
        reductions.push(Json::Obj(vec![
            ("p256Input", hex(&x)),
            ("p256PrivateKey", hex(&*d)),
            ("p256PublicKey", hex(&q)),
        ]));
    }

    let mut recovery_keys = Vec::new();
    for secret in recovery_secrets() {
        let recovery = RecoverySecret::from_bytes(secret);
        let mut seeds = [0u8; 72];
        Kdf::derive(labels::RECOVERY_KEY, &secret, &[1, 3], &mut seeds).unwrap();
        assert_eq!(
            seeds.as_slice(),
            recovery.recovery_seeds().unwrap().as_flattened()
        );
        let phrase = encode(Kind::Recovery, &secret);
        let key = recovery.recovery_public_key().unwrap();
        assert_eq!(
            RecoverySecret::from_recovery_phrase(phrase.as_str())
                .unwrap()
                .recovery_public_key()
                .unwrap(),
            key
        );
        recovery_keys.push(Json::Obj(vec![
            ("recoverySecret", hex(&secret)),
            ("recoveryPhrase", text(phrase.as_str())),
            ("recoveryInfo", hex(&[1, 3])),
            ("seeds", hex(&seeds)),
            ("recoveryPublicKey", hex(key.as_bytes())),
        ]));
    }

    file(
        "key-derivation",
        "Account keys derived from master secrets, the bounds of the reduction of the P-256 private key, and \
         recovery keys derived from recovery secrets. Phrases encode the secrets as defined in the \
         specification of phrases.",
        vec![
            ("accountKeys", Json::Arr(account_keys)),
            ("p256Reductions", Json::Arr(reductions)),
            ("recoveryKeys", Json::Arr(recovery_keys)),
        ],
    )
}

// Phrases

fn words(phrase: &str) -> Vec<String> {
    phrase.split(' ').map(ToOwned::to_owned).collect()
}

fn word(number: u16) -> String {
    let mut out = String::new();
    wordlist::push_word(number, &mut out);
    out
}

fn restore(phrase: &str, expected: Kind) -> Result<[u8; 32], Error> {
    match expected {
        Kind::Backup => MasterSecret::from_backup_phrase(phrase).map(|s| *s.as_bytes()),
        Kind::Recovery => RecoverySecret::from_recovery_phrase(phrase).map(|s| *s.as_bytes()),
    }
}

fn phrases() -> (String, String) {
    let mut valid = Vec::new();
    for kind in [Kind::Backup, Kind::Recovery] {
        for secret in [
            [0; 32],
            [0xff; 32],
            fixed(&format!("{} phrase 1", kind_name(kind))),
            fixed(&format!("{} phrase 2", kind_name(kind))),
        ] {
            let phrase = encode(kind, &secret);
            assert_eq!(restore(phrase.as_str(), kind), Ok(secret));
            valid.push(Json::Obj(vec![
                ("kind", text(kind_name(kind))),
                ("secret", hex(&secret)),
                ("phrase", text(phrase.as_str())),
            ]));
        }
    }

    let backup = encode(Kind::Backup, &fixed("backup phrase 1"));
    let recovery = encode(Kind::Recovery, &fixed("recovery phrase 1"));
    let backup_words = words(backup.as_str());
    let replace = |index: usize, with: &str| {
        let mut w = backup_words.clone();
        w[index] = with.to_owned();
        w.join(" ")
    };
    let first = wordlist::index(&backup_words[0]).unwrap();
    let last = wordlist::index(&backup_words[24]).unwrap();
    // A secret whose checksums under both labels are equal.
    let mut both = [0u8; 32];
    both[30..].copy_from_slice(&33_990u16.to_be_bytes());
    let both = encode(Kind::Backup, &both);

    let cases: Vec<(&str, String, Kind)> = vec![
        ("BIP-39 phrase of 12 words", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_owned(), Kind::Backup),
        ("BIP-39 phrase of 24 words", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote".to_owned(), Kind::Recovery),
        ("BIP-39 phrase of 15 words", "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math exhibit".to_owned(), Kind::Backup),
        ("24 words, the last word of a backup phrase removed", backup_words[..24].join(" "), Kind::Backup),
        ("26 words, a backup phrase with a word added", format!("{} abandon", backup.as_str()), Kind::Backup),
        ("1 word", "cactus".to_owned(), Kind::Backup),
        ("No words", String::new(), Kind::Backup),
        ("A word that is not in the list", replace(5, "quansium"), Kind::Backup),
        ("A word in capitals", replace(0, &backup_words[0].to_uppercase()), Kind::Backup),
        ("The first four letters of a word only", {
            let i = backup_words.iter().position(|w| w.len() >= 5).unwrap();
            replace(i, &backup_words[i][..4])
        }, Kind::Backup),
        ("Version 0", replace(0, &word(first - 256)), Kind::Backup),
        ("Version 2", replace(0, &word(first + 256)), Kind::Backup),
        ("Version 7", replace(0, &word(first + 256 * 6)), Kind::Recovery),
        ("The last word changed", replace(24, &word((last + 1) % 2048)), Kind::Backup),
        ("Two words swapped", {
            let mut w = backup_words.clone();
            w.swap(7, 8);
            w.join(" ")
        }, Kind::Backup),
        ("A phrase valid as both kinds", both.as_str().to_owned(), Kind::Backup),
        ("A phrase valid as both kinds", both.as_str().to_owned(), Kind::Recovery),
        ("A recovery phrase where a backup phrase is expected", recovery.as_str().to_owned(), Kind::Backup),
        ("A backup phrase where a recovery phrase is expected", backup.as_str().to_owned(), Kind::Recovery),
    ];
    let mut invalid = Vec::new();
    for (comment, phrase, expected) in cases {
        let reason = core_reason(restore(&phrase, expected).unwrap_err());
        invalid.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("phrase", text(&phrase)),
            ("expected", text(kind_name(expected))),
            ("reason", text(reason)),
        ]));
    }

    file(
        "phrases",
        "Backup phrases and recovery phrases with the secrets they encode, and phrases that are rejected \
         where a phrase of the expected kind is parsed. Reasons follow the steps of parsing: other-wallet \
         (step 1), word-count (2), unknown-word (3), unknown-version (4), mistyped and both-kinds (5), \
         recovery-phrase-not-expected and backup-phrase-not-expected (6).",
        vec![("valid", Json::Arr(valid)), ("invalid", Json::Arr(invalid))],
    )
}

// Vault

fn vault() -> (String, String) {
    let written = Params::WRITTEN;
    let higher = Params {
        m: 131_072,
        t: 4,
        p: 8,
    };
    let cases: Vec<(&str, [u8; 32], &str, Params)> = vec![
        (
            "ASCII password",
            fixed("vault secret 1"),
            "correct horse battery staple",
            written,
        ),
        (
            "Password with letters outside ASCII, in Normalization Form C",
            fixed("vault secret 2"),
            "za\u{17c}\u{f3}\u{142}\u{107} g\u{119}\u{15b}l\u{105} ja\u{17a}\u{144}",
            written,
        ),
        ("Empty password", [0; 32], "", written),
        (
            "Parameters above the written values, within the accepted ranges",
            fixed("vault secret 3"),
            "correct horse battery staple",
            higher,
        ),
    ];
    let mut valid = Vec::new();
    for (i, (comment, secret, password, params)) in cases.iter().enumerate() {
        let salt: [u8; 16] = bytes(&format!("vault salt {i}"));
        let nonce: [u8; 12] = bytes(&format!("vault nonce {i}"));
        let sealed = seal(
            &MasterSecret::from_bytes(*secret),
            password.as_bytes(),
            *params,
            &salt,
            &nonce,
        )
        .unwrap();
        assert_eq!(
            MasterSecret::from_vault(&sealed, password.as_bytes())
                .unwrap()
                .as_bytes(),
            secret
        );
        valid.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("masterSecret", hex(secret)),
            ("password", hex(password.as_bytes())),
            ("m", Json::Num(params.m.into())),
            ("t", Json::Num(params.t.into())),
            ("p", Json::Num(params.p.into())),
            ("salt", hex(&salt)),
            ("nonce", hex(&nonce)),
            ("vault", hex(&sealed)),
        ]));
    }

    let password = "correct horse battery staple";
    let base = seal(
        &MasterSecret::from_bytes(cases[0].1),
        password.as_bytes(),
        written,
        &bytes("vault salt 0"),
        &bytes("vault nonce 0"),
    )
    .unwrap();
    let edited = |offset: usize, value: &[u8]| {
        let mut v = base.to_vec();
        v[offset..offset + value.len()].copy_from_slice(value);
        v
    };
    let flipped = |offset: usize| {
        let mut v = base.to_vec();
        v[offset] ^= 1;
        v
    };
    // Vaults sealed correctly with parameters below the accepted ranges, so only the check of the
    // parameters rejects them.
    let below = |name: &str, params: Params| {
        seal(
            &MasterSecret::from_bytes(cases[0].1),
            password.as_bytes(),
            params,
            &bytes(&format!("vault salt {name}")),
            &bytes(&format!("vault nonce {name}")),
        )
        .unwrap()
        .to_vec()
    };
    let invalid_cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("Wrong password", base.to_vec(), "correct horse battery stapler"),
        ("Label of version 2", edited(13, b"2"), password),
        ("Label of version 0", edited(13, b"0"), password),
        ("Label of another format", edited(0, b"QUANSIUM-VLX-1"), password),
        ("Key derivation function 2", edited(14, &[2]), password),
        ("Encryption 2", edited(43, &[2]), password),
        (
            "m of 32,768 KiB, sealed correctly",
            below(
                "m",
                Params {
                    m: 32_768,
                    t: 3,
                    p: 4,
                },
            ),
            password,
        ),
        (
            "t of 2, sealed correctly",
            below(
                "t",
                Params {
                    m: 65_536,
                    t: 2,
                    p: 4,
                },
            ),
            password,
        ),
        (
            "p of 3, sealed correctly",
            below(
                "p",
                Params {
                    m: 65_536,
                    t: 3,
                    p: 3,
                },
            ),
            password,
        ),
        (
            "m of 1,048,577 KiB",
            edited(15, &1_048_577u32.to_be_bytes()),
            password,
        ),
        ("t of 17", edited(19, &17u32.to_be_bytes()), password),
        ("p of 17", edited(23, &17u32.to_be_bytes()), password),
        ("A bit of the salt changed", flipped(27), password),
        ("A bit of the nonce changed", flipped(44), password),
        ("A bit of the ciphertext changed", flipped(56), password),
        ("A bit of the tag changed", flipped(VAULT_LEN - 1), password),
        ("One byte missing", base[..VAULT_LEN - 1].to_vec(), password),
        ("One byte added", [base.as_slice(), &[0]].concat(), password),
    ];
    let mut invalid = Vec::new();
    for (comment, vault, password) in invalid_cases {
        let reason = core_reason(
            MasterSecret::from_vault(&vault, password.as_bytes())
                .map(|_| ())
                .unwrap_err(),
        );
        invalid.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("password", hex(password.as_bytes())),
            ("vault", hex(&vault)),
            ("reason", text(reason)),
        ]));
    }

    file(
        "vault",
        "Vaults with the master secret, the password in UTF-8, the parameters, the salt and the nonce they \
         were written with, and vaults that are not opened with the given password. Passwords are given \
         in the form that Core receives, after normalization.",
        vec![("valid", Json::Arr(valid)), ("invalid", Json::Arr(invalid))],
    )
}

// Account keys

fn account_keys() -> (String, String) {
    let mut keys = Vec::new();
    let mut commitments = Vec::new();
    let inputs = account_key_inputs();
    for (secret, id) in [inputs[0], inputs[4]] {
        let public = MasterSecret::from_bytes(secret).account_public_key(&id).unwrap();
        let expanded = ExpandedKey::from_public_key(public.mldsa_public_key());
        assert_eq!(
            KeyCommitment::new(&expanded, public.p256_public_key()),
            *public.commitment()
        );
        commitments.push(*public.commitment());
        keys.push(Json::Obj(vec![
            ("mldsaPublicKey", hex(public.mldsa_public_key().as_bytes())),
            ("p256PublicKey", hex(public.p256_public_key().as_bytes())),
            ("expandedKey", hex(expanded.as_bytes())),
            ("commitment", hex(public.commitment().as_bytes())),
        ]));
    }

    let mut recovery_keys = Vec::new();
    let mut recovery_values = Vec::new();
    for secret in recovery_secrets().into_iter().take(2) {
        let key = RecoverySecret::from_bytes(secret).recovery_public_key().unwrap();
        recovery_values.push(key);
        recovery_keys.push(Json::Obj(vec![
            ("recoveryPublicKey", hex(key.as_bytes())),
            ("id", hex(&key.id())),
        ]));
    }

    let mut salts = Vec::new();
    let mut salt_values = Vec::new();
    for (commitment, recovery) in [
        (commitments[0], None),
        (commitments[0], Some(&recovery_values[0])),
        (commitments[1], Some(&recovery_values[1])),
        (KeyCommitment::from_bytes([0; 32]), None),
    ] {
        let settings = match recovery {
            None => [commitment.as_bytes().as_slice(), &[0]].concat(),
            Some(r) => [commitment.as_bytes().as_slice(), &[1], r.as_bytes()].concat(),
        };
        let salt = account::salt(&commitment, recovery);
        salt_values.push(salt);
        salts.push(Json::Obj(vec![
            ("commitment", hex(commitment.as_bytes())),
            (
                "recoveryPublicKey",
                recovery.map_or(Json::Null, |r| hex(r.as_bytes())),
            ),
            ("initialSettings", hex(&settings)),
            ("salt", hex(&salt)),
        ]));
    }

    let mut addresses = Vec::new();
    for (i, salt) in salt_values.iter().take(3).enumerate() {
        let factory = address(&format!("factory {i}"));
        let init_code_hash: [u8; 32] = bytes(&format!("init code hash {i}"));
        addresses.push(Json::Obj(vec![
            ("factory", hex(factory.as_bytes())),
            ("salt", hex(salt)),
            ("initCodeHash", hex(&init_code_hash)),
            (
                "address",
                hex(account::create2(&factory, salt, &init_code_hash).as_bytes()),
            ),
        ]));
    }

    let mut base = [0u8; 65];
    base.copy_from_slice(
        &p256_public_key(
            &{
                let mut one = [0u8; 32];
                one[31] = 1;
                one
            },
            crate::random::fill,
        )
        .unwrap(),
    );
    let with = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut v = base.to_vec();
        edit(&mut v);
        v
    };
    let p256_cases: Vec<(&str, Vec<u8>)> = vec![
        ("The point at infinity, one zero byte", vec![0]),
        ("The point (0, 0)", with(&|v| v[1..].fill(0))),
        (
            "The base point with y increased by 1",
            with(&|v| v[64] = v[64].wrapping_add(1)),
        ),
        ("x equal to p", with(&|v| v[1..33].copy_from_slice(&PRIME))),
        ("Prefix 0x03 instead of 0x04", with(&|v| v[0] = 3)),
        ("Prefix 0x06 of the hybrid form", with(&|v| v[0] = 6)),
        ("Compressed form of the base point", {
            let mut v = vec![2 + (base[64] & 1)];
            v.extend_from_slice(&base[1..33]);
            v
        }),
        ("64 bytes without the prefix", base[1..].to_vec()),
        ("One byte added", [base.as_slice(), &[0]].concat()),
    ];
    let mut invalid_p256 = Vec::new();
    for (comment, key) in p256_cases {
        let reason = verify_reason(P256PublicKey::try_from(key.as_slice()).unwrap_err());
        invalid_p256.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("p256PublicKey", hex(&key)),
            ("reason", text(reason)),
        ]));
    }
    let mut invalid_lengths = Vec::new();
    let mldsa = [0x5a; 1953];
    for len in [1951, 1953] {
        let reason = verify_reason(MlDsaPublicKey::try_from(&mldsa[..len]).unwrap_err());
        invalid_lengths.push(Json::Obj(vec![
            ("comment", text(&format!("ML-DSA-65 public key of {len} bytes"))),
            ("mldsaPublicKey", hex(&mldsa[..len])),
            ("reason", text(reason)),
        ]));
    }
    let recovery = [recovery_values[0].as_bytes().as_slice(), &[0]].concat();
    for len in [47, 49] {
        let reason = verify_reason(RecoveryPublicKey::try_from(&recovery[..len]).unwrap_err());
        invalid_lengths.push(Json::Obj(vec![
            ("comment", text(&format!("Recovery public key of {len} bytes"))),
            ("recoveryPublicKey", hex(&recovery[..len])),
            ("reason", text(reason)),
        ]));
    }

    file(
        "account-keys",
        "Expanded ML-DSA-65 keys and key commitments, identifiers of recovery keys, salts and CREATE2 \
         addresses of accounts, the topics of the events, and public keys that are rejected. The address \
         vectors take the hash of the creation code as input, because the code is defined with the \
         contracts.",
        vec![
            (
                "events",
                Json::Obj(vec![
                    ("AccountKeySet(bytes32)", hex(&events::ACCOUNT_KEY_SET)),
                    ("RecoveryKeySet(bytes32)", hex(&events::RECOVERY_KEY_SET)),
                ]),
            ),
            ("accountKeys", Json::Arr(keys)),
            ("recoveryKeys", Json::Arr(recovery_keys)),
            ("salts", Json::Arr(salts)),
            ("addresses", Json::Arr(addresses)),
            ("invalidP256PublicKeys", Json::Arr(invalid_p256)),
            ("invalidLengths", Json::Arr(invalid_lengths)),
        ],
    )
}

// Account signatures

fn purpose_name(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Operation => "operation",
        Purpose::Configuration => "configuration",
        Purpose::Message => "message",
    }
}

/// A user operation with its own byte strings.
struct Operation {
    sender: Address,
    nonce: [u8; 32],
    init_code: Vec<u8>,
    call_data: Vec<u8>,
    account_gas_limits: [u8; 32],
    pre_verification_gas: [u8; 32],
    gas_fees: [u8; 32],
    paymaster_and_data: Vec<u8>,
}

impl Operation {
    fn get(&self) -> UserOperation<'_> {
        UserOperation {
            sender: self.sender,
            nonce: self.nonce,
            init_code: &self.init_code,
            call_data: &self.call_data,
            account_gas_limits: self.account_gas_limits,
            pre_verification_gas: self.pre_verification_gas,
            gas_fees: self.gas_fees,
            paymaster_and_data: &self.paymaster_and_data,
        }
    }

    fn json(&self) -> Json {
        Json::Obj(vec![
            ("sender", hex(self.sender.as_bytes())),
            ("nonce", hex(&self.nonce)),
            ("initCode", hex(&self.init_code)),
            ("callData", hex(&self.call_data)),
            ("accountGasLimits", hex(&self.account_gas_limits)),
            ("preVerificationGas", hex(&self.pre_verification_gas)),
            ("gasFees", hex(&self.gas_fees)),
            ("paymasterAndData", hex(&self.paymaster_and_data)),
        ])
    }
}

const PAYMASTER_MAGIC: [u8; 8] = [0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56];

fn operation(name: &str, paymaster_and_data: Vec<u8>) -> Operation {
    let mut nonce = [0u8; 32];
    nonce[..24].copy_from_slice(&bytes::<24>(&format!("{name} nonce key")));
    nonce[31] = 5;
    let gas = |field: &str| {
        let mut out = [0u8; 32];
        out[16..].copy_from_slice(&bytes::<16>(&format!("{name} {field}"))[..]);
        out[16..20].fill(0);
        out
    };
    Operation {
        sender: address(&format!("{name} sender")),
        nonce,
        init_code: Vec::new(),
        call_data: [
            [0xb6, 0x1d, 0x27, 0xf6].as_slice(),
            &bytes::<100>(&format!("{name} call data")),
        ]
        .concat(),
        account_gas_limits: gas("account gas limits"),
        pre_verification_gas: {
            let mut out = [0u8; 32];
            out[29..].copy_from_slice(&[0x01, 0x86, 0xa0]);
            out
        },
        gas_fees: gas("gas fees"),
        paymaster_and_data,
    }
}

/// `paymaster || u128(verification gas) || u128(post-operation gas) || data`, then the signature, its
/// length `u16(L)` and the magic value if `signature` is given.
fn paymaster(data: &[u8], signature: Option<&[u8]>) -> Vec<u8> {
    let mut out = bytes::<52>("paymaster").to_vec();
    out.extend_from_slice(data);
    if let Some(signature) = signature {
        out.extend_from_slice(signature);
        out.extend_from_slice(&u16::try_from(signature.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&PAYMASTER_MAGIC);
    }
    out
}

/// What a signature signs: a user operation or the hash passed to `isValidSignature`.
enum Signed {
    Operation(Operation),
    Message([u8; 32]),
}

impl Signed {
    fn sha512(&self, entry_point: &Address) -> [u8; 64] {
        match self {
            Self::Operation(op) => op.get().sha512(entry_point).unwrap(),
            Self::Message(hash) => message_sha512(hash),
        }
    }

    fn members(&self, entry_point: &Address) -> Vec<(&'static str, Json)> {
        match self {
            Self::Operation(op) => vec![
                ("entryPoint", hex(entry_point.as_bytes())),
                ("operation", op.json()),
            ],
            Self::Message(hash) => vec![("hash", hex(hash))],
        }
    }
}

/// A signature case: the key, the purpose, the chain, the account and what is signed.
struct SignatureCase {
    comment: &'static str,
    purpose: Purpose,
    chain_id: u64,
    account: Address,
    commitment: KeyCommitment,
    mldsa_public_key: MlDsaPublicKey,
    signed: Signed,
    field: Vec<u8>,
}

impl SignatureCase {
    fn verify(&self, entry_point: &Address) -> Result<(), quansium_verify::Error> {
        let context = Context::new(self.purpose, self.chain_id, &self.account);
        SignatureField::try_from(self.field.as_slice())?.verify(
            &self.commitment,
            &self.mldsa_public_key,
            &context,
            &self.signed.sha512(entry_point),
        )
    }

    fn json(&self, entry_point: &Address, reason: Option<&str>) -> Json {
        let context = Context::new(self.purpose, self.chain_id, &self.account);
        let mut members = vec![
            ("comment", text(self.comment)),
            ("purpose", text(purpose_name(self.purpose))),
            ("chainId", big(self.chain_id)),
            ("account", hex(self.account.as_bytes())),
            ("commitment", hex(self.commitment.as_bytes())),
            ("mldsaPublicKey", hex(self.mldsa_public_key.as_bytes())),
        ];
        members.extend(self.signed.members(entry_point));
        if reason.is_none() {
            members.push(("context", hex(context.as_bytes())));
            members.push((
                "representative",
                hex(&representative(&context, &self.signed.sha512(entry_point))),
            ));
        }
        members.push(("signatureField", hex(&self.field)));
        if let Some(reason) = reason {
            members.push(("reason", text(reason)));
        }
        Json::Obj(members)
    }
}

/// Offset of the DER encoding of the ECDSA signature in the signature field.
const DER_OFFSET: usize = 1 + ExpandedKey::LEN + P256PublicKey::LEN + 3_309;

/// Splits the DER encoding of `ECDSA-Sig-Value` into the contents of `r` and `s`.
fn der_integers(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(der[0], 0x30);
    assert_eq!(usize::from(der[1]), der.len() - 2);
    let r_len = usize::from(der[3]);
    let r = der[4..4 + r_len].to_vec();
    let s = der[6 + r_len..].to_vec();
    assert_eq!(usize::from(der[5 + r_len]), s.len());
    (r, s)
}

fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let len = 4 + r.len() + s.len();
    let mut out = vec![
        0x30,
        u8::try_from(len).unwrap(),
        0x02,
        u8::try_from(r.len()).unwrap(),
    ];
    out.extend_from_slice(r);
    out.extend_from_slice(&[0x02, u8::try_from(s.len()).unwrap()]);
    out.extend_from_slice(s);
    out
}

/// The minimal DER contents of a 32 byte unsigned number.
fn minimal(number: &[u8]) -> Vec<u8> {
    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len() - 1);
    let mut out = number[start..].to_vec();
    if out[0] >= 0x80 {
        out.insert(0, 0);
    }
    out
}

/// A 32 byte unsigned number from minimal DER contents.
fn number(contents: &[u8]) -> [u8; 32] {
    let contents = contents.strip_prefix(&[0]).unwrap_or(contents);
    let mut out = [0u8; 32];
    out[32 - contents.len()..].copy_from_slice(contents);
    out
}

fn account_signatures() -> (String, String) {
    let entry_point = chains::ENTRY_POINT_V0_9;

    let mut contexts = Vec::new();
    for (purpose, chain_id) in [
        (Purpose::Operation, chains::ELYSIUM_TESTNET),
        (Purpose::Configuration, chains::ELYSIUM_MAINNET),
        (Purpose::Message, u64::MAX),
    ] {
        let account = address(&format!("context {}", purpose_name(purpose)));
        contexts.push(Json::Obj(vec![
            ("purpose", text(purpose_name(purpose))),
            ("chainId", big(chain_id)),
            ("account", hex(account.as_bytes())),
            (
                "context",
                hex(Context::new(purpose, chain_id, &account).as_bytes()),
            ),
        ]));
    }

    let paymaster_signature = bytes::<65>("paymaster signature");
    let operation_cases: Vec<(&str, Operation)> = vec![
        ("Without a paymaster", operation("operation 1", Vec::new())),
        (
            "Paymaster without a paymaster signature",
            operation("operation 2", paymaster(b"data", None)),
        ),
        (
            "Paymaster with a paymaster signature of 65 bytes",
            operation("operation 3", paymaster(b"data", Some(&paymaster_signature))),
        ),
        (
            "Paymaster with a paymaster signature of length 0",
            operation("operation 4", paymaster(b"data", Some(&[]))),
        ),
        (
            "Paymaster signature without paymaster data, 62 bytes and more",
            operation("operation 5", paymaster(&[], Some(&paymaster_signature))),
        ),
        (
            "Magic value at the end of 61 bytes, read as data",
            operation("operation 6", {
                let mut v = bytes::<51>("short paymaster").to_vec();
                v.extend_from_slice(&[0, 1]);
                v.extend_from_slice(&PAYMASTER_MAGIC);
                v
            }),
        ),
        (
            "With init code",
            Operation {
                init_code: [
                    address("factory 0").as_bytes().as_slice(),
                    &bytes::<68>("init code data"),
                ]
                .concat(),
                ..operation("operation 7", Vec::new())
            },
        ),
    ];
    let mut operations = Vec::new();
    for (comment, op) in &operation_cases {
        let encoded = op.get().encode(&entry_point).unwrap();
        operations.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("entryPoint", hex(entry_point.as_bytes())),
            ("operation", op.json()),
            ("message", hex(&encoded)),
        ]));
    }
    let mut invalid_operations = Vec::new();
    for (comment, length) in [
        ("Paymaster signature length that exceeds the field", 200u16),
        (
            "Paymaster signature length that reaches into the paymaster fields",
            70,
        ),
    ] {
        let mut data = paymaster(b"data", Some(&paymaster_signature));
        let at = data.len() - 10;
        data[at..at + 2].copy_from_slice(&length.to_be_bytes());
        let op = operation("invalid operation", data);
        let reason = verify_reason(op.get().encode(&entry_point).unwrap_err());
        invalid_operations.push(Json::Obj(vec![
            ("comment", text(comment)),
            ("entryPoint", hex(entry_point.as_bytes())),
            ("operation", op.json()),
            ("reason", text(reason)),
        ]));
    }

    // Signatures, with the random values of the signer taken from `source`.
    let inputs = account_key_inputs();
    let sign = |index: usize, comment: &'static str, purpose: Purpose, signed: Signed, account: Address| {
        let (secret, id) = inputs[index];
        let master = MasterSecret::from_bytes(secret);
        let public = master.account_public_key(&id).unwrap();
        let mut rng = Rng::new(source(&format!("signature {comment}")));
        let field = master
            .sign_account(&id, purpose, &account, &signed.sha512(&entry_point), &mut rng)
            .unwrap();
        SignatureCase {
            comment,
            purpose,
            chain_id: id.chain_id,
            account,
            commitment: *public.commitment(),
            mldsa_public_key: public.mldsa_public_key().clone(),
            signed,
            field,
        }
    };
    let by_sender = |op: Operation| (op.sender, Signed::Operation(op));
    let (sender, signed) = by_sender(operation(
        "signed operation",
        paymaster(b"data", Some(&paymaster_signature)),
    ));
    let op_case = sign(
        0,
        "User operation on the testnet",
        Purpose::Operation,
        signed,
        sender,
    );
    let (sender, signed) = by_sender(operation("signed configuration", Vec::new()));
    let cfg_case = sign(
        1,
        "Configuration change on the mainnet",
        Purpose::Configuration,
        signed,
        sender,
    );
    let msg_case = sign(
        0,
        "Message on the testnet",
        Purpose::Message,
        Signed::Message(fixed("message 1")),
        address("message account"),
    );
    let max_case = sign(
        6,
        "Message with the largest chain ID, account index and key index",
        Purpose::Message,
        Signed::Message([0xff; 32]),
        address("message account max"),
    );

    // (r, n - s) is also valid: the specification and the precompile accept both values of s.
    let other_s = {
        let (r, s) = der_integers(&msg_case.field[DER_OFFSET..]);
        let s2 = sub(&ORDER, &number(&s));
        let mut field = msg_case.field[..DER_OFFSET].to_vec();
        field.extend_from_slice(&der(&r, &minimal(&s2)));
        SignatureCase {
            comment: "The message signature with s replaced by n - s",
            field,
            signed: Signed::Message(fixed("message 1")),
            ..msg_case_clone(&msg_case)
        }
    };

    let mut signatures = Vec::new();
    for case in [&op_case, &cfg_case, &msg_case, &max_case, &other_s] {
        case.verify(&entry_point).unwrap();
        signatures.push(case.json(&entry_point, None));
    }

    // Invalid cases, changed from the message signature.
    let edit = |comment: &'static str, change: &dyn Fn(&mut SignatureCase)| {
        let mut case = msg_case_clone(&msg_case);
        case.comment = comment;
        change(&mut case);
        case
    };
    let (r, s) = der_integers(&msg_case.field[DER_OFFSET..]);
    let with_der = |field: &mut Vec<u8>, der: Vec<u8>| {
        field.truncate(DER_OFFSET);
        field.extend_from_slice(&der);
    };
    let other_key = inputs[2];
    let other_public = MasterSecret::from_bytes(other_key.0)
        .account_public_key(&other_key.1)
        .unwrap();
    let invalid_cases = vec![
        edit("Version 2", &|c| c.field[0] = 2),
        edit("Version 0", &|c| c.field[0] = 0),
        edit("One byte missing", &|c| {
            c.field.pop();
        }),
        edit("One byte added", &|c| c.field.push(0)),
        edit("No ECDSA signature", &|c| c.field.truncate(DER_OFFSET)),
        edit("r with a leading zero byte that is not needed", &|c| {
            with_der(&mut c.field, der(&[[0].as_slice(), &r].concat(), &s));
        }),
        edit("Length of the sequence in the long form", &|c| {
            let inner = &der(&r, &s)[2..];
            let mut long = vec![0x30, 0x81, u8::try_from(inner.len()).unwrap()];
            long.extend_from_slice(inner);
            with_der(&mut c.field, long);
        }),
        edit("r equal to 0", &|c| with_der(&mut c.field, der(&[0], &s))),
        edit("s equal to 0", &|c| with_der(&mut c.field, der(&r, &[0]))),
        edit("s equal to n", &|c| {
            with_der(&mut c.field, der(&r, &minimal(&ORDER)))
        }),
        edit("s increased by n", &|c| {
            let mut sum = [0u8; 33];
            let s = number(&s);
            let mut carry = 0u16;
            for i in (0..32).rev() {
                let v = u16::from(s[i]) + u16::from(ORDER[i]) + carry;
                sum[i + 1] = (v & 0xff) as u8;
                carry = v >> 8;
            }
            sum[0] = u8::try_from(carry).unwrap();
            let mut contents = sum.to_vec();
            while contents.len() > 1 && contents[0] == 0 && contents[1] < 0x80 {
                contents.remove(0);
            }
            with_der(&mut c.field, der(&r, &contents));
        }),
        edit("r and s swapped", &|c| with_der(&mut c.field, der(&s, &r))),
        edit("A bit of the ML-DSA-65 signature changed", &|c| {
            c.field[DER_OFFSET - 100] ^= 1
        }),
        edit("A bit of the expanded key changed", &|c| c.field[1 + 5_000] ^= 1),
        edit("A bit of the commitment changed", &|c| {
            let mut bytes = *c.commitment.as_bytes();
            bytes[0] ^= 1;
            c.commitment = KeyCommitment::from_bytes(bytes);
        }),
        edit("The ML-DSA-65 public key of another key", &|c| {
            c.mldsa_public_key = other_public.mldsa_public_key().clone()
        }),
        edit("Another chain", &|c| c.chain_id = chains::ELYSIUM_MAINNET),
        edit("Another account", &|c| c.account = address("another account")),
        edit("Another hash", &|c| {
            c.signed = Signed::Message(fixed("message 2"))
        }),
    ];
    let mut invalid = Vec::new();
    for case in invalid_cases {
        let reason = verify_reason(case.verify(&entry_point).unwrap_err());
        invalid.push(case.json(&entry_point, Some(reason)));
    }
    // A user operation signature checked as a configuration change.
    let mut as_configuration = msg_case_clone(&op_case);
    as_configuration.comment = "A user operation signature checked as a configuration change";
    as_configuration.purpose = Purpose::Configuration;
    let reason = verify_reason(as_configuration.verify(&entry_point).unwrap_err());
    invalid.push(as_configuration.json(&entry_point, Some(reason)));

    file(
        "account-signatures",
        "Contexts, encodings of user operations, and signature fields with the key commitment, the \
         ML-DSA-65 public key, the context and the representative M' they were made for. Invalid signature \
         fields and user operations are rejected for the reason given. The ML-DSA-65 public key is the key \
         that Core receives from the caller to compute the expanded key, as set in the design of Core.",
        vec![
            ("contexts", Json::Arr(contexts)),
            ("operations", Json::Arr(operations)),
            ("invalidOperations", Json::Arr(invalid_operations)),
            ("signatures", Json::Arr(signatures)),
            ("invalidSignatures", Json::Arr(invalid)),
        ],
    )
}

fn msg_case_clone(case: &SignatureCase) -> SignatureCase {
    SignatureCase {
        comment: case.comment,
        purpose: case.purpose,
        chain_id: case.chain_id,
        account: case.account,
        commitment: case.commitment,
        mldsa_public_key: case.mldsa_public_key.clone(),
        signed: match &case.signed {
            Signed::Message(hash) => Signed::Message(*hash),
            Signed::Operation(op) => Signed::Operation(Operation {
                sender: op.sender,
                nonce: op.nonce,
                init_code: op.init_code.clone(),
                call_data: op.call_data.clone(),
                account_gas_limits: op.account_gas_limits,
                pre_verification_gas: op.pre_verification_gas,
                gas_fees: op.gas_fees,
                paymaster_and_data: op.paymaster_and_data.clone(),
            }),
        },
        field: case.field.clone(),
    }
}

// Recovery request

struct RecoveryCase {
    comment: &'static str,
    key: RecoveryPublicKey,
    chain_id: u64,
    account: Address,
    counter: u64,
    new_key: KeyCommitment,
    signature: Vec<u8>,
}

impl RecoveryCase {
    fn verify(&self) -> Result<(), quansium_verify::Error> {
        RecoveryRequest::new(self.counter, self.new_key).verify(
            &self.key,
            self.chain_id,
            &self.account,
            &self.signature,
        )
    }

    fn json(&self, reason: Option<&str>) -> Json {
        let request = RecoveryRequest::new(self.counter, self.new_key);
        let mut members = vec![
            ("comment", text(self.comment)),
            ("recoveryPublicKey", hex(self.key.as_bytes())),
            ("chainId", big(self.chain_id)),
            ("account", hex(self.account.as_bytes())),
            ("counter", big(self.counter)),
            ("newCommitment", hex(self.new_key.as_bytes())),
        ];
        if reason.is_none() {
            members.push((
                "context",
                hex(&RecoveryRequest::context(self.chain_id, &self.account)),
            ));
            members.push(("message", hex(&request.message())));
        }
        members.push(("signature", hex(&self.signature)));
        if let Some(reason) = reason {
            members.push(("reason", text(reason)));
        }
        Json::Obj(members)
    }

    fn clone_with(&self, comment: &'static str) -> Self {
        Self {
            comment,
            key: self.key,
            chain_id: self.chain_id,
            account: self.account,
            counter: self.counter,
            new_key: self.new_key,
            signature: self.signature.clone(),
        }
    }
}

fn recovery_request() -> (String, String) {
    let secrets = recovery_secrets();
    let inputs = account_key_inputs();
    let sign = |comment: &'static str,
                secret: [u8; 32],
                chain_id: u64,
                account: Address,
                counter: u64,
                new_key: KeyCommitment| {
        let recovery = RecoverySecret::from_bytes(secret);
        let mut rng = Rng::new(source(&format!("recovery {comment}")));
        let request = RecoveryRequest::new(counter, new_key);
        let signature = recovery
            .sign_recovery_request(chain_id, &account, &request, &mut rng)
            .unwrap();
        RecoveryCase {
            comment,
            key: recovery.recovery_public_key().unwrap(),
            chain_id,
            account,
            counter,
            new_key,
            signature,
        }
    };
    let new_key = *MasterSecret::from_bytes(inputs[3].0)
        .account_public_key(&inputs[3].1)
        .unwrap()
        .commitment();
    let first = sign(
        "Request on the testnet",
        secrets[0],
        chains::ELYSIUM_TESTNET,
        address("recovered account"),
        0,
        new_key,
    );
    let second = sign(
        "Request with the largest chain ID and counter",
        secrets[1],
        u64::MAX,
        address("recovered account max"),
        u64::MAX,
        KeyCommitment::from_bytes([0xff; 32]),
    );

    let mut signatures = Vec::new();
    for case in [&first, &second] {
        case.verify().unwrap();
        signatures.push(case.json(None));
    }

    let other_key = RecoverySecret::from_bytes(secrets[2])
        .recovery_public_key()
        .unwrap();
    let edit = |comment: &'static str, change: &dyn Fn(&mut RecoveryCase)| {
        let mut case = first.clone_with(comment);
        change(&mut case);
        case
    };
    let invalid_cases = vec![
        edit("The next counter", &|c| c.counter += 1),
        edit("Another new key", &|c| {
            c.new_key = KeyCommitment::from_bytes([0; 32])
        }),
        edit("Another chain", &|c| c.chain_id = chains::ELYSIUM_MAINNET),
        edit("Another account", &|c| c.account = address("another account")),
        edit("Another recovery key", &|c| c.key = other_key),
        edit("A bit of the signature changed", &|c| c.signature[100] ^= 1),
        edit("A bit of the randomizer changed", &|c| c.signature[0] ^= 1),
        edit("One byte missing", &|c| {
            c.signature.pop();
        }),
        edit("One byte added", &|c| c.signature.push(0)),
    ];
    let mut invalid = Vec::new();
    for case in invalid_cases {
        let reason = verify_reason(case.verify().unwrap_err());
        invalid.push(case.json(Some(reason)));
    }

    file(
        "recovery-request",
        "Recovery requests with their context, message M and signature, and requests that are rejected by \
         condition 4 of the verification for the reason given.",
        vec![
            ("signatures", Json::Arr(signatures)),
            ("invalidSignatures", Json::Arr(invalid)),
        ],
    )
}

// Files

#[test]
fn the_vectors_match_the_files() {
    let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // Cargo adds this file to a published crate, which does not contain the vectors of the repository.
    if package.join("Cargo.toml.orig").exists() {
        return;
    }
    let dir = package.join("../../vectors");
    let write = std::env::var_os("QUANSIUM_WRITE_VECTORS").is_some_and(|v| v == "1");
    for (name, content) in [
        key_derivation(),
        phrases(),
        vault(),
        account_keys(),
        account_signatures(),
        recovery_request(),
    ] {
        let path = dir.join(&name);
        if write {
            std::fs::write(&path, &content).unwrap();
        } else {
            let stored = std::fs::read_to_string(&path).unwrap_or_default();
            assert!(
                stored == content,
                "{name} differs from the values of Core, run the test with QUANSIUM_WRITE_VECTORS=1"
            );
        }
    }
}

#[test]
fn the_json_writer_escapes_strings() {
    let mut out = String::new();
    render(&Json::Str("a\"b\\c\u{e9}\u{1f600}".to_owned()), 0, &mut out);
    assert_eq!(out, "\"a\\\"b\\\\c\\u00e9\\ud83d\\ude00\"");
}
