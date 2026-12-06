//! The recovery requests of `data/recovery-requests.txt`, verified through the public interface. The
//! message and the context are built here, independently of the crate. The ignored test
//! `the_vectors_are_reproducible` signs the requests again with `fips205`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code, as clippy.toml allows in tests"
)]

use core::fmt::Write as _;

use fips205::slh_dsa_sha2_192s;
use fips205::traits::{KeyGen, SerDes, Signer as _};
use quansium_verify::{Address, Error, KeyCommitment, RecoveryPublicKey, RecoveryRequest, chains};
use rand_core::{CryptoRng, RngCore};

const VECTORS: &str = include_str!("data/recovery-requests.txt");

const HEADER: &str = "\
# Recovery requests signed with SLH-DSA-SHA2-192s by fips205 0.5.0, see README.md.
# key <recovery public key R>
# <name> <valid or invalid> <chain ID> <account> <counter> <C_new> <signature>
";

/// One request of the vector file.
struct Case {
    name: String,
    valid: bool,
    chain_id: u64,
    account: Address,
    request: RecoveryRequest,
    signature: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// The recovery key and the requests of the vector file.
fn vectors() -> (RecoveryPublicKey, Vec<Case>) {
    let mut lines = VECTORS.lines().filter(|line| !line.starts_with('#'));
    let key = lines.next().unwrap().strip_prefix("key ").unwrap();
    let key = RecoveryPublicKey::try_from(hex(key).as_slice()).unwrap();
    let cases = lines
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let [name, result, chain_id, account, counter, new_key, signature] = fields[..] else {
                panic!("malformed line");
            };
            Case {
                name: name.to_owned(),
                valid: result == "valid",
                chain_id: chain_id.parse().unwrap(),
                account: Address::new(hex(account).try_into().unwrap()),
                request: RecoveryRequest::new(
                    counter.parse().unwrap(),
                    KeyCommitment::from_bytes(hex(new_key).try_into().unwrap()),
                ),
                signature: hex(signature),
            }
        })
        .collect();
    (key, cases)
}

/// The first request of the file, which is valid.
fn valid() -> (RecoveryPublicKey, Case) {
    let (key, cases) = vectors();
    let case = cases.into_iter().next().unwrap();
    assert!(case.valid);
    (key, case)
}

/// `label || u64(chain ID) || account`.
fn context(label: &[u8; 14], chain_id: u64, account: &Address) -> Vec<u8> {
    let mut ctx = label.to_vec();
    ctx.extend_from_slice(&chain_id.to_be_bytes());
    ctx.extend_from_slice(account.as_bytes());
    ctx
}

/// `u64(counter) || C_new`.
fn message(counter: u64, new_key: &KeyCommitment) -> Vec<u8> {
    let mut message = counter.to_be_bytes().to_vec();
    message.extend_from_slice(new_key.as_bytes());
    message
}

#[test]
fn the_vectors_have_their_results() {
    let (key, cases) = vectors();
    for case in &cases {
        let expected = if case.valid {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        };
        let got = case
            .request
            .verify(&key, case.chain_id, &case.account, &case.signature);
        assert_eq!(got, expected, "{}", case.name);
    }
    assert_eq!(cases.len(), 4);
    assert_eq!(cases.iter().filter(|case| case.valid).count(), 2);
}

#[test]
fn messages_and_contexts_follow_the_specification() {
    for case in vectors().1 {
        let request = case.request;
        assert_eq!(
            request.message().as_slice(),
            message(request.counter(), request.new_key())
        );
        assert_eq!(
            RecoveryRequest::context(case.chain_id, &case.account).as_slice(),
            context(b"QUANSIUM-REC-1", case.chain_id, &case.account)
        );
        assert_eq!(
            RecoveryRequest::try_from(request.message().as_slice()),
            Ok(request)
        );
    }
}

#[test]
fn the_context_binds_the_chain_and_the_account() {
    let (key, case) = valid();
    let verify = |chain_id, account: &Address| case.request.verify(&key, chain_id, account, &case.signature);
    assert_eq!(verify(case.chain_id, &case.account), Ok(()));
    assert_eq!(
        verify(case.chain_id ^ 1, &case.account),
        Err(Error::InvalidSignature)
    );
    let mut account = *case.account.as_bytes();
    account[19] ^= 1;
    assert_eq!(
        verify(case.chain_id, &Address::new(account)),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn the_message_binds_the_counter_and_the_new_key() {
    let (key, case) = valid();
    let verify =
        |request: RecoveryRequest| request.verify(&key, case.chain_id, &case.account, &case.signature);
    let request = case.request;
    assert_eq!(verify(request), Ok(()));
    let next = RecoveryRequest::new(request.counter() + 1, *request.new_key());
    assert_eq!(verify(next), Err(Error::InvalidSignature));
    let mut new_key = *request.new_key().as_bytes();
    new_key[31] ^= 1;
    let other = RecoveryRequest::new(request.counter(), KeyCommitment::from_bytes(new_key));
    assert_eq!(verify(other), Err(Error::InvalidSignature));
}

#[test]
fn only_the_recovery_key_verifies() {
    let (key, case) = valid();
    for index in [0, 23, 24, 47] {
        let mut other = *key.as_bytes();
        other[index] ^= 1;
        let got = case.request.verify(
            &RecoveryPublicKey::new(other),
            case.chain_id,
            &case.account,
            &case.signature,
        );
        assert_eq!(got, Err(Error::InvalidSignature), "byte {index}");
    }
}

#[test]
fn changed_signatures_fail() {
    let (key, case) = valid();
    let verify = |signature: &[u8]| case.request.verify(&key, case.chain_id, &case.account, signature);
    for index in [0, 23, 24, 8_000, RecoveryRequest::SIGNATURE_LEN - 1] {
        let mut signature = case.signature.clone();
        signature[index] ^= 1;
        assert_eq!(verify(&signature), Err(Error::InvalidSignature), "byte {index}");
    }
    let longer = [case.signature.as_slice(), &[0]].concat();
    assert_eq!(verify(&longer), Err(Error::InvalidLength));
    assert_eq!(verify(&case.signature[1..]), Err(Error::InvalidLength));
    assert_eq!(verify(&[]), Err(Error::InvalidLength));
}

/// Fixed bytes in place of the randomness of hedged signing, so that the vectors are reproducible.
struct FixedRng;

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        0x5a5a_5a5a
    }

    fn next_u64(&mut self) -> u64 {
        0x5a5a_5a5a_5a5a_5a5a
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0x5a);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        dest.fill(0x5a);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

/// Signs the requests of the vector file and returns its text.
fn generate() -> String {
    let (public, private) = slh_dsa_sha2_192s::KG::keygen_from_seed(&[1; 24], &[2; 24], &[3; 24]);
    let first = Address::new([0xa5; 20]);
    let second = Address::new(core::array::from_fn(|i| 0x10 + i as u8));
    let new_key = KeyCommitment::from_bytes(core::array::from_fn(|i| i as u8));
    let chain = chains::ELYSIUM_TESTNET;
    let large_chain = 0x0102_0304_0506_0708;
    let large_counter = u64::MAX - 1;
    let rec = b"QUANSIUM-REC-1";

    // name, valid, chain ID, account, counter, C_new, context the request is signed with
    let cases = [
        (
            "request",
            true,
            chain,
            first,
            0,
            new_key,
            context(rec, chain, &first),
        ),
        (
            "large-values",
            true,
            large_chain,
            second,
            large_counter,
            KeyCommitment::from_bytes([0xff; 32]),
            context(rec, large_chain, &second),
        ),
        (
            "configuration-context",
            false,
            chain,
            first,
            0,
            new_key,
            context(b"QUANSIUM-CFG-1", chain, &first),
        ),
        ("empty-context", false, chain, first, 0, new_key, Vec::new()),
    ];

    let mut out = String::from(HEADER);
    writeln!(out, "key {}", to_hex(&public.into_bytes())).unwrap();
    for (name, valid, chain_id, account, counter, new_key, ctx) in cases {
        let signature = private
            .try_sign_with_rng(&mut FixedRng, &message(counter, &new_key), &ctx, true)
            .unwrap();
        writeln!(
            out,
            "{name} {} {chain_id} {} {counter} {} {}",
            if valid { "valid" } else { "invalid" },
            to_hex(account.as_bytes()),
            to_hex(new_key.as_bytes()),
            to_hex(&signature),
        )
        .unwrap();
    }
    out
}

/// Signs the requests again and compares them with the file. The generated file is written to the
/// target directory, so a changed file can be compared or taken from there.
#[test]
#[ignore = "signs four requests with SLH-DSA-SHA2-192s, which is slow without --release"]
fn the_vectors_are_reproducible() {
    let generated = generate();
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("recovery-requests.txt");
    std::fs::write(&path, &generated).unwrap();
    assert!(
        generated.lines().eq(VECTORS.lines()),
        "the vectors differ from {}",
        path.display()
    );
}
