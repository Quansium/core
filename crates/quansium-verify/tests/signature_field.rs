//! The signature field of an account, signed in the test with `fips204` and `p256` and verified through
//! the public interface. The message representative is built here, independently of the crate.

#![allow(clippy::unwrap_used, reason = "test code, as clippy.toml allows in tests")]

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _};
use p256::ecdsa::signature::Signer as _;
use quansium_verify::{
    Address, Context, Error, ExpandedKey, KeyCommitment, MlDsaPublicKey, P256PublicKey, Purpose,
    SignatureField, UserOperation, chains, message_sha512,
};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

/// An account key from fixed seeds.
struct Key {
    mldsa_public: MlDsaPublicKey,
    mldsa_private: ml_dsa_65::PrivateKey,
    ecdsa: p256::ecdsa::SigningKey,
}

impl Key {
    fn new(seed: u8) -> Self {
        let (public, private) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        Self {
            mldsa_public: MlDsaPublicKey::new(public.into_bytes()),
            mldsa_private: private,
            ecdsa: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
        }
    }

    fn p256_public_key(&self) -> P256PublicKey {
        let point = self.ecdsa.verifying_key().to_sec1_point(false);
        P256PublicKey::try_from(point.as_bytes()).unwrap()
    }

    fn commitment(&self) -> KeyCommitment {
        KeyCommitment::from_public_keys(&self.mldsa_public, &self.p256_public_key())
    }

    /// `u8(1) || K || Q || mldsaSignature || ecdsaSignature` for the context and `SHA-512(M)`.
    fn sign(&self, context: &Context, message_sha512: &[u8; 64]) -> Vec<u8> {
        let mut representative = b"CompositeAlgorithmSignatures2025".to_vec();
        representative.extend_from_slice(LABEL);
        representative.push(42);
        representative.extend_from_slice(context.as_bytes());
        representative.extend_from_slice(message_sha512);
        assert_eq!(representative.len(), 172);

        let mldsa = self
            .mldsa_private
            .try_sign_with_seed(&[0x5a; 32], &representative, LABEL)
            .unwrap();
        let ecdsa: p256::ecdsa::Signature = self.ecdsa.sign(&representative);

        let mut field = vec![1];
        field.extend_from_slice(ExpandedKey::from_public_key(&self.mldsa_public).as_bytes());
        field.extend_from_slice(self.p256_public_key().as_bytes());
        field.extend_from_slice(&mldsa);
        field.extend_from_slice(ecdsa.to_der().as_bytes());
        field
    }
}

fn account() -> Address {
    Address::new([0xac; 20])
}

fn operation_sha512() -> [u8; 64] {
    let operation = UserOperation {
        sender: account(),
        nonce: [0; 32],
        init_code: &[],
        call_data: &[0xb6, 0x1d, 0x27, 0xf6],
        account_gas_limits: [0x01; 32],
        pre_verification_gas: [0; 32],
        gas_fees: [0x02; 32],
        paymaster_and_data: &[],
    };
    operation.sha512(&chains::ENTRY_POINT_V0_9).unwrap()
}

fn context(purpose: Purpose) -> Context {
    Context::new(purpose, chains::ELYSIUM_TESTNET, &account())
}

#[test]
fn a_signed_operation_verifies() {
    let key = Key::new(7);
    let message = operation_sha512();
    let bytes = key.sign(&context(Purpose::Operation), &message);
    let field = SignatureField::try_from(&bytes[..]).unwrap();

    assert!((SignatureField::MIN_LEN..=SignatureField::MAX_LEN).contains(&bytes.len()));
    assert_eq!(field.to_vec(), bytes);
    assert_eq!(field.commitment(), key.commitment());
    assert_eq!(field.p256_public_key(), &key.p256_public_key());
    assert_eq!(
        field.expanded_key(),
        ExpandedKey::from_public_key(&key.mldsa_public).as_bytes()
    );
    assert_eq!(&field.mldsa_signature()[..], &bytes[38_178..41_487]);
    assert_eq!(
        field.verify(
            &key.commitment(),
            &key.mldsa_public,
            &context(Purpose::Operation),
            &message
        ),
        Ok(())
    );
    assert!(format!("{field:?}").starts_with("SignatureField { commitment: KeyCommitment(0x"));
}

#[test]
fn a_signed_message_verifies() {
    let key = Key::new(8);
    let hash = [0x33; 32];
    let message = message_sha512(&hash);
    assert_eq!(message, <[u8; 64]>::from(Sha512::digest(hash)));
    let bytes = key.sign(&context(Purpose::Message), &message);
    let field = SignatureField::try_from(&bytes[..]).unwrap();
    assert_eq!(
        field.verify(
            &key.commitment(),
            &key.mldsa_public,
            &context(Purpose::Message),
            &message
        ),
        Ok(())
    );
}

#[test]
fn another_context_or_message_fails() {
    let key = Key::new(9);
    let message = operation_sha512();
    let bytes = key.sign(&context(Purpose::Operation), &message);
    let field = SignatureField::try_from(&bytes[..]).unwrap();
    let verify = |context: &Context, message: &[u8; 64]| {
        field.verify(&key.commitment(), &key.mldsa_public, context, message)
    };

    for other in [
        context(Purpose::Configuration),
        context(Purpose::Message),
        Context::new(Purpose::Operation, chains::ELYSIUM_MAINNET, &account()),
        Context::new(
            Purpose::Operation,
            chains::ELYSIUM_TESTNET,
            &Address::new([0xad; 20]),
        ),
    ] {
        assert_eq!(verify(&other, &message), Err(Error::InvalidSignature));
    }
    assert_eq!(
        verify(&context(Purpose::Operation), &message_sha512(&[0; 32])),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn keys_must_match_the_commitment_and_the_public_key() {
    let key = Key::new(10);
    let other = Key::new(11);
    let message = operation_sha512();
    let ctx = context(Purpose::Operation);
    let bytes = key.sign(&ctx, &message);
    let field = SignatureField::try_from(&bytes[..]).unwrap();

    assert_eq!(
        field.verify(&other.commitment(), &key.mldsa_public, &ctx, &message),
        Err(Error::CommitmentMismatch)
    );
    assert_eq!(
        field.verify(&key.commitment(), &other.mldsa_public, &ctx, &message),
        Err(Error::KeyMismatch)
    );

    // A field with the keys of the account and the signature of another key.
    let mut mixed = bytes.clone();
    let foreign = other.sign(&ctx, &message);
    mixed[38_178..41_487].copy_from_slice(&foreign[38_178..41_487]);
    let mixed = SignatureField::try_from(&mixed[..]).unwrap();
    assert_eq!(
        mixed.verify(&key.commitment(), &key.mldsa_public, &ctx, &message),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn changed_components_fail() {
    let key = Key::new(12);
    let message = operation_sha512();
    let ctx = context(Purpose::Operation);
    let bytes = key.sign(&ctx, &message);

    // The ML-DSA-65 signature and the last byte of s.
    for index in [38_178, 40_000, 41_486, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;
        let field = SignatureField::try_from(&changed[..]).unwrap();
        assert_eq!(
            field.verify(&key.commitment(), &key.mldsa_public, &ctx, &message),
            Err(Error::InvalidSignature),
            "byte {index}"
        );
    }
}

#[test]
fn malformed_fields_are_rejected() {
    let key = Key::new(13);
    let bytes = key.sign(&context(Purpose::Operation), &operation_sha512());
    let parse = |bytes: &[u8]| SignatureField::try_from(bytes).map(|_| ());

    assert_eq!(SignatureField::MIN_LEN, 41_495);
    assert_eq!(SignatureField::MAX_LEN, 41_559);
    assert_eq!(parse(&[]), Err(Error::InvalidLength));
    assert_eq!(
        parse(&bytes[..SignatureField::MIN_LEN - 1]),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        parse(&vec![1; SignatureField::MAX_LEN + 1]),
        Err(Error::InvalidLength)
    );

    let mut version = bytes.clone();
    version[0] = 2;
    assert_eq!(parse(&version), Err(Error::UnsupportedVersion));
    version[0] = 0;
    assert_eq!(parse(&version), Err(Error::UnsupportedVersion));

    // Q in compressed form and Q off the curve.
    let mut point = bytes.clone();
    point[38_113] = 0x02;
    assert_eq!(parse(&point), Err(Error::InvalidPublicKey));
    point[38_113] = 0x04;
    point[38_177] ^= 0x01;
    assert_eq!(parse(&point), Err(Error::InvalidPublicKey));

    // Data after the DER encoding, and a DER encoding that is cut short.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(parse(&trailing), Err(Error::InvalidSignatureEncoding));
    assert_eq!(
        parse(&bytes[..bytes.len() - 1]),
        Err(Error::InvalidSignatureEncoding)
    );
}

#[test]
fn a_field_built_from_its_parts_equals_the_field_read_from_bytes() {
    let key = Key::new(9);
    let bytes = key.sign(&context(Purpose::Operation), &operation_sha512());
    let field = SignatureField::try_from(&bytes[..]).unwrap();
    let (r, s) = p256::ecdsa::Signature::from_der(&bytes[41_487..])
        .unwrap()
        .split_bytes();
    let (r, s): ([u8; 32], [u8; 32]) = (r.into(), s.into());
    let expanded = ExpandedKey::from_public_key(&key.mldsa_public);
    let build = |r, s| SignatureField::new(&expanded, key.p256_public_key(), field.mldsa_signature(), r, s);
    let built = build(r, s).unwrap();
    assert_eq!(built, field);
    assert_eq!(built.to_vec(), bytes);

    // r and s must be in [1, n - 1].
    let n: [u8; 32] = (0..32)
        .map(|i| {
            let hex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
        })
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    assert_eq!(build([0; 32], s), Err(Error::InvalidSignatureEncoding));
    assert_eq!(build(r, [0; 32]), Err(Error::InvalidSignatureEncoding));
    assert_eq!(build(n, s), Err(Error::InvalidSignatureEncoding));
    assert_eq!(build(r, n), Err(Error::InvalidSignatureEncoding));
}
