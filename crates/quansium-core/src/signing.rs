//! Signing of user operations, configuration changes, ERC-1271 messages and recovery requests, as
//! defined in the specifications of account signatures and of the recovery request.
//!
//! Every signature is verified with `quansium-verify` before it is released, as required by CORE-109.
//! Private keys are derived for one call and erased before it returns.

use alloc::vec::Vec;

use quansium_verify::{
    Address, Context, ExpandedKey, Purpose, RecoveryPublicKey, RecoveryRequest, SignatureField,
    UserOperation, message_sha512,
};
use sha2::{Digest, Sha256};

use crate::backend::{
    EcdsaP256, EcdsaP256Signer, MLDSA65_SIGNATURE_LEN, MlDsa65, MlDsa65Signer, SLHDSA_SIGNATURE_LEN, SlhDsa,
    SlhDsaSigner,
};
use crate::random::Rng;
use crate::{AccountKeyId, AccountPublicKey, Error, MasterSecret, RecoverySecret};

/// `Prefix` of RFC 10073.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// `Label` of `id-MLDSA65-ECDSA-P256-SHA512`, also the context of the ML-DSA-65 component.
const LABEL: &[u8; 33] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

/// Length of `M'` for the context of an account signature.
const REPRESENTATIVE_LEN: usize = PREFIX.len() + LABEL.len() + 1 + Context::LEN + 64;

/// How often ML-DSA-65 signing is tried. `fips204` gives up after 814 rounds of its rejection loop,
/// which a valid key reaches with negligible probability, and Core then signs again with fresh
/// randomness at most three more times, as set in the design of Core.
const MLDSA_ATTEMPTS: usize = 4;

impl MasterSecret {
    /// Signs a user operation that calls an execution function of the account, with the purpose
    /// `QUANSIUM-OPS-1`, and returns the signature field.
    ///
    /// * `key` names the account key. Its chain ID is the chain of the signature.
    /// * `entry_point` is the EntryPoint that calls the account.
    /// * The account is the `sender` of `operation`.
    ///
    /// Core does not show or check what it signs. The caller shows the content to the owner and gets a
    /// confirmation first.
    ///
    /// # Errors
    ///
    /// * [`Error::Verify`] if the operation cannot be encoded, see [`UserOperation::encode`].
    /// * [`Error::RandomSource`] if the random source fails.
    /// * [`Error::SignatureNotVerified`] if the signature does not pass verification.
    pub fn sign_operation(
        &self,
        key: &AccountKeyId,
        entry_point: &Address,
        operation: &UserOperation<'_>,
    ) -> Result<Vec<u8>, Error> {
        self.sign_operation_with(
            key,
            Purpose::Operation,
            entry_point,
            operation,
            &mut Rng::system(),
        )
    }

    /// Signs a user operation that calls a configuration function of the account, with the purpose
    /// `QUANSIUM-CFG-1`, and returns the signature field. The arguments and errors are those of
    /// [`MasterSecret::sign_operation`].
    ///
    /// Such an operation can replace the keys of the account, so the caller asks the owner for a separate
    /// confirmation.
    ///
    /// # Errors
    ///
    /// The same as [`MasterSecret::sign_operation`].
    pub fn sign_configuration(
        &self,
        key: &AccountKeyId,
        entry_point: &Address,
        operation: &UserOperation<'_>,
    ) -> Result<Vec<u8>, Error> {
        self.sign_operation_with(
            key,
            Purpose::Configuration,
            entry_point,
            operation,
            &mut Rng::system(),
        )
    }

    /// Signs the 32 byte `hash` that an application passes to `isValidSignature` of ERC-1271, with the
    /// purpose `QUANSIUM-MSG-1`, and returns the signature field.
    ///
    /// Core does not show or check what it signs. The caller shows the content to the owner and gets a
    /// confirmation first. The caller computes the hash from the content itself. The signature is not
    /// stronger than the collision resistance of that hash, as described in decision 0023.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the random source fails, and [`Error::SignatureNotVerified`] if the
    /// signature does not pass verification.
    pub fn sign_message(
        &self,
        key: &AccountKeyId,
        account: &Address,
        hash: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let message = message_sha512(hash);
        self.sign_account(key, Purpose::Message, account, &message, &mut Rng::system())
    }

    /// Signs a user operation for the purpose with the random source of `rng`.
    pub(crate) fn sign_operation_with<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        &self,
        key: &AccountKeyId,
        purpose: Purpose,
        entry_point: &Address,
        operation: &UserOperation<'_>,
        rng: &mut Rng<F>,
    ) -> Result<Vec<u8>, Error> {
        let message = operation.sha512(entry_point)?;
        self.sign_account(key, purpose, &operation.sender, &message, rng)
    }

    /// Signs `SHA-512(M)` for the purpose and returns the signature field after it has been verified.
    pub(crate) fn sign_account<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        &self,
        key: &AccountKeyId,
        purpose: Purpose,
        account: &Address,
        message_sha512: &[u8; 64],
        rng: &mut Rng<F>,
    ) -> Result<Vec<u8>, Error> {
        let context = Context::new(purpose, key.chain_id, account);
        let representative = representative(&context, message_sha512);
        let public_key = self.account_public_key(key)?;

        let mldsa_signature = {
            let xi = self.mldsa_seed(key)?;
            sign_with_attempts(|| MlDsa65::sign(&xi, &representative, LABEL, rng))?
        };
        let (r, s) = {
            let d = self.p256_private_key(key)?;
            let digest: [u8; 32] = Sha256::digest(representative).into();
            EcdsaP256::sign_prehash(&d, &digest, rng)?
        };

        release_account(&public_key, &context, message_sha512, &mldsa_signature, r, s)
    }
}

/// Encodes the signature field and returns it only if it verifies, as required by CORE-109.
fn release_account(
    public_key: &AccountPublicKey,
    context: &Context,
    message_sha512: &[u8; 64],
    mldsa_signature: &[u8; MLDSA65_SIGNATURE_LEN],
    r: [u8; 32],
    s: [u8; 32],
) -> Result<Vec<u8>, Error> {
    let expanded_key = ExpandedKey::from_public_key(public_key.mldsa_public_key());
    let field = SignatureField::new(
        &expanded_key,
        *public_key.p256_public_key(),
        mldsa_signature,
        r,
        s,
    )
    .map_err(|_| Error::SignatureNotVerified)?;
    let bytes = field.to_vec();

    // The encoding is read back and verified as an account does, steps 3 to 7.
    SignatureField::try_from(bytes.as_slice())
        .and_then(|read| {
            read.verify(
                public_key.commitment(),
                public_key.mldsa_public_key(),
                context,
                message_sha512,
            )
        })
        .map_err(|_| Error::SignatureNotVerified)?;
    Ok(bytes)
}

/// Returns the signature of a recovery request only if it verifies, as required by CORE-109.
fn release_recovery(
    recovery_key: &RecoveryPublicKey,
    chain_id: u64,
    account: &Address,
    request: &RecoveryRequest,
    signature: &[u8; SLHDSA_SIGNATURE_LEN],
) -> Result<Vec<u8>, Error> {
    request
        .verify(recovery_key, chain_id, account, signature)
        .map_err(|_| Error::SignatureNotVerified)?;
    Ok(signature.to_vec())
}

/// Signs a recovery request with the recovery key of `recovery_phrase` and returns the SLH-DSA
/// signature of 16,224 bytes.
///
/// The recovery secret exists only during the call and is erased before it returns, as set in decision
/// 0044. The signature is verified with the recovery key before it is returned.
///
/// The request gives control of the account to the new key. The caller derives its commitment from a key
/// of the owner and reads the counter from the account.
///
/// # Errors
///
/// * The errors of [`RecoverySecret::from_recovery_phrase`] if the phrase is not a recovery phrase.
/// * [`Error::RandomSource`] if the random source fails.
/// * [`Error::SignatureNotVerified`] if the signature does not pass verification.
pub fn sign_recovery_request(
    recovery_phrase: &str,
    chain_id: u64,
    account: &Address,
    request: &RecoveryRequest,
) -> Result<Vec<u8>, Error> {
    RecoverySecret::from_recovery_phrase(recovery_phrase)?.sign_recovery_request(
        chain_id,
        account,
        request,
        &mut Rng::system(),
    )
}

impl RecoverySecret {
    /// Signs the request with `slh_sign` of FIPS 205 and verifies the signature.
    pub(crate) fn sign_recovery_request<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        &self,
        chain_id: u64,
        account: &Address,
        request: &RecoveryRequest,
        rng: &mut Rng<F>,
    ) -> Result<Vec<u8>, Error> {
        let recovery_key = self.recovery_public_key()?;
        let context = RecoveryRequest::context(chain_id, account);
        let signature: [u8; SLHDSA_SIGNATURE_LEN] = {
            let seeds = self.recovery_seeds()?;
            let [sk_seed, sk_prf, pk_seed] = &*seeds;
            SlhDsa::sign(sk_seed, sk_prf, pk_seed, &request.message(), &context, rng)?
        };
        release_recovery(&recovery_key, chain_id, account, request, &signature)
    }
}

/// `M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)` of RFC 10073 for an account context.
pub(crate) fn representative(context: &Context, message_sha512: &[u8; 64]) -> [u8; REPRESENTATIVE_LEN] {
    let mut out = [0; REPRESENTATIVE_LEN];
    let parts = PREFIX
        .iter()
        .chain(LABEL)
        .chain(&[Context::LEN as u8])
        .chain(context.as_bytes())
        .chain(message_sha512);
    for (out, byte) in out.iter_mut().zip(parts) {
        *out = *byte;
    }
    out
}

/// Runs `sign` until it succeeds, at most [`MLDSA_ATTEMPTS`] times. Only [`Error::Backend`] is tried
/// again. A failed random source ends the operation at once, as required by CORE-104.
fn sign_with_attempts<T>(mut sign: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    let mut last = Error::Backend;
    for _ in 0..MLDSA_ATTEMPTS {
        match sign() {
            Err(Error::Backend) => last = Error::Backend,
            result => return result,
        }
    }
    Err(last)
}

// The length of the ML-DSA-65 signature is the one of the signature field.
const _: () = assert!(MLDSA65_SIGNATURE_LEN == 3_309);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::{failing, fixed};
    use quansium_verify::{Error as VerifyError, KeyCommitment, chains};

    fn master() -> MasterSecret {
        MasterSecret::from_bytes(core::array::from_fn(|i| i as u8))
    }

    const KEY: AccountKeyId = AccountKeyId {
        chain_id: chains::ELYSIUM_TESTNET,
        account_index: 0,
        key_index: 0,
    };

    const ACCOUNT: Address = Address::new([0x11; Address::LEN]);

    const OTHER_ACCOUNT: Address = Address::new([0x12; Address::LEN]);

    const OPERATION: UserOperation<'static> = UserOperation {
        sender: ACCOUNT,
        nonce: [0; 32],
        init_code: &[],
        call_data: &[0xb6, 0x1d, 0x27, 0xf6],
        account_gas_limits: [1; 32],
        pre_verification_gas: [2; 32],
        gas_fees: [3; 32],
        paymaster_and_data: &[],
    };

    /// Verifies a field as an account with the key `KEY` does.
    fn verify(
        field: &[u8],
        purpose: Purpose,
        chain_id: u64,
        account: &Address,
        message_sha512: &[u8; 64],
    ) -> Result<(), VerifyError> {
        let public_key = master().account_public_key(&KEY).unwrap();
        SignatureField::try_from(field)?.verify(
            public_key.commitment(),
            public_key.mldsa_public_key(),
            &Context::new(purpose, chain_id, account),
            message_sha512,
        )
    }

    #[test]
    fn the_representative_follows_rfc_10073() {
        let context = Context::new(Purpose::Message, 1, &ACCOUNT);
        let got = representative(&context, &[0xaa; 64]);
        assert_eq!(&got[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&got[32..65], b"COMPSIG-MLDSA65-ECDSA-P256-SHA512");
        assert_eq!(got[65], 42);
        assert_eq!(&got[66..108], context.as_bytes());
        assert_eq!(&got[108..], [0xaa; 64]);
        assert_eq!(got.len(), 172);
    }

    #[test]
    fn signatures_verify_for_their_purpose_chain_and_account_only() {
        let secret = master();
        let entry_point = chains::ENTRY_POINT_V0_9;
        let operation = OPERATION.sha512(&entry_point).unwrap();
        let hash = [7; 32];
        let signed = [
            (
                Purpose::Operation,
                secret.sign_operation(&KEY, &entry_point, &OPERATION).unwrap(),
                operation,
            ),
            (
                Purpose::Configuration,
                secret.sign_configuration(&KEY, &entry_point, &OPERATION).unwrap(),
                operation,
            ),
            (
                Purpose::Message,
                secret.sign_message(&KEY, &ACCOUNT, &hash).unwrap(),
                message_sha512(&hash),
            ),
        ];
        let purposes = [Purpose::Operation, Purpose::Configuration, Purpose::Message];
        for (purpose, field, message) in &signed {
            assert!((SignatureField::MIN_LEN..=SignatureField::MAX_LEN).contains(&field.len()));
            assert_eq!(field[0], 1);
            for other in purposes {
                let expected = if other == *purpose {
                    Ok(())
                } else {
                    Err(VerifyError::InvalidSignature)
                };
                assert_eq!(verify(field, other, KEY.chain_id, &ACCOUNT, message), expected);
            }
            assert_eq!(
                verify(field, *purpose, chains::ELYSIUM_MAINNET, &ACCOUNT, message),
                Err(VerifyError::InvalidSignature)
            );
            assert_eq!(
                verify(field, *purpose, KEY.chain_id, &OTHER_ACCOUNT, message),
                Err(VerifyError::InvalidSignature)
            );
            assert_eq!(
                verify(field, *purpose, KEY.chain_id, &ACCOUNT, &[0; 64]),
                Err(VerifyError::InvalidSignature)
            );
        }
    }

    #[test]
    fn operations_are_signed_for_their_sender_and_entry_point() {
        let secret = master();
        let other = UserOperation {
            sender: OTHER_ACCOUNT,
            ..OPERATION
        };
        let entry_point = chains::ENTRY_POINT_V0_9;
        let field = secret.sign_operation(&KEY, &entry_point, &other).unwrap();
        let message = other.sha512(&entry_point).unwrap();
        assert_eq!(
            verify(&field, Purpose::Operation, KEY.chain_id, &OTHER_ACCOUNT, &message),
            Ok(())
        );
        assert_eq!(
            verify(&field, Purpose::Operation, KEY.chain_id, &ACCOUNT, &message),
            Err(VerifyError::InvalidSignature)
        );
        let message = other.sha512(&Address::new([0; Address::LEN])).unwrap();
        assert_eq!(
            verify(&field, Purpose::Operation, KEY.chain_id, &OTHER_ACCOUNT, &message),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn operations_that_cannot_be_encoded_are_not_signed() {
        // A paymaster signature of 65,535 bytes in a `paymasterAndData` of 62 bytes, with the magic value
        // of EntryPoint 0.9.
        let mut paymaster = [0; 20 + 32 + 2 + 8];
        paymaster[20 + 32..20 + 32 + 2].copy_from_slice(&[0xff, 0xff]);
        paymaster[20 + 32 + 2..].copy_from_slice(&[0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56]);
        let operation = UserOperation {
            paymaster_and_data: &paymaster,
            ..OPERATION
        };
        let entry_point = chains::ENTRY_POINT_V0_9;
        let expected = operation.sha512(&entry_point).unwrap_err();
        assert_eq!(
            master().sign_operation(&KEY, &entry_point, &operation),
            Err(Error::Verify(expected))
        );
    }

    #[test]
    fn each_account_key_signs_with_its_own_keys() {
        let other_key = AccountKeyId { key_index: 1, ..KEY };
        let field = master().sign_message(&other_key, &ACCOUNT, &[7; 32]).unwrap();
        assert_eq!(
            verify(
                &field,
                Purpose::Message,
                KEY.chain_id,
                &ACCOUNT,
                &message_sha512(&[7; 32])
            ),
            Err(VerifyError::CommitmentMismatch)
        );
    }

    #[test]
    fn signing_is_hedged() {
        let secret = master();
        let first = secret.sign_message(&KEY, &ACCOUNT, &[7; 32]).unwrap();
        let second = secret.sign_message(&KEY, &ACCOUNT, &[7; 32]).unwrap();
        assert_ne!(first, second);

        // The same randomness gives the same signature, and other randomness another one, in both
        // components.
        let sign = |data: &[u8]| {
            let message = message_sha512(&[7; 32]);
            let mut rng = Rng::new(fixed(data));
            secret
                .sign_account(&KEY, Purpose::Message, &ACCOUNT, &message, &mut rng)
                .unwrap()
        };
        let mut data = [5; 64];
        let base = sign(&data);
        assert_eq!(sign(&data), base);
        data[0] ^= 1;
        let mldsa_changed = sign(&data);
        data[0] ^= 1;
        data[32] ^= 1;
        let ecdsa_changed = sign(&data);
        let mldsa = 1 + ExpandedKey::LEN + 65..1 + ExpandedKey::LEN + 65 + MLDSA65_SIGNATURE_LEN;
        assert_ne!(mldsa_changed[mldsa.clone()], base[mldsa.clone()]);
        assert_eq!(mldsa_changed[mldsa.end..], base[mldsa.end..]);
        assert_eq!(ecdsa_changed[mldsa.clone()], base[mldsa.clone()]);
        assert_ne!(ecdsa_changed[mldsa.end..], base[mldsa.end..]);
    }

    #[test]
    fn a_failed_random_source_ends_signing() {
        let mut rng = Rng::new(failing);
        assert_eq!(
            master().sign_account(&KEY, Purpose::Message, &ACCOUNT, &[0; 64], &mut rng),
            Err(Error::RandomSource)
        );

        // ML-DSA-65 takes the first 32 bytes and ECDSA the next 32.
        let mut calls = 0;
        let mut rng = Rng::new(|buf: &mut [u8]| {
            calls += 1;
            if calls == 1 {
                buf.fill(5);
                Ok(())
            } else {
                Err(Error::RandomSource)
            }
        });
        assert_eq!(
            master().sign_account(&KEY, Purpose::Message, &ACCOUNT, &[0; 64], &mut rng),
            Err(Error::RandomSource)
        );
    }

    #[test]
    fn ml_dsa_signing_is_tried_four_times_at_most() {
        let mut calls = 0;
        let got = sign_with_attempts(|| {
            calls += 1;
            if calls < 4 { Err(Error::Backend) } else { Ok(calls) }
        });
        assert_eq!(got, Ok(4));

        let mut calls = 0;
        let got: Result<(), Error> = sign_with_attempts(|| {
            calls += 1;
            Err(Error::Backend)
        });
        assert_eq!((got, calls), (Err(Error::Backend), 4));

        let mut calls = 0;
        let got: Result<(), Error> = sign_with_attempts(|| {
            calls += 1;
            Err(Error::RandomSource)
        });
        assert_eq!((got, calls), (Err(Error::RandomSource), 1));
    }

    #[test]
    fn an_account_signature_that_does_not_verify_is_withheld() {
        let secret = master();
        let public_key = secret.account_public_key(&KEY).unwrap();
        let context = Context::new(Purpose::Message, KEY.chain_id, &ACCOUNT);
        let message = message_sha512(&[7; 32]);
        let representative = representative(&context, &message);
        let mldsa = MlDsa65::sign(
            &secret.mldsa_seed(&KEY).unwrap(),
            &representative,
            LABEL,
            &mut Rng::system(),
        )
        .unwrap();
        let digest: [u8; 32] = Sha256::digest(representative).into();
        let d = secret.p256_private_key(&KEY).unwrap();
        let (r, s) = EcdsaP256::sign_prehash(&d, &digest, &mut Rng::system()).unwrap();
        let release = |mldsa: &[u8; MLDSA65_SIGNATURE_LEN], r, s, message| {
            release_account(&public_key, &context, message, mldsa, r, s)
        };
        assert!(release(&mldsa, r, s, &message).is_ok());

        // A fault in either component, or a signature of another message, is not released.
        for i in [0, 48, 1_000, MLDSA65_SIGNATURE_LEN - 1] {
            let mut faulty = mldsa;
            faulty[i] ^= 1;
            assert_eq!(release(&faulty, r, s, &message), Err(Error::SignatureNotVerified));
        }
        let mut faulty = r;
        faulty[31] ^= 1;
        assert_eq!(
            release(&mldsa, faulty, s, &message),
            Err(Error::SignatureNotVerified)
        );
        for faulty in [[0; 32], [0xff; 32], r] {
            assert_eq!(
                release(&mldsa, r, faulty, &message),
                Err(Error::SignatureNotVerified)
            );
        }
        assert_eq!(
            release(&mldsa, r, s, &message_sha512(&[8; 32])),
            Err(Error::SignatureNotVerified)
        );
    }

    #[test]
    fn a_recovery_signature_that_does_not_verify_is_withheld() {
        let (secret, _) = RecoverySecret::generate().unwrap();
        let recovery_key = secret.recovery_public_key().unwrap();
        let request = RecoveryRequest::new(3, KeyCommitment::from_bytes([9; 32]));
        let signature = secret
            .sign_recovery_request(KEY.chain_id, &ACCOUNT, &request, &mut Rng::system())
            .unwrap();
        for i in [0, 24, 8_000, SLHDSA_SIGNATURE_LEN - 1] {
            let mut faulty: [u8; SLHDSA_SIGNATURE_LEN] = signature.as_slice().try_into().unwrap();
            faulty[i] ^= 1;
            assert_eq!(
                release_recovery(&recovery_key, KEY.chain_id, &ACCOUNT, &request, &faulty),
                Err(Error::SignatureNotVerified)
            );
        }
    }

    #[test]
    fn recovery_requests_are_signed_with_the_recovery_key() {
        let (secret, phrase) = RecoverySecret::generate().unwrap();
        let recovery_key = secret.recovery_public_key().unwrap();
        let request = RecoveryRequest::new(3, KeyCommitment::from_bytes([9; 32]));
        let chain_id = chains::ELYSIUM_TESTNET;
        let signature = sign_recovery_request(phrase.as_str(), chain_id, &ACCOUNT, &request).unwrap();
        assert_eq!(signature.len(), RecoveryRequest::SIGNATURE_LEN);
        assert_eq!(
            request.verify(&recovery_key, chain_id, &ACCOUNT, &signature),
            Ok(())
        );
        assert_eq!(
            request.verify(&recovery_key, chains::ELYSIUM_MAINNET, &ACCOUNT, &signature),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            request.verify(&recovery_key, chain_id, &OTHER_ACCOUNT, &signature),
            Err(VerifyError::InvalidSignature)
        );
        let next = RecoveryRequest::new(4, KeyCommitment::from_bytes([9; 32]));
        assert_eq!(
            next.verify(&recovery_key, chain_id, &ACCOUNT, &signature),
            Err(VerifyError::InvalidSignature)
        );

        let mut rng = Rng::new(failing);
        assert_eq!(
            secret.sign_recovery_request(chain_id, &ACCOUNT, &request, &mut rng),
            Err(Error::RandomSource)
        );
    }

    #[test]
    fn recovery_requests_need_a_recovery_phrase() {
        let (_, backup) = MasterSecret::generate().unwrap();
        let request = RecoveryRequest::new(0, KeyCommitment::from_bytes([9; 32]));
        assert_eq!(
            sign_recovery_request(backup.as_str(), 1, &ACCOUNT, &request),
            Err(Error::UnexpectedBackupPhrase)
        );
        assert_eq!(
            sign_recovery_request("", 1, &ACCOUNT, &request),
            Err(Error::InvalidWordCount)
        );
    }
}
