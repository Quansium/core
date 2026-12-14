//! The signature field of an account, as defined in the specification of account signatures.

use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha512};

use crate::backend::MLDSA65_SIGNATURE_LEN;
use crate::ecdsa::EcdsaSignature;
use crate::{Context, Error, ExpandedKey, KeyCommitment, MlDsaPublicKey, P256PublicKey, composite};

/// Version of the signature field.
const VERSION: u8 = 1;

/// Signature field of an account, `u8(1) || K || Q || mldsaSignature || ecdsaSignature`.
///
/// It is the `signature` of a user operation and the `signature` argument of `isValidSignature` of
/// ERC-1271. The field borrows the expanded key and the ML-DSA-65 signature from the bytes it was read
/// from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureField<'a> {
    expanded_key: &'a [u8; ExpandedKey::LEN],
    p256_public_key: P256PublicKey,
    mldsa_signature: &'a [u8; MLDSA65_SIGNATURE_LEN],
    ecdsa_signature: EcdsaSignature,
}

impl<'a> SignatureField<'a> {
    /// Length of the shortest signature field in bytes.
    pub const MIN_LEN: usize = Self::FIXED_LEN + EcdsaSignature::MIN_DER_LEN;

    /// Length of the longest signature field in bytes.
    pub const MAX_LEN: usize = Self::FIXED_LEN + EcdsaSignature::MAX_DER_LEN;

    /// Length of the field before the ECDSA signature.
    const FIXED_LEN: usize = 1 + ExpandedKey::LEN + P256PublicKey::LEN + MLDSA65_SIGNATURE_LEN;

    /// Builds a signature field from its parts, for a signer. The ECDSA signature is given as `r` and `s`,
    /// big-endian, and encoded in minimal DER.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignatureEncoding`] if `r` or `s` is not in `[1, n - 1]`.
    pub fn new(
        expanded_key: &'a ExpandedKey,
        p256_public_key: P256PublicKey,
        mldsa_signature: &'a [u8; MLDSA65_SIGNATURE_LEN],
        r: [u8; 32],
        s: [u8; 32],
    ) -> Result<Self, Error> {
        Ok(Self {
            expanded_key: expanded_key.as_bytes(),
            p256_public_key,
            mldsa_signature,
            ecdsa_signature: EcdsaSignature::from_scalars(r, s).ok_or(Error::InvalidSignatureEncoding)?,
        })
    }

    /// Returns the expanded ML-DSA-65 key `K`.
    #[must_use]
    pub const fn expanded_key(&self) -> &[u8; ExpandedKey::LEN] {
        self.expanded_key
    }

    /// Returns the P-256 public key `Q`.
    #[must_use]
    pub const fn p256_public_key(&self) -> &P256PublicKey {
        &self.p256_public_key
    }

    /// Returns the ML-DSA-65 signature.
    #[must_use]
    pub const fn mldsa_signature(&self) -> &[u8; MLDSA65_SIGNATURE_LEN] {
        self.mldsa_signature
    }

    /// Computes the key commitment of `K` and `Q`, which the account compares with its stored commitment.
    #[must_use]
    pub fn commitment(&self) -> KeyCommitment {
        KeyCommitment::from_parts(self.expanded_key, &self.p256_public_key)
    }

    /// Verifies the signature as an account does in steps 4 to 7 of the specification, with the ML-DSA-65
    /// public key from the caller in place of `K`. Step 3 is reading the field with `TryFrom`.
    ///
    /// * `commitment` is the key commitment stored in the account. It must be read from the account, because
    ///   a commitment from the same source as the signature proves nothing.
    /// * `public_key` is the ML-DSA-65 public key of the account key. Its expanded key must equal `K`.
    /// * `context` names the purpose, the chain and the account.
    /// * `message_sha512` is `SHA-512(M)`: [`UserOperation::sha512`](crate::UserOperation::sha512) for a
    ///   user operation, or [`message_sha512`] for the hash passed to `isValidSignature`.
    ///
    /// # Errors
    ///
    /// * [`Error::CommitmentMismatch`] if `K` and `Q` do not match `commitment`.
    /// * [`Error::KeyMismatch`] if the expanded key of `public_key` is not `K`.
    /// * [`Error::InvalidSignature`] if the ECDSA or the ML-DSA-65 component is not valid.
    pub fn verify(
        &self,
        commitment: &KeyCommitment,
        public_key: &MlDsaPublicKey,
        context: &Context,
        message_sha512: &[u8; 64],
    ) -> Result<(), Error> {
        if self.commitment() != *commitment {
            return Err(Error::CommitmentMismatch);
        }
        if ExpandedKey::from_public_key(public_key).as_bytes() != self.expanded_key {
            return Err(Error::KeyMismatch);
        }
        let valid = composite::verify(
            public_key,
            &self.p256_public_key,
            context.as_bytes(),
            message_sha512,
            self.mldsa_signature,
            &self.ecdsa_signature,
        );
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// Returns the encoding of the field, which equals the bytes it was read from.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::MAX_LEN);
        out.push(VERSION);
        out.extend_from_slice(self.expanded_key);
        out.extend_from_slice(self.p256_public_key.as_bytes());
        out.extend_from_slice(self.mldsa_signature);
        self.ecdsa_signature.write_der(&mut out);
        out
    }
}

impl<'a> TryFrom<&'a [u8]> for SignatureField<'a> {
    type Error = Error;

    /// Reads a signature field, step 3 of the verification in the specification.
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidLength`] if the field does not have between 41,495 and 41,559 bytes.
    /// * [`Error::UnsupportedVersion`] if the first byte is not 1.
    /// * [`Error::InvalidPublicKey`] if `Q` is not an uncompressed point on P-256.
    /// * [`Error::InvalidSignatureEncoding`] if the ECDSA signature is not the minimal DER encoding of `r`
    ///   and `s` in `[1, n - 1]`.
    fn try_from(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&bytes.len()) {
            return Err(Error::InvalidLength);
        }
        let (&version, rest) = bytes.split_first().ok_or(Error::InvalidLength)?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let (expanded_key, rest) = rest.split_first_chunk().ok_or(Error::InvalidLength)?;
        let (p256_public_key, rest) = rest
            .split_first_chunk::<{ P256PublicKey::LEN }>()
            .ok_or(Error::InvalidLength)?;
        let (mldsa_signature, der) = rest.split_first_chunk().ok_or(Error::InvalidLength)?;
        Ok(Self {
            expanded_key,
            p256_public_key: P256PublicKey::try_from(p256_public_key.as_slice())?,
            mldsa_signature,
            ecdsa_signature: EcdsaSignature::from_der(der)?,
        })
    }
}

impl fmt::Debug for SignatureField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureField")
            .field("commitment", &self.commitment())
            .field("p256_public_key", &self.p256_public_key)
            .field("ecdsa_signature", &self.ecdsa_signature)
            .finish_non_exhaustive()
    }
}

/// `SHA-512(M)` of a message signed for `isValidSignature` of ERC-1271, where `M` is the 32 byte `hash`
/// passed to it.
#[must_use]
pub fn message_sha512(hash: &[u8; 32]) -> [u8; 64] {
    Sha512::digest(hash).into()
}
