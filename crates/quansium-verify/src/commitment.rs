use core::fmt;

use sha2::{Digest, Sha256};

use crate::{ExpandedKey, MlDsaPublicKey, P256PublicKey, hex, labels};

/// Commitment of an account to its key, `C = SHA-256("QUANSIUM-KEY-1" || K || Q)`.
///
/// The account stores `C` in one storage slot and emits it in the event `AccountKeySet`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyCommitment([u8; 32]);

impl KeyCommitment {
    /// Computes the commitment from the expanded ML-DSA-65 key and the P-256 public key.
    #[must_use]
    pub fn new(expanded: &ExpandedKey, ecdsa: &P256PublicKey) -> Self {
        Self::from_parts(expanded.as_bytes(), ecdsa)
    }

    /// Computes the commitment from the bytes of `K`, such as `K` in a signature field.
    pub(crate) fn from_parts(expanded: &[u8; ExpandedKey::LEN], ecdsa: &P256PublicKey) -> Self {
        Self(
            Sha256::new()
                .chain_update(labels::KEY)
                .chain_update(expanded)
                .chain_update(ecdsa.as_bytes())
                .finalize()
                .into(),
        )
    }

    /// Computes the commitment from the two public keys of the account key.
    #[must_use]
    pub fn from_public_keys(mldsa: &MlDsaPublicKey, ecdsa: &P256PublicKey) -> Self {
        Self::new(&ExpandedKey::from_public_key(mldsa), ecdsa)
    }

    /// Creates a commitment from its 32 bytes, such as a value read from an account or an event.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the commitment.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for KeyCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyCommitment(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec::Vec};

    #[test]
    fn layout() {
        let mldsa = MlDsaPublicKey::new([7; 1952]);
        let ecdsa = P256PublicKey::try_from(&crate::tests::P256_BASE_POINT[..]).unwrap();
        let expanded = ExpandedKey::from_public_key(&mldsa);

        let mut input = Vec::from(&b"QUANSIUM-KEY-1"[..]);
        input.extend_from_slice(expanded.as_bytes());
        input.extend_from_slice(ecdsa.as_bytes());
        assert_eq!(input.len(), 38_191);
        let expected: [u8; 32] = Sha256::digest(&input).into();

        let c = KeyCommitment::new(&expanded, &ecdsa);
        assert_eq!(c.as_bytes(), &expected);
        assert_eq!(KeyCommitment::from_public_keys(&mldsa, &ecdsa), c);
        assert_eq!(KeyCommitment::from_bytes(expected), c);
        assert_eq!(
            format!("{:?}", KeyCommitment::from_bytes([0xab; 32])),
            ["KeyCommitment(0x", &"ab".repeat(32), ")"].concat()
        );
    }
}
