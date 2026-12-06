//! Events of an account, as defined in the specification of account keys. Wallets find accounts through
//! these events.

/// First topic of `AccountKeySet(bytes32 indexed commitment)`, the Keccak-256 hash of
/// `AccountKeySet(bytes32)`. The second topic is the key commitment.
pub const ACCOUNT_KEY_SET: [u8; 32] = [
    0xdb, 0x04, 0x7c, 0x14, 0x38, 0xa6, 0xa7, 0x1c, 0x0b, 0x4f, 0x79, 0xac, 0xec, 0xad, 0x03, 0xbf, 0x10,
    0xcc, 0x13, 0x19, 0x3a, 0x56, 0x61, 0xbb, 0xf7, 0x91, 0xc5, 0x6b, 0x5e, 0x5b, 0x89, 0x12,
];

/// First topic of `RecoveryKeySet(bytes32 indexed id)`, the Keccak-256 hash of `RecoveryKeySet(bytes32)`.
/// The second topic is the identifier of the recovery key, see
/// [`RecoveryPublicKey::id`](crate::RecoveryPublicKey::id), or zero after the key was removed.
pub const RECOVERY_KEY_SET: [u8; 32] = [
    0x25, 0x8f, 0x84, 0x81, 0x4a, 0xef, 0xa4, 0x12, 0x8a, 0x80, 0x41, 0x06, 0x39, 0x2d, 0x2f, 0x23, 0x16,
    0xff, 0x9b, 0xe2, 0x4d, 0x24, 0xcb, 0x2a, 0x45, 0xa0, 0x9f, 0xff, 0x52, 0x2e, 0x44, 0xd8,
];

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Keccak256};

    #[test]
    fn topics_are_hashes_of_the_signatures() {
        let hash = |s: &str| -> [u8; 32] { Keccak256::digest(s.as_bytes()).into() };
        assert_eq!(hash("AccountKeySet(bytes32)"), ACCOUNT_KEY_SET);
        assert_eq!(hash("RecoveryKeySet(bytes32)"), RECOVERY_KEY_SET);
    }
}
