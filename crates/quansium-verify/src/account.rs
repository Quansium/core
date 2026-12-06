//! Address of an account, as defined in the specification of account keys.
//!
//! The factory and the hash of the creation code of its proxy are arguments, because they are defined with
//! the contracts.

use sha2::{Digest, Sha256};
use sha3::{Digest as _, Keccak256};

use crate::{Address, KeyCommitment, RecoveryPublicKey, labels};

/// Salt of the address of an account, `SHA-256("QUANSIUM-ACC-1" || I)`, from its initial settings `I`:
/// the key commitment and, if the account has one, the recovery key.
#[must_use]
pub fn salt(commitment: &KeyCommitment, recovery: Option<&RecoveryPublicKey>) -> [u8; 32] {
    let hash = Sha256::new()
        .chain_update(labels::ACCOUNT)
        .chain_update(commitment.as_bytes());
    let hash = match recovery {
        None => hash.chain_update([0]),
        Some(key) => hash.chain_update([1]).chain_update(key.as_bytes()),
    };
    hash.finalize().into()
}

/// Address of a contract that `deployer` creates with `CREATE2` as defined in EIP-1014,
/// `keccak256(0xff || deployer || salt || init_code_hash)[12:32]`.
#[must_use]
pub fn create2(deployer: &Address, salt: &[u8; 32], init_code_hash: &[u8; 32]) -> Address {
    let hash: [u8; 32] = Keccak256::new()
        .chain_update([0xff])
        .chain_update(deployer.as_bytes())
        .chain_update(salt)
        .chain_update(init_code_hash)
        .finalize()
        .into();
    let mut out = [0u8; Address::LEN];
    for (dst, src) in out.iter_mut().zip(hash.iter().skip(12)) {
        *dst = *src;
    }
    Address::new(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec::Vec};

    fn keccak(data: &[u8]) -> [u8; 32] {
        <Keccak256 as sha3::Digest>::digest(data).into()
    }

    fn address(hex: &str) -> Address {
        let bytes: Vec<u8> = (0..40)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        Address::try_from(&bytes[..]).unwrap()
    }

    #[test]
    fn salt_without_recovery_key() {
        let c = KeyCommitment::from_bytes([0x42; 32]);
        let mut input = Vec::from(&b"QUANSIUM-ACC-1"[..]);
        input.extend_from_slice(&[0x42; 32]);
        input.push(0);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(salt(&c, None), expected);
    }

    #[test]
    fn salt_with_recovery_key() {
        let c = KeyCommitment::from_bytes([0x42; 32]);
        let r = RecoveryPublicKey::new([0x17; 48]);
        let mut input = Vec::from(&b"QUANSIUM-ACC-1"[..]);
        input.extend_from_slice(&[0x42; 32]);
        input.push(1);
        input.extend_from_slice(&[0x17; 48]);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(salt(&c, Some(&r)), expected);
        assert_ne!(salt(&c, Some(&r)), salt(&c, None));
    }

    /// Examples 0 to 5 of EIP-1014.
    #[test]
    fn eip_1014_examples() {
        let mut feed = [0u8; 32];
        feed[12..14].copy_from_slice(&[0xfe, 0xed]);
        let mut cafebabe = [0u8; 32];
        cafebabe[28..].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        let deadbeef_x11 = [0xde, 0xad, 0xbe, 0xef].repeat(11);
        let cases: [(&str, [u8; 32], &[u8], &str); 6] = [
            (
                "0000000000000000000000000000000000000000",
                [0; 32],
                &[0x00],
                "4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38",
            ),
            (
                "deadbeef00000000000000000000000000000000",
                [0; 32],
                &[0x00],
                "b928f69bb1d91cd65274e3c79d8986362984fda3",
            ),
            (
                "deadbeef00000000000000000000000000000000",
                feed,
                &[0x00],
                "d04116cdd17bebe565eb2422f2497e06cc1c9833",
            ),
            (
                "0000000000000000000000000000000000000000",
                [0; 32],
                &[0xde, 0xad, 0xbe, 0xef],
                "70f2b2914a2a4b783faefb75f459a580616fcb5e",
            ),
            (
                "00000000000000000000000000000000deadbeef",
                cafebabe,
                &[0xde, 0xad, 0xbe, 0xef],
                "60f3f640a8508fc6a86d45df051962668e1e8ac7",
            ),
            (
                "00000000000000000000000000000000deadbeef",
                cafebabe,
                &deadbeef_x11,
                "1d8bfdc5d46dc4f61d6b6115972536ebe6a8854c",
            ),
        ];
        for (deployer, salt, init_code, expected) in cases {
            let got = create2(&address(deployer), &salt, &keccak(init_code));
            assert_eq!(got.to_string(), ["0x", expected].concat());
        }
    }
}
