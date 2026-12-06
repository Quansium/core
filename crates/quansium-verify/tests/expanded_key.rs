//! The expanded ML-DSA-65 key K of public keys from NIST test vectors, compared with K computed
//! independently. The sources are named in `tests/data/README.md`.

use quansium_verify::{ExpandedKey, MlDsaPublicKey};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("data/mldsa65-expanded-keys.txt");

#[test]
fn expanded_keys_match_independent_vectors() {
    let decode = |hex: &str| -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut count = 0;
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let (pk, hash) = line.split_once(' ').unwrap();
        let pk = MlDsaPublicKey::try_from(&decode(pk)[..]).unwrap();
        let expanded = ExpandedKey::from_public_key(&pk);
        assert_eq!(Sha256::digest(expanded.as_bytes()).as_slice(), &decode(hash)[..]);
        count += 1;
    }
    assert_eq!(count, 25);
}
