//! The P-256 public key, the ML-DSA-65 public key and the recovery public key, from the specification of
//! account keys. A key that is read encodes back to the same bytes, as required by CORE-014.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_verify::{ExpandedKey, MlDsaPublicKey, P256PublicKey, RecoveryPublicKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = P256PublicKey::try_from(data) {
        assert_eq!(key.as_bytes().as_slice(), data);
    }
    if let Ok(key) = MlDsaPublicKey::try_from(data) {
        assert_eq!(key.as_bytes().as_slice(), data);
        let _ = ExpandedKey::from_public_key(&key);
    }
    if let Ok(key) = RecoveryPublicKey::try_from(data) {
        assert_eq!(key.as_bytes().as_slice(), data);
        let _ = key.id();
    }
});
