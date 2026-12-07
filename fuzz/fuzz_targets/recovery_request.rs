//! The message `M` of a recovery request, from the specification of the recovery request, and the
//! verification of a signature of any length for it. A request that is read encodes back to the same
//! bytes, as required by CORE-014.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_verify::{Address, RecoveryPublicKey, RecoveryRequest};

fuzz_target!(|data: &[u8]| {
    let (message, signature) = data.split_at(data.len().min(40));
    if let Ok(request) = RecoveryRequest::try_from(message) {
        assert_eq!(request.message().as_slice(), message);
        let key = RecoveryPublicKey::new([7; 48]);
        let _ = request.verify(&key, 99_801, &Address::new([1; 20]), signature);
    }
});
