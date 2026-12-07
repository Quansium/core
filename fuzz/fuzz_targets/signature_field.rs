//! The signature field of a user operation or of `isValidSignature`, from the specification of account
//! signatures. A field that is read encodes back to the same bytes, as required by CORE-014.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_verify::SignatureField;

fuzz_target!(|data: &[u8]| {
    if let Ok(field) = SignatureField::try_from(data) {
        assert_eq!(field.to_vec(), data);
        let _ = field.commitment();
    }
});
