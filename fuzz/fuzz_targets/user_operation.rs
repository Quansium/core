//! The encoding of a user operation, from the specification of account signatures. `paymasterAndData`
//! comes from the input, because it is the field whose end Core reads.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_verify::{Address, UserOperation, chains};

fuzz_target!(|data: &[u8]| {
    let operation = UserOperation {
        sender: Address::new([1; 20]),
        nonce: [0; 32],
        init_code: &[],
        call_data: &[0xb6, 0x1d, 0x27, 0xf6],
        account_gas_limits: [0; 32],
        pre_verification_gas: [0; 32],
        gas_fees: [0; 32],
        paymaster_and_data: data,
    };
    let encoded = operation.encode(&chains::ENTRY_POINT_V0_9);
    let hash = operation.sha512(&chains::ENTRY_POINT_V0_9);
    assert_eq!(encoded.is_ok(), hash.is_ok());
    if let Ok(encoded) = encoded {
        // The fixed part of M has 161 bytes, including the three lengths. callData has 4 bytes, and the
        // signed part of paymasterAndData is never longer than the field.
        assert!(encoded.len() >= 161 + 4);
        assert!(encoded.len() <= 161 + 4 + data.len());
    }
});
