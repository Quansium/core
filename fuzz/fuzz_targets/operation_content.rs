//! The content of a user operation, which is shown before signing. Every input that is read must equal the
//! strict encoding of what was read, so nothing in it stays hidden.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_verify::{Action, Address, Call, UserOperation};

fn word(value: usize) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&(value as u64).to_be_bytes());
    word
}

fn address(out: &mut Vec<u8>, address: &Address) {
    out.extend([0; 12]);
    out.extend(address.as_bytes());
}

fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(word(bytes.len()));
    out.extend(bytes);
    out.resize(out.len() + bytes.len().next_multiple_of(32) - bytes.len(), 0);
}

fn tuple(call: &Call<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    address(&mut out, &call.target);
    out.extend(call.value);
    out.extend(word(96));
    bytes(&mut out, call.data);
    out
}

fn encode(action: &Action<'_>, selector: [u8; 4]) -> Vec<u8> {
    let mut out = selector.to_vec();
    match action {
        Action::Calls(calls) if selector == [0xb6, 0x1d, 0x27, 0xf6] => {
            assert_eq!(calls.len(), 1);
            out.extend(tuple(&calls[0]));
        }
        Action::Calls(calls) => {
            let tuples: Vec<_> = calls.iter().map(tuple).collect();
            out.extend(word(32));
            out.extend(word(calls.len()));
            let mut at = 32 * calls.len();
            for tuple in &tuples {
                out.extend(word(at));
                at += tuple.len();
            }
            out.extend(tuples.concat());
        }
        Action::RotateAccountKey(commitment) => out.extend(commitment.as_bytes()),
        Action::SetRecoveryKey(key) => {
            out.extend(word(32));
            bytes(&mut out, key.as_ref().map_or(&[][..], |key| key.as_bytes()));
        }
        Action::RequestUpgrade(implementation) => address(&mut out, implementation),
        Action::RequestDelayChange(delay) => out.extend(delay),
        _ => {}
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let operation = |init_code, call_data| UserOperation {
        sender: Address::new([1; 20]),
        nonce: [0; 32],
        init_code,
        call_data,
        account_gas_limits: [0; 32],
        pre_verification_gas: [0; 32],
        gas_fees: [0; 32],
        paymaster_and_data: &[],
    };
    if let Ok(content) = operation(&[], data).content() {
        let selector = *data.first_chunk().unwrap();
        assert_eq!(encode(&content.action, selector), data);
    }
    // cancelRecovery()
    if let Ok(content) = operation(data, &[0x0b, 0xa2, 0x34, 0xd6]).content() {
        let mut expected = Vec::new();
        if let Some(creation) = content.creation {
            expected.extend(creation.factory.as_bytes());
            expected.extend([0xf8, 0xa5, 0x93, 0x70]);
            expected.extend(creation.commitment.as_bytes());
            expected.extend(word(64));
            bytes(
                &mut expected,
                creation
                    .recovery_key
                    .as_ref()
                    .map_or(&[][..], |key| key.as_bytes()),
            );
        }
        assert_eq!(expected, data);
    }
});
