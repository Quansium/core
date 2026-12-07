//! The vault, from the specification of the vault, opened with a fixed password.
//!
//! Inputs with parameters of Argon2id that are accepted but above the written values are skipped, because
//! each would take seconds and up to 1 GiB of memory. Parameters outside the accepted ranges are still
//! fuzzed, because Core rejects them before it derives a key.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_core::{MasterSecret, VAULT_LEN};

fn parameter(data: &[u8], offset: usize) -> u32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&data[offset..offset + 4]);
    u32::from_be_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    if data.len() == VAULT_LEN {
        let (m, t, p) = (parameter(data, 15), parameter(data, 19), parameter(data, 23));
        let accepted = (65_536..=1_048_576).contains(&m) && (3..=16).contains(&t) && (4..=16).contains(&p);
        if accepted && (m, t, p) != (65_536, 3, 4) {
            return;
        }
    }
    let _ = MasterSecret::from_vault(data, b"correct horse battery staple");
});
