//! The backup phrase and the recovery phrase, from the specification of phrases. A phrase is accepted as
//! one kind at most.

#![no_main]

use libfuzzer_sys::fuzz_target;
use quansium_core::{MasterSecret, RecoverySecret};

fuzz_target!(|data: &[u8]| {
    let Ok(phrase) = core::str::from_utf8(data) else {
        return;
    };
    let backup = MasterSecret::from_backup_phrase(phrase);
    let recovery = RecoverySecret::from_recovery_phrase(phrase);
    assert!(!(backup.is_ok() && recovery.is_ok()));
});
