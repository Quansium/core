//! Labels of the formats of this crate, as listed in the specifications. Every label is unique across
//! all formats and names the version of its format in its last character.

/// Length of every label in bytes.
pub(crate) const LEN: usize = 14;

/// Salt of HKDF for keys derived from the master secret.
pub(crate) const DERIVATION: &[u8; LEN] = b"QUANSIUM-DRV-1";

/// Salt of HKDF for the recovery key.
pub(crate) const RECOVERY_KEY: &[u8; LEN] = b"QUANSIUM-RKG-1";

/// Label of the checksum of the backup phrase.
pub(crate) const BACKUP_PHRASE: &[u8; LEN] = b"QUANSIUM-BAK-1";

/// Label of the checksum of the recovery phrase.
pub(crate) const RECOVERY_PHRASE: &[u8; LEN] = b"QUANSIUM-RPH-1";

/// Label and version of the vault.
pub(crate) const VAULT: &[u8; LEN] = b"QUANSIUM-VLT-1";

#[cfg(test)]
mod tests {
    use super::*;

    /// The hexadecimal values of the table of labels in the specifications.
    #[test]
    fn match_the_specifications() {
        let table: [(&[u8; LEN], u128); 5] = [
            (DERIVATION, 0x5155414e5349554d2d4452562d31),
            (RECOVERY_KEY, 0x5155414e5349554d2d524b472d31),
            (BACKUP_PHRASE, 0x5155414e5349554d2d42414b2d31),
            (RECOVERY_PHRASE, 0x5155414e5349554d2d5250482d31),
            (VAULT, 0x5155414e5349554d2d564c542d31),
        ];
        for (label, hex) in table {
            assert_eq!(&hex.to_be_bytes()[2..], label);
        }
    }
}
