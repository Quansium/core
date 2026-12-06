//! Labels of the formats, as listed in the specifications. Every label is unique across all formats and
//! names the version of its format in its last character.

/// Length of every label in bytes.
pub(crate) const LEN: usize = 14;

/// Context of user operations that call execution functions of the account.
pub(crate) const OPERATION: &[u8; LEN] = b"QUANSIUM-OPS-1";

/// Context of user operations that call configuration functions of the account.
pub(crate) const CONFIGURATION: &[u8; LEN] = b"QUANSIUM-CFG-1";

/// Context of messages checked through `isValidSignature` of ERC-1271.
pub(crate) const MESSAGE: &[u8; LEN] = b"QUANSIUM-MSG-1";

/// Account key commitment.
pub(crate) const KEY: &[u8; LEN] = b"QUANSIUM-KEY-1";

/// Salt of the address of an account.
pub(crate) const ACCOUNT: &[u8; LEN] = b"QUANSIUM-ACC-1";

/// Context of recovery requests.
pub(crate) const RECOVERY: &[u8; LEN] = b"QUANSIUM-REC-1";

/// Identifier of the recovery key in its event.
pub(crate) const RECOVERY_ID: &[u8; LEN] = b"QUANSIUM-RID-1";

#[cfg(test)]
mod tests {
    use super::*;

    /// The hexadecimal values of the table of labels in the specifications.
    #[test]
    fn match_the_specifications() {
        let table: [(&[u8; LEN], u128); 7] = [
            (OPERATION, 0x5155414e5349554d2d4f50532d31),
            (CONFIGURATION, 0x5155414e5349554d2d4346472d31),
            (MESSAGE, 0x5155414e5349554d2d4d53472d31),
            (KEY, 0x5155414e5349554d2d4b45592d31),
            (ACCOUNT, 0x5155414e5349554d2d4143432d31),
            (RECOVERY, 0x5155414e5349554d2d5245432d31),
            (RECOVERY_ID, 0x5155414e5349554d2d5249442d31),
        ];
        for (label, hex) in table {
            assert_eq!(&hex.to_be_bytes()[2..], label);
        }
    }
}
