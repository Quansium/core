//! Chains of Elysium and the EntryPoint of Quansium accounts, as required by CORE-206.
//!
//! The addresses of the account factory and the account implementation are added with the contracts.

use crate::Address;

/// Chain ID of Elysium mainnet.
pub const ELYSIUM_MAINNET: u64 = 99_901;

/// Chain ID of Elysium testnet.
pub const ELYSIUM_TESTNET: u64 = 99_801;

/// Canonical address of the ERC-4337 EntryPoint 0.9, `0x433709009B8330FDa32311DF1C2AFA402eD8D009`.
///
/// Quansium accounts are validated by this EntryPoint on both chains.
pub const ENTRY_POINT_V0_9: Address = Address::new([
    0x43, 0x37, 0x09, 0x00, 0x9b, 0x83, 0x30, 0xfd, 0xa3, 0x23, 0x11, 0xdf, 0x1c, 0x2a, 0xfa, 0x40, 0x2e,
    0xd8, 0xd0, 0x09,
]);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn chain_ids() {
        assert_eq!(ELYSIUM_MAINNET, 99901);
        assert_eq!(ELYSIUM_TESTNET, 99801);
    }

    #[test]
    fn entry_point_address() {
        assert_eq!(
            ENTRY_POINT_V0_9.to_string(),
            "0x433709009b8330fda32311df1c2afa402ed8d009"
        );
    }
}
