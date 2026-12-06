use core::fmt;

use crate::{Address, hex, labels};

/// Purpose of an account signature, as defined in the specification of account signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// User operations that call an execution function of the account, label `QUANSIUM-OPS-1`.
    Operation,
    /// User operations that call a configuration function of the account, label `QUANSIUM-CFG-1`.
    Configuration,
    /// Messages checked through `isValidSignature` of ERC-1271, label `QUANSIUM-MSG-1`.
    Message,
}

impl Purpose {
    const fn label(self) -> &'static [u8; labels::LEN] {
        match self {
            Self::Operation => labels::OPERATION,
            Self::Configuration => labels::CONFIGURATION,
            Self::Message => labels::MESSAGE,
        }
    }
}

/// Context of an account signature: `label || u64(chain ID) || account`, 42 bytes.
///
/// The context binds a signature to its purpose, chain and account, as required by CORE-007. The chain ID
/// is a `u64`, so a context for a chain ID of `2^64` or more cannot be created.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Context([u8; Context::LEN]);

const _: () = assert!(labels::LEN + 8 + Address::LEN == Context::LEN);

impl Context {
    /// Length of a context in bytes.
    pub const LEN: usize = 42;

    /// Creates the context of an account signature for the purpose, the chain and the account, which is
    /// the `sender` of its user operations.
    #[must_use]
    pub fn new(purpose: Purpose, chain_id: u64, account: &Address) -> Self {
        Self(encode(purpose.label(), chain_id, account))
    }

    /// Returns the bytes of the context.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// Encodes `label || u64(chain ID) || account`, the layout of the context of account signatures and of
/// recovery requests.
pub(crate) fn encode(label: &[u8; labels::LEN], chain_id: u64, account: &Address) -> [u8; Context::LEN] {
    let chain = chain_id.to_be_bytes();
    let mut out = [0u8; Context::LEN];
    let parts = label.iter().chain(&chain).chain(account.as_bytes());
    for (dst, src) in out.iter_mut().zip(parts) {
        *dst = *src;
    }
    out
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Context(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::{Context, Purpose};
    use crate::{Address, chains};
    use alloc::format;

    fn account() -> Address {
        Address::new(core::array::from_fn(|i| 0xa0 + i as u8))
    }

    #[test]
    fn layout() {
        let ctx = Context::new(Purpose::Operation, chains::ELYSIUM_MAINNET, &account());
        let bytes = ctx.as_bytes();
        assert_eq!(bytes.len(), 42);
        assert_eq!(&bytes[..14], b"QUANSIUM-OPS-1");
        assert_eq!(&bytes[14..22], &[0, 0, 0, 0, 0, 0x01, 0x86, 0x3d]);
        assert_eq!(&bytes[22..], account().as_bytes());
    }

    #[test]
    fn purposes_select_their_labels() {
        let label = |p| Context::new(p, chains::ELYSIUM_TESTNET, &account()).as_bytes()[..14].to_vec();
        assert_eq!(label(Purpose::Operation), b"QUANSIUM-OPS-1");
        assert_eq!(label(Purpose::Configuration), b"QUANSIUM-CFG-1");
        assert_eq!(label(Purpose::Message), b"QUANSIUM-MSG-1");
    }

    #[test]
    fn largest_chain_id() {
        let ctx = Context::new(Purpose::Message, u64::MAX, &account());
        assert_eq!(&ctx.as_bytes()[14..22], &[0xff; 8]);
    }

    #[test]
    fn debug_is_hexadecimal() {
        let ctx = Context::new(Purpose::Operation, 1, &Address::new([0; 20]));
        assert_eq!(
            format!("{ctx:?}"),
            "Context(0x5155414e5349554d2d4f50532d3100000000000000010000000000000000000000000000000000000000)"
        );
    }
}
