use core::fmt;

use crate::{Error, hex};

/// Address of 20 bytes, such as the address of an account or of the EntryPoint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address([u8; Address::LEN]);

impl Address {
    /// Length of an address in bytes.
    pub const LEN: usize = 20;

    /// Creates an address from its bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the address.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Address {
    type Error = Error;

    /// Reads an address from exactly 20 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the slice does not have 20 bytes.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; Self::LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

/// Lowercase hexadecimal with the prefix `0x`, without the checksum of ERC-55.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Address(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::Address;
    use crate::Error;
    use alloc::format;

    #[test]
    fn reads_exactly_twenty_bytes() {
        let bytes: [u8; 20] = core::array::from_fn(|i| i as u8);
        assert_eq!(Address::try_from(&bytes[..]), Ok(Address::new(bytes)));
        assert_eq!(Address::try_from(&bytes[..19]), Err(Error::InvalidLength));
        assert_eq!(Address::try_from(&[0u8; 21][..]), Err(Error::InvalidLength));
        assert_eq!(Address::try_from(&[][..]), Err(Error::InvalidLength));
        assert_eq!(Address::new(bytes).as_bytes(), &bytes);
    }

    #[test]
    fn formats_as_lowercase_hexadecimal() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0xab;
        bytes[19] = 0x01;
        let address = Address::new(bytes);
        assert_eq!(format!("{address}"), "0xab00000000000000000000000000000000000001");
        assert_eq!(
            format!("{address:?}"),
            "Address(0xab00000000000000000000000000000000000001)"
        );
    }
}
