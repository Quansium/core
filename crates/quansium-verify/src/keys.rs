use core::fmt;

use sha2::{Digest, Sha256};

use crate::{Error, hex, labels};

/// Public key of ML-DSA-65 as defined in FIPS 204, `pk = rho || t1`, 1,952 bytes.
///
/// Every byte string of this length is a valid encoding, because each coefficient of `t1` takes all 10
/// bits of its encoding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsaPublicKey([u8; MlDsaPublicKey::LEN]);

impl MlDsaPublicKey {
    /// Length of the public key in bytes.
    pub const LEN: usize = 1_952;

    /// Creates the public key from its bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for MlDsaPublicKey {
    type Error = Error;

    /// Reads the public key from exactly 1,952 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the slice does not have 1,952 bytes.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; Self::LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsaPublicKey(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

/// P-256 public key of an account, the uncompressed point `0x04 || x || y` of SEC 1, 65 bytes.
///
/// The point lies on the curve and is not the point at infinity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct P256PublicKey([u8; P256PublicKey::LEN]);

impl P256PublicKey {
    /// Length of the public key in bytes.
    pub const LEN: usize = 65;

    /// Returns the bytes of the public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for P256PublicKey {
    type Error = Error;

    /// Reads the public key from an uncompressed point and checks that it lies on the curve.
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidLength`] if the slice does not have 65 bytes.
    /// * [`Error::InvalidPublicKey`] if the first byte is not `0x04`, a coordinate is not below the field
    ///   prime or the point is not on the curve.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = <[u8; Self::LEN]>::try_from(bytes).map_err(|_| Error::InvalidLength)?;
        if bytes.first() != Some(&0x04) {
            return Err(Error::InvalidPublicKey);
        }
        p256::PublicKey::from_sec1_bytes(&bytes).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256PublicKey(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

/// Public key of the recovery key, SLH-DSA-SHA2-192s as defined in FIPS 205, `PK.seed || PK.root`,
/// 48 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryPublicKey([u8; RecoveryPublicKey::LEN]);

impl RecoveryPublicKey {
    /// Length of the public key in bytes.
    pub const LEN: usize = 48;

    /// Creates the public key from its bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Returns the identifier of the key in the event `RecoveryKeySet`,
    /// `SHA-256("QUANSIUM-RID-1" || R)`.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(labels::RECOVERY_ID)
            .chain_update(self.0)
            .finalize()
            .into()
    }
}

impl TryFrom<&[u8]> for RecoveryPublicKey {
    type Error = Error;

    /// Reads the public key from exactly 48 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the slice does not have 48 bytes.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; Self::LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

impl fmt::Debug for RecoveryPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPublicKey(")?;
        hex::write(f, &self.0)?;
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec::Vec};

    use crate::tests::P256_BASE_POINT as G;

    #[test]
    fn ml_dsa_public_key_has_1952_bytes() {
        let bytes: Vec<u8> = (0..1952).map(|i| i as u8).collect();
        let key = MlDsaPublicKey::try_from(&bytes[..]).unwrap();
        assert_eq!(&key.as_bytes()[..], &bytes[..]);
        assert_eq!(MlDsaPublicKey::new(*key.as_bytes()), key);
        assert_eq!(
            MlDsaPublicKey::try_from(&bytes[..1951]),
            Err(Error::InvalidLength)
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(MlDsaPublicKey::try_from(&longer[..]), Err(Error::InvalidLength));
        assert!(format!("{key:?}").starts_with("MlDsaPublicKey(0x00010203"));
    }

    #[test]
    fn p256_base_point_is_accepted() {
        let key = P256PublicKey::try_from(&G[..]).unwrap();
        assert_eq!(key.as_bytes(), &G);
        assert!(format!("{key:?}").starts_with("P256PublicKey(0x046b17d1"));
    }

    #[test]
    fn p256_points_off_the_curve_are_rejected() {
        let mut bad = G;
        bad[64] ^= 1;
        assert_eq!(P256PublicKey::try_from(&bad[..]), Err(Error::InvalidPublicKey));
        assert_eq!(
            P256PublicKey::try_from(&[4u8; 65][..]),
            Err(Error::InvalidPublicKey)
        );
        let mut zero = [0u8; 65];
        zero[0] = 4;
        assert_eq!(P256PublicKey::try_from(&zero[..]), Err(Error::InvalidPublicKey));
        // x equal to the field prime p.
        let mut x_is_p = G;
        x_is_p[1..33].copy_from_slice(&[
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]);
        assert_eq!(P256PublicKey::try_from(&x_is_p[..]), Err(Error::InvalidPublicKey));
    }

    #[test]
    fn p256_needs_the_uncompressed_form() {
        // The compressed form of G, and G with the prefix of other forms.
        let mut compressed = [0u8; 33];
        compressed[0] = 0x03;
        compressed[1..].copy_from_slice(&G[1..33]);
        assert_eq!(
            P256PublicKey::try_from(&compressed[..]),
            Err(Error::InvalidLength)
        );
        for prefix in [0x00, 0x02, 0x03, 0x06, 0x07] {
            let mut other = G;
            other[0] = prefix;
            assert_eq!(P256PublicKey::try_from(&other[..]), Err(Error::InvalidPublicKey));
        }
        assert_eq!(P256PublicKey::try_from(&[0u8][..]), Err(Error::InvalidLength));
        assert_eq!(P256PublicKey::try_from(&G[..64]), Err(Error::InvalidLength));
    }

    #[test]
    fn recovery_public_key_and_its_identifier() {
        let bytes: [u8; 48] = core::array::from_fn(|i| 0xc0 ^ i as u8);
        let key = RecoveryPublicKey::try_from(&bytes[..]).unwrap();
        assert_eq!(key, RecoveryPublicKey::new(bytes));
        assert_eq!(key.as_bytes(), &bytes);
        assert_eq!(
            RecoveryPublicKey::try_from(&bytes[..47]),
            Err(Error::InvalidLength)
        );
        assert!(format!("{key:?}").starts_with("RecoveryPublicKey(0xc0c1"));

        let mut input = Vec::from(&b"QUANSIUM-RID-1"[..]);
        input.extend_from_slice(&bytes);
        assert_eq!(input.len(), 62);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(key.id(), expected);
    }
}
