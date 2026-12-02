//! ML-KEM-768 candidates (FIPS 203).

#[cfg(any(feature = "fips203", feature = "libcrux-ml-kem"))]
use crate::array;

pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
pub const DECAPSULATION_KEY_BYTES: usize = 2400;
pub const CIPHERTEXT_BYTES: usize = 1088;

/// Common interface. Decapsulation keys use the expanded encoding of FIPS 203.
pub trait MlKem768: Sync {
    fn name(&self) -> &'static str;
    /// Algorithm 16, `ML-KEM.KeyGen_internal`. Returns the encapsulation and the decapsulation key.
    fn keygen(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>);
    /// Algorithm 17, `ML-KEM.Encaps_internal`. Returns the ciphertext and the shared key, or
    /// `None` if the library rejects the encapsulation key.
    fn encaps(&self, ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)>;
    /// Algorithm 18, `ML-KEM.Decaps_internal`. Returns `None` if the library rejects an input.
    fn decaps(&self, dk: &[u8], c: &[u8]) -> Option<Vec<u8>>;
}

pub fn candidates() -> Vec<Box<dyn MlKem768>> {
    vec![
        #[cfg(feature = "ml-kem")]
        (Box::new(RustCrypto) as Box<dyn MlKem768>),
        #[cfg(feature = "fips203")]
        (Box::new(Fips203) as Box<dyn MlKem768>),
        #[cfg(feature = "libcrux-ml-kem")]
        (Box::new(Libcrux) as Box<dyn MlKem768>),
    ]
}

/// `ml-kem` from RustCrypto.
#[cfg(feature = "ml-kem")]
pub struct RustCrypto;

#[cfg(feature = "ml-kem")]
#[allow(deprecated)]
impl MlKem768 for RustCrypto {
    fn name(&self) -> &'static str {
        "ml-kem"
    }

    fn keygen(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use ml_kem::{ExpandedKeyEncoding, KeyExport};
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let key = ml_kem::DecapsulationKey768::from_seed(seed.into());
        (
            key.encapsulation_key().to_bytes().to_vec(),
            key.to_expanded_bytes().to_vec(),
        )
    }

    fn encaps(&self, ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
        let key = ml_kem::EncapsulationKey768::new(&ek.try_into().ok()?).ok()?;
        let (c, k) = key.encapsulate_deterministic(&(*m).into());
        Some((c.to_vec(), k.to_vec()))
    }

    fn decaps(&self, dk: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        use ml_kem::Decapsulate;
        let key = ml_kem::DecapsulationKey768::from_expanded(&dk.try_into().ok()?).ok()?;
        let ciphertext: ml_kem::Ciphertext<ml_kem::MlKem768> = c.try_into().ok()?;
        Some(key.decapsulate(&ciphertext).to_vec())
    }
}

/// `fips203` from IntegrityChain.
#[cfg(feature = "fips203")]
pub struct Fips203;

#[cfg(feature = "fips203")]
impl MlKem768 for Fips203 {
    fn name(&self) -> &'static str {
        "fips203"
    }

    fn keygen(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use fips203::traits::{KeyGen, SerDes};
        let (ek, dk) = fips203::ml_kem_768::KG::keygen_from_seed(*d, *z);
        (ek.into_bytes().to_vec(), dk.into_bytes().to_vec())
    }

    fn encaps(&self, ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
        use fips203::traits::{Encaps, SerDes};
        let key = fips203::ml_kem_768::EncapsKey::try_from_bytes(array(ek)?).ok()?;
        let (k, c) = key.encaps_from_seed(m);
        Some((c.into_bytes().to_vec(), k.into_bytes().to_vec()))
    }

    fn decaps(&self, dk: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        use fips203::traits::{Decaps, SerDes};
        let key = fips203::ml_kem_768::DecapsKey::try_from_bytes(array(dk)?).ok()?;
        let ciphertext = fips203::ml_kem_768::CipherText::try_from_bytes(array(c)?).ok()?;
        key.try_decaps(&ciphertext).ok().map(|k| k.into_bytes().to_vec())
    }
}

/// `libcrux-ml-kem` from Cryspen, portable implementation.
#[cfg(feature = "libcrux-ml-kem")]
pub struct Libcrux;

#[cfg(feature = "libcrux-ml-kem")]
impl MlKem768 for Libcrux {
    fn name(&self) -> &'static str {
        "libcrux-ml-kem"
    }

    fn keygen(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let pair = libcrux_ml_kem::mlkem768::generate_key_pair(seed);
        (pair.pk().to_vec(), pair.sk().to_vec())
    }

    fn encaps(&self, ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
        let key = libcrux_ml_kem::mlkem768::MlKem768PublicKey::from(array::<ENCAPSULATION_KEY_BYTES>(ek)?);
        if !libcrux_ml_kem::mlkem768::validate_public_key(&key) {
            return None;
        }
        let (c, k) = libcrux_ml_kem::mlkem768::encapsulate(&key, *m);
        Some((c.as_slice().to_vec(), k.to_vec()))
    }

    fn decaps(&self, dk: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        let key = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(array::<DECAPSULATION_KEY_BYTES>(dk)?);
        let ciphertext = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from(array::<CIPHERTEXT_BYTES>(c)?);
        if !libcrux_ml_kem::mlkem768::validate_private_key(&key, &ciphertext) {
            return None;
        }
        Some(libcrux_ml_kem::mlkem768::decapsulate(&key, &ciphertext).to_vec())
    }
}
