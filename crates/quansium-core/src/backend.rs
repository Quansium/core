//! Backends of the primitives.
//!
//! Each primitive is reached through a trait, and one backend is selected for each trait when the crate
//! is built, as required by CORE-204. The backends are the crates of decision 0031.

use crate::Error;

/// Length of an ML-DSA-65 public key in bytes.
pub(crate) const MLDSA65_PUBLIC_KEY_LEN: usize = 1_952;

/// Length of a seed of SLH-DSA-SHA2-192s in bytes.
pub(crate) const SLHDSA_SEED_LEN: usize = 24;

/// Length of an SLH-DSA-SHA2-192s public key in bytes.
pub(crate) const SLHDSA_PUBLIC_KEY_LEN: usize = 48;

/// HKDF with SHA-512.
pub(crate) trait HkdfSha512 {
    /// `HKDF-Extract(salt, ikm)` and `HKDF-Expand(PRK, info, L)` of RFC 5869, where `L` is the length of
    /// `okm`.
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] if `okm` has more than `255 * 64` bytes.
    fn derive(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error>;
}

/// Key generation of ML-DSA-65.
pub(crate) trait MlDsa65KeyGen {
    /// `ML-DSA.KeyGen_internal` of FIPS 204, Algorithm 6, returning the public key of the seed `xi`.
    fn public_key(xi: &[u8; 32]) -> [u8; MLDSA65_PUBLIC_KEY_LEN];
}

/// Key generation of SLH-DSA-SHA2-192s.
pub(crate) trait SlhDsaKeyGen {
    /// `slh_keygen_internal` of FIPS 205, Algorithm 18, returning the public key `PK.seed || PK.root`.
    fn public_key(
        sk_seed: &[u8; SLHDSA_SEED_LEN],
        sk_prf: &[u8; SLHDSA_SEED_LEN],
        pk_seed: &[u8; SLHDSA_SEED_LEN],
    ) -> [u8; SLHDSA_PUBLIC_KEY_LEN];
}

/// Keys of ECDSA on P-256.
pub(crate) trait EcdsaP256KeyGen {
    /// The public key `d * G` of the private key `d`, a big-endian integer in `[1, n - 1]`, uncompressed.
    /// Returns `None` if `d` is not in that range.
    fn public_key(d: &[u8; 32]) -> Option<[u8; 65]>;
}

/// `hkdf` 0.13.0 with `sha2` 0.11.3.
pub(crate) enum Hkdf {}

impl HkdfSha512 for Hkdf {
    fn derive(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
        hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), ikm)
            .expand(info, okm)
            .map_err(|_| Error::Backend)
    }
}

/// `fips204` 0.5.0.
pub(crate) enum Fips204 {}

impl MlDsa65KeyGen for Fips204 {
    fn public_key(xi: &[u8; 32]) -> [u8; MLDSA65_PUBLIC_KEY_LEN] {
        use fips204::ml_dsa_65::KG;
        use fips204::traits::{KeyGen, SerDes};

        // The private key erases itself when it is dropped.
        let (public_key, _private_key) = KG::keygen_from_seed(xi);
        public_key.into_bytes()
    }
}

/// `fips205` 0.5.0.
pub(crate) enum Fips205 {}

impl SlhDsaKeyGen for Fips205 {
    fn public_key(
        sk_seed: &[u8; SLHDSA_SEED_LEN],
        sk_prf: &[u8; SLHDSA_SEED_LEN],
        pk_seed: &[u8; SLHDSA_SEED_LEN],
    ) -> [u8; SLHDSA_PUBLIC_KEY_LEN] {
        use fips205::slh_dsa_sha2_192s::KG;
        use fips205::traits::{KeyGen, SerDes};

        // The private key erases itself when it is dropped.
        let (public_key, _private_key) = KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        public_key.into_bytes()
    }
}

/// `p256` 0.14.0.
pub(crate) enum P256 {}

impl EcdsaP256KeyGen for P256 {
    fn public_key(d: &[u8; 32]) -> Option<[u8; 65]> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        // The secret key erases itself when it is dropped.
        let secret_key = p256::SecretKey::from_slice(d).ok()?;
        let point = secret_key.public_key().to_sec1_point(false);
        <[u8; 65]>::try_from(point.as_bytes()).ok()
    }
}

/// Backend of HKDF-SHA-512.
pub(crate) type Kdf = Hkdf;

/// Backend of ML-DSA-65.
pub(crate) type MlDsa65 = Fips204;

/// Backend of SLH-DSA-SHA2-192s.
pub(crate) type SlhDsa = Fips205;

/// Backend of ECDSA on P-256.
pub(crate) type EcdsaP256 = P256;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{P256_BASE_POINT, hex};
    use alloc::vec;
    use alloc::vec::Vec;

    fn lines(file: &str) -> impl Iterator<Item = Vec<&str>> {
        file.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.split(' ').collect())
    }

    #[test]
    fn hkdf_sha512_passes_the_wycheproof_vectors() {
        let (mut valid, mut invalid) = (0, 0);
        for fields in lines(include_str!("../tests/data/wycheproof-hkdf-sha512.txt")) {
            let [tc_id, result, ikm, salt, info, size, okm] = fields[..] else {
                panic!("malformed line");
            };
            let mut out = vec![0; size.parse().unwrap()];
            let got = Kdf::derive(&hex(salt), &hex(ikm), &hex(info), &mut out);
            if result == "valid" {
                assert_eq!(got, Ok(()), "tcId {tc_id}");
                assert_eq!(out, hex(okm), "tcId {tc_id}");
                valid += 1;
            } else {
                assert_eq!(got, Err(Error::Backend), "tcId {tc_id}");
                invalid += 1;
            }
        }
        assert_eq!((valid, invalid), (80, 3));
    }

    #[test]
    fn ml_dsa_65_passes_the_acvp_key_generation_vectors() {
        let mut count = 0;
        for fields in lines(include_str!("../tests/data/acvp-mldsa65-keygen.txt")) {
            let [tc_id, seed, pk] = fields[..] else {
                panic!("malformed line");
            };
            let seed = <[u8; 32]>::try_from(hex(seed)).unwrap();
            assert_eq!(MlDsa65::public_key(&seed).as_slice(), hex(pk), "tcId {tc_id}");
            count += 1;
        }
        assert_eq!(count, 25);
    }

    #[test]
    fn slh_dsa_passes_the_acvp_key_generation_vectors() {
        let mut count = 0;
        for fields in lines(include_str!("../tests/data/acvp-slhdsa-sha2-192s-keygen.txt")) {
            let [tc_id, sk_seed, sk_prf, pk_seed, pk] = fields[..] else {
                panic!("malformed line");
            };
            let seed = |text| <[u8; SLHDSA_SEED_LEN]>::try_from(hex(text)).unwrap();
            let got = SlhDsa::public_key(&seed(sk_seed), &seed(sk_prf), &seed(pk_seed));
            assert_eq!(got.as_slice(), hex(pk), "tcId {tc_id}");
            count += 1;
        }
        assert_eq!(count, 10);
    }

    #[test]
    fn p256_public_keys_of_the_extreme_private_keys() {
        let mut one = [0; 32];
        one[31] = 1;
        assert_eq!(EcdsaP256::public_key(&one), Some(P256_BASE_POINT));

        // n - 1 gives -G: the x coordinate of G and p - y.
        let n_minus_1 = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
        let minus_g = hex(concat!(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"
        ));
        let got = EcdsaP256::public_key(&n_minus_1.try_into().unwrap()).unwrap();
        assert_eq!(got.as_slice(), minus_g);

        let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert_eq!(EcdsaP256::public_key(&n.try_into().unwrap()), None);
        assert_eq!(EcdsaP256::public_key(&[0; 32]), None);
        assert_eq!(EcdsaP256::public_key(&[0xff; 32]), None);
    }
}
