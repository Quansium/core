//! Backends of the primitives.
//!
//! Each primitive is reached through a trait, and one backend is selected for each trait when the crate
//! is built, as required by CORE-204. The backends are the crates of decision 0031.

use crate::Error;
use crate::derivation::{P256_INPUT_LEN, p256_private_key};
use crate::random::Rng;
use alloc::vec::Vec;
use zeroize::Zeroizing;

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
    /// The public key `d * G` of the private key `d`, a big-endian integer in `[1, n - 1]`, uncompressed,
    /// computed as `(d - m) * G + m * G` for the mask `m`, a big-endian integer in `[1, n - 1]`. With a new
    /// random mask for each call, the time of the two multiplications does not depend on `d`.
    /// Returns `None` if `d` or `m` is not in that range.
    fn public_key(d: &[u8; 32], m: &[u8; 32]) -> Option<[u8; 65]>;
}

/// Length of an ML-DSA-65 signature in bytes.
pub(crate) const MLDSA65_SIGNATURE_LEN: usize = 3_309;

/// Length of an SLH-DSA-SHA2-192s signature in bytes.
pub(crate) const SLHDSA_SIGNATURE_LEN: usize = 16_224;

/// Signing with ML-DSA-65.
pub(crate) trait MlDsa65Signer {
    /// Hedged `ML-DSA.Sign` of FIPS 204, Algorithm 2, with the private key of the seed `xi`, the message
    /// `message` and the context `ctx`. The 32 bytes of `rnd` come from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if `rng` fails, and [`Error::Backend`] if the backend gives up, as
    /// `fips204` does after 814 attempts.
    fn sign<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        xi: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
        rng: &mut Rng<F>,
    ) -> Result<[u8; MLDSA65_SIGNATURE_LEN], Error>;
}

/// Signing with SLH-DSA-SHA2-192s.
pub(crate) trait SlhDsaSigner {
    /// Hedged `slh_sign` of FIPS 205, Algorithm 22, with the private key of the seeds, the message
    /// `message` and the context `ctx`. `opt_rand` comes from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if `rng` fails, and [`Error::Backend`] if the backend fails otherwise.
    fn sign<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        sk_seed: &[u8; SLHDSA_SEED_LEN],
        sk_prf: &[u8; SLHDSA_SEED_LEN],
        pk_seed: &[u8; SLHDSA_SEED_LEN],
        message: &[u8],
        ctx: &[u8],
        rng: &mut Rng<F>,
    ) -> Result<[u8; SLHDSA_SIGNATURE_LEN], Error>;
}

/// Signing with ECDSA on P-256.
pub(crate) trait EcdsaP256Signer {
    /// Signs the digest `digest` with the private key `d`, returning `(r, s)`. The nonce follows RFC
    /// 6979 with SHA-256 and 32 bytes from `rng` as additional data, as in Section 3.6 of the RFC.
    /// The nonce is multiplied with a new random mask from `rng`, as the private key is for its public
    /// key, and nothing else is multiplied with the base point. The nonce is inverted and the private key is
    /// used only as a product with a second random mask. The signature is the same for all masks.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if `rng` fails, and [`Error::Backend`] if `d` is not in `[1, n - 1]`.
    fn sign_prehash<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        d: &[u8; 32],
        digest: &[u8; 32],
        rng: &mut Rng<F>,
    ) -> Result<([u8; 32], [u8; 32]), Error>;
}

/// Length of a salt of Argon2id in this crate, in bytes.
pub(crate) const ARGON2_SALT_LEN: usize = 16;

/// Argon2id of RFC 9106, version `0x13`.
pub(crate) trait Argon2idKdf {
    /// `Argon2id(P = password, S = salt, p, T = 32, m, t, v = 0x13, K = empty, X = empty)` of RFC 9106,
    /// Section 3.1, written to `key`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfMemory`] if the memory of `m` KiB cannot be allocated, and [`Error::Backend`] if the
    /// backend rejects the parameters.
    fn derive(
        password: &[u8],
        salt: &[u8; ARGON2_SALT_LEN],
        m: u32,
        t: u32,
        p: u32,
        key: &mut [u8; 32],
    ) -> Result<(), Error>;
}

/// Length of a nonce of AES-256-GCM in this crate, in bytes.
pub(crate) const GCM_NONCE_LEN: usize = 12;

/// Length of a tag of AES-256-GCM in this crate, in bytes.
pub(crate) const GCM_TAG_LEN: usize = 16;

/// AES-256-GCM of SP 800-38D with a nonce of 96 bits and a tag of 128 bits.
pub(crate) trait Aes256GcmAead {
    /// Encrypts `data` in place with the associated data `aad` and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] if `data` or `aad` is longer than SP 800-38D allows.
    fn encrypt(
        key: &[u8; 32],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; GCM_TAG_LEN], Error>;

    /// Checks the tag of `data` and `aad` and decrypts `data` in place. Returns `false` and leaves `data`
    /// unchanged if the tag does not match.
    fn decrypt(
        key: &[u8; 32],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; GCM_TAG_LEN],
    ) -> bool;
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

impl P256 {
    /// The scalar of 32 big-endian bytes in `[1, n - 1]`, or `None` outside that range.
    fn scalar(bytes: &[u8; 32]) -> Option<Zeroizing<p256::Scalar>> {
        // The secret key erases itself when it is dropped.
        let key = p256::SecretKey::from_slice(bytes).ok()?;
        Some(Zeroizing::new(*key.to_nonzero_scalar().as_ref()))
    }

    /// `k * G`, computed as `(k - m) * G + m * G` for the mask `m`.
    fn masked_mul(k: &p256::Scalar, m: &p256::Scalar) -> p256::AffinePoint {
        use p256::ProjectivePoint;
        use p256::elliptic_curve::group::Group;

        let rest = Zeroizing::new(*k - *m);
        // `rest` is zero only for `m = k`, and the multiplication gives the identity for it.
        (ProjectivePoint::mul_by_generator(&*rest) + ProjectivePoint::mul_by_generator(m)).to_affine()
    }
}

impl EcdsaP256KeyGen for P256 {
    fn public_key(d: &[u8; 32], m: &[u8; 32]) -> Option<[u8; 65]> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let d = Self::scalar(d)?;
        let m = Self::scalar(m)?;
        let encoded = Self::masked_mul(&d, &m).to_sec1_point(false);
        <[u8; 65]>::try_from(encoded.as_bytes()).ok()
    }
}

impl MlDsa65Signer for Fips204 {
    fn sign<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        xi: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
        rng: &mut Rng<F>,
    ) -> Result<[u8; MLDSA65_SIGNATURE_LEN], Error> {
        use fips204::ml_dsa_65::KG;
        use fips204::traits::{KeyGen, Signer};

        // The private key erases itself when it is dropped.
        let (_public_key, private_key) = KG::keygen_from_seed(xi);
        let signature = private_key.try_sign_with_rng(rng, message, ctx);
        failure_of(rng, signature)
    }
}

impl SlhDsaSigner for Fips205 {
    fn sign<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        sk_seed: &[u8; SLHDSA_SEED_LEN],
        sk_prf: &[u8; SLHDSA_SEED_LEN],
        pk_seed: &[u8; SLHDSA_SEED_LEN],
        message: &[u8],
        ctx: &[u8],
        rng: &mut Rng<F>,
    ) -> Result<[u8; SLHDSA_SIGNATURE_LEN], Error> {
        use fips205::slh_dsa_sha2_192s::KG;
        use fips205::traits::{KeyGen, Signer};

        // The private key erases itself when it is dropped.
        let (_public_key, private_key) = KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        let signature = private_key.try_sign_with_rng(rng, message, ctx, true);
        failure_of(rng, signature)
    }
}

impl EcdsaP256Signer for P256 {
    fn sign_prehash<F: FnMut(&mut [u8]) -> Result<(), Error>>(
        d: &[u8; 32],
        digest: &[u8; 32],
        rng: &mut Rng<F>,
    ) -> Result<([u8; 32], [u8; 32]), Error> {
        use p256::elliptic_curve::Curve;
        use p256::elliptic_curve::ff::{Field, PrimeField};
        use p256::elliptic_curve::ops::Reduce;
        use p256::elliptic_curve::point::AffineCoordinates;
        use p256::{NistP256, Scalar, U256};
        use rand_core::TryRng;

        // `SigningKey` of `p256` multiplies the private key with the base point for every signature, and
        // the nonce without a mask, so the equation of the signature is computed here.
        let key = Self::scalar(d).ok_or(Error::Backend)?;
        let mut extra = Zeroizing::new([0u8; 32]);
        TryRng::try_fill_bytes(rng, extra.as_mut_slice())?;
        let mut random_scalar = || -> Result<Zeroizing<Scalar>, Error> {
            let mut x = Zeroizing::new([0u8; P256_INPUT_LEN]);
            TryRng::try_fill_bytes(rng, x.as_mut_slice())?;
            Self::scalar(&p256_private_key(&x)).ok_or(Error::Backend)
        };
        let mask = random_scalar()?;
        let factor = random_scalar()?;

        let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(digest));
        // `s = k^-1 * (z + r * d)` is computed as `(k * f)^-1 * (z * f + r * (d * f))` for the factor `f`.
        let z_masked = Zeroizing::new(z * *factor);
        let key_masked = Zeroizing::new(*key * *factor);
        let order: U256 = *NistP256::ORDER;
        let mut nonces = rfc6979::KGenerator::<sha2::Sha256, U256>::new(d, digest, extra.as_slice(), &order);
        loop {
            let mut k = Zeroizing::new([0u8; 32]);
            nonces.fill_next_k(k.as_mut_slice());
            let k = Self::scalar(&k).ok_or(Error::Backend)?;
            let x = Self::masked_mul(&k, &mask).x();
            let r = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(&x));
            let k_masked = Zeroizing::new(*k * *factor);
            let inverse: Option<Scalar> = k_masked.invert().into();
            let inverse = Zeroizing::new(inverse.ok_or(Error::Backend)?);
            let s = *inverse * (*z_masked + r * *key_masked);
            // A zero in the signature needs another nonce. It has a probability of about 2^-256.
            if !bool::from(r.is_zero() | s.is_zero()) {
                return Ok((r.to_repr().into(), s.to_repr().into()));
            }
        }
    }
}

/// The result of a signing backend, with [`Error::RandomSource`] if the generator failed during the call,
/// whatever the backend returned, and [`Error::Backend`] for other failures.
fn failure_of<T, E, F: FnMut(&mut [u8]) -> Result<(), Error>>(
    rng: &Rng<F>,
    result: Result<T, E>,
) -> Result<T, Error> {
    if rng.failed() {
        return Err(Error::RandomSource);
    }
    result.map_err(|_| Error::Backend)
}

/// `argon2` 0.6.0.
pub(crate) enum Argon2 {}

impl Argon2idKdf for Argon2 {
    fn derive(
        password: &[u8],
        salt: &[u8; ARGON2_SALT_LEN],
        m: u32,
        t: u32,
        p: u32,
        key: &mut [u8; 32],
    ) -> Result<(), Error> {
        use argon2::{Algorithm, Block, Params, Version};

        let params = Params::new(m, t, p, Some(key.len())).map_err(|_| Error::Backend)?;
        let argon2 = argon2::Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        // The crate does not erase the memory it allocates itself, so the blocks are allocated here and
        // erased when they are dropped. A failed allocation returns an error instead of stopping.
        let count = argon2.params().block_count();
        let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
        blocks.try_reserve_exact(count).map_err(|_| Error::OutOfMemory)?;
        blocks.resize(count, Block::new());
        argon2
            .hash_password_into_with_memory(password, salt, key, blocks.as_mut_slice())
            .map_err(|_| Error::Backend)
    }
}

/// `aes-gcm` 0.11.1.
pub(crate) enum AesGcm {}

impl Aes256GcmAead for AesGcm {
    fn encrypt(
        key: &[u8; 32],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; GCM_TAG_LEN], Error> {
        use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};

        // The cipher erases its key schedule when it is dropped.
        let cipher = Aes256Gcm::new(key.into());
        let tag = cipher
            .encrypt_inout_detached(nonce.into(), aad, data.into())
            .map_err(|_| Error::Backend)?;
        Ok(tag.into())
    }

    fn decrypt(
        key: &[u8; 32],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; GCM_TAG_LEN],
    ) -> bool {
        use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};

        // The tag is compared in constant time, and the data is decrypted only if it matches.
        let cipher = Aes256Gcm::new(key.into());
        cipher
            .decrypt_inout_detached(nonce.into(), aad, data.into(), tag.into())
            .is_ok()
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

/// Backend of Argon2id.
pub(crate) type PasswordKdf = Argon2;

/// Backend of AES-256-GCM.
pub(crate) type Aead = AesGcm;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random;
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
        assert_eq!(EcdsaP256::public_key(&one, &one), Some(P256_BASE_POINT));

        // n - 1 gives -G: the x coordinate of G and p - y.
        let n_minus_1 = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
        let minus_g = hex(concat!(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"
        ));
        let n_minus_1: [u8; 32] = n_minus_1.try_into().unwrap();
        let got = EcdsaP256::public_key(&n_minus_1, &one).unwrap();
        assert_eq!(got.as_slice(), minus_g);

        let n: [u8; 32] = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
            .try_into()
            .unwrap();
        for bad in [n, [0; 32], [0xff; 32]] {
            assert_eq!(EcdsaP256::public_key(&bad, &one), None);
            assert_eq!(EcdsaP256::public_key(&one, &bad), None);
        }
    }

    #[test]
    fn p256_public_key_does_not_depend_on_the_mask() {
        let mut one = [0; 32];
        one[31] = 1;
        let n_minus_1: [u8; 32] = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550")
            .try_into()
            .unwrap();
        let d: [u8; 32] = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
            .try_into()
            .unwrap();
        let expected = hex(concat!(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        ));
        // The mask equal to the key leaves `d - m = 0`, and `n - 1` makes `d - m` wrap around.
        for m in [one, n_minus_1, d, [0x5a; 32]] {
            assert_eq!(EcdsaP256::public_key(&d, &m).unwrap().as_slice(), expected);
        }
    }

    #[test]
    fn argon2_matches_the_argon2id_vector_of_rfc_9106() {
        // RFC 9106, Section 5.3, with the secret value K and the associated data X that the trait leaves
        // empty. It checks that the crate is configured as Argon2id of version 0x13.
        use argon2::{Algorithm, Block, ParamsBuilder, Version};

        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .build()
            .unwrap();
        let secret = [0x03; 8];
        let argon2 =
            argon2::Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut tag = [0; 32];
        let mut blocks = vec![Block::new(); argon2.params().block_count()];
        argon2
            .hash_password_into_with_memory(&[0x01; 32], &[0x02; 16], &mut tag, blocks.as_mut_slice())
            .unwrap();
        assert_eq!(
            tag.as_slice(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn argon2id_matches_the_independent_values() {
        let mut count = 0;
        for fields in lines(include_str!("../tests/data/argon2id.txt")) {
            let [m, t, p, password, salt, key] = fields[..] else {
                panic!("malformed line");
            };
            let salt = <[u8; ARGON2_SALT_LEN]>::try_from(hex(salt)).unwrap();
            let mut got = [0; 32];
            PasswordKdf::derive(
                &hex(password),
                &salt,
                m.parse().unwrap(),
                t.parse().unwrap(),
                p.parse().unwrap(),
                &mut got,
            )
            .unwrap();
            assert_eq!(got.as_slice(), hex(key), "m {m}, t {t}, p {p}");
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn argon2id_rejects_parameters_the_backend_does_not_accept() {
        let mut key = [0; 32];
        // Fewer than 8 KiB for each lane, and no lane.
        assert_eq!(
            PasswordKdf::derive(b"", &[0; 16], 7, 1, 1, &mut key),
            Err(Error::Backend)
        );
        assert_eq!(
            PasswordKdf::derive(b"", &[0; 16], 64, 1, 0, &mut key),
            Err(Error::Backend)
        );
    }

    #[test]
    fn aes_256_gcm_passes_the_wycheproof_vectors() {
        let (mut valid, mut invalid) = (0, 0);
        for fields in lines(include_str!("../tests/data/wycheproof-aes256gcm.txt")) {
            let [tc_id, result, key, iv, aad, msg, ct, tag] = fields[..] else {
                panic!("malformed line");
            };
            let key = <[u8; 32]>::try_from(hex(key)).unwrap();
            let iv = <[u8; GCM_NONCE_LEN]>::try_from(hex(iv)).unwrap();
            let tag = <[u8; GCM_TAG_LEN]>::try_from(hex(tag)).unwrap();
            let mut data = hex(ct);
            let opened = Aead::decrypt(&key, &iv, &hex(aad), &mut data, &tag);
            if result == "valid" {
                assert!(opened, "tcId {tc_id}");
                assert_eq!(data, hex(msg), "tcId {tc_id}");
                let mut data = hex(msg);
                let got = Aead::encrypt(&key, &iv, &hex(aad), &mut data).unwrap();
                assert_eq!((data, got), (hex(ct), tag), "tcId {tc_id}");
                valid += 1;
            } else {
                assert!(!opened, "tcId {tc_id}");
                assert_eq!(data, hex(ct), "tcId {tc_id}: the data must stay unchanged");
                invalid += 1;
            }
        }
        assert_eq!((valid, invalid), (39, 27));
    }

    fn sha256(data: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        Sha256::digest(data).to_vec()
    }

    #[test]
    fn ml_dsa_65_signs_the_wycheproof_vectors() {
        // Deterministic signatures are those of hedged signing with an all-zero rnd, FIPS 204, Section 3.4.
        let (mut valid, mut invalid) = (0, 0);
        for fields in lines(include_str!("../tests/data/wycheproof-mldsa65-sign-seed.txt")) {
            let [tc_id, result, seed, msg, ctx, rnd, sig] = fields[..] else {
                panic!("malformed line");
            };
            let seed = <[u8; 32]>::try_from(hex(seed)).unwrap();
            let rnd = hex(rnd);
            let mut rng = Rng::new(random::fixed(&rnd));
            let got = MlDsa65::sign(&seed, &hex(msg), &hex(ctx), &mut rng);
            if result == "valid" {
                assert_eq!(sha256(&got.unwrap()), hex(sig), "tcId {tc_id}");
                valid += 1;
            } else {
                // A context longer than 255 bytes.
                assert_eq!(got, Err(Error::Backend), "tcId {tc_id}");
                invalid += 1;
            }
        }
        assert_eq!((valid, invalid), (84, 1));
    }

    #[test]
    fn slh_dsa_signs_the_acvp_vectors() {
        let mut count = 0;
        for fields in lines(include_str!("../tests/data/acvp-slhdsa-sha2-192s-siggen.txt")) {
            let [tc_id, sk_seed, sk_prf, pk_seed, msg, ctx, addrnd, sig] = fields[..] else {
                panic!("malformed line");
            };
            let seed = |text| <[u8; SLHDSA_SEED_LEN]>::try_from(hex(text)).unwrap();
            let addrnd = hex(addrnd);
            let mut rng = Rng::new(random::fixed(&addrnd));
            let got = SlhDsa::sign(
                &seed(sk_seed),
                &seed(sk_prf),
                &seed(pk_seed),
                &hex(msg),
                &hex(ctx),
                &mut rng,
            )
            .unwrap();
            assert_eq!(sha256(&got), hex(sig), "tcId {tc_id}");
            count += 1;
        }
        assert_eq!(count, 7);
    }

    #[test]
    fn ecdsa_p256_signs_the_independent_values() {
        let mut count = 0;
        for fields in lines(include_str!(
            "../tests/data/ecdsa-p256-rfc6979-additional-data.txt"
        )) {
            let [d, digest, extra, r, s] = fields[..] else {
                panic!("malformed line");
            };
            let extra = hex(extra);
            let mut rng = Rng::new(random::fixed(&extra));
            let got = EcdsaP256::sign_prehash(
                &hex(d).try_into().unwrap(),
                &hex(digest).try_into().unwrap(),
                &mut rng,
            )
            .unwrap();
            assert_eq!((got.0.to_vec(), got.1.to_vec()), (hex(r), hex(s)), "d {d}");
            count += 1;
        }
        assert_eq!(count, 16);
    }

    #[test]
    fn ecdsa_p256_signs_like_the_library_for_every_mask() {
        use p256::ecdsa::signature::hazmat::RandomizedPrehashSigner;
        use p256::ecdsa::{Signature, SigningKey};

        for i in 0..64u8 {
            let mut x = [0; 48];
            random::fill(&mut x).unwrap();
            let d = *p256_private_key(&x);
            let mut digest = [0xff; 32];
            if i > 0 {
                random::fill(&mut digest).unwrap();
            }
            // 32 bytes for the nonce, then 48 bytes for each mask.
            let mut data = [0; 128];
            random::fill(&mut data).unwrap();
            let got = EcdsaP256::sign_prehash(&d, &digest, &mut Rng::new(random::fixed(&data)));
            let other = EcdsaP256::sign_prehash(&d, &digest, &mut Rng::new(random::fixed(&data[..32])));
            let expected: Signature = SigningKey::from_slice(&d)
                .unwrap()
                .sign_prehash_with_rng(&mut Rng::new(random::fixed(&data[..32])), &digest)
                .unwrap();
            let (r, s) = expected.split_bytes();
            let (r, s): ([u8; 32], [u8; 32]) = (r.into(), s.into());
            assert_eq!(got, Ok((r, s)));
            assert_eq!(other, got);
        }
    }

    #[test]
    fn ecdsa_p256_reports_a_random_source_that_fails_for_a_mask() {
        // The nonce takes the first call, and each mask one more.
        for working in 1..=3 {
            let mut calls = 0;
            let mut rng = Rng::new(|buf: &mut [u8]| {
                calls += 1;
                buf.fill(1);
                if calls <= working {
                    Ok(())
                } else {
                    Err(Error::RandomSource)
                }
            });
            let got = EcdsaP256::sign_prehash(&[1; 32], &[1; 32], &mut rng);
            if working < 3 {
                assert_eq!(got, Err(Error::RandomSource));
            } else {
                assert!(got.is_ok());
            }
        }
    }

    #[test]
    fn ecdsa_p256_rejects_private_keys_out_of_range() {
        let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        for d in [[0; 32], n.try_into().unwrap()] {
            let mut rng = Rng::new(random::fixed(&[]));
            assert_eq!(
                EcdsaP256::sign_prehash(&d, &[1; 32], &mut rng),
                Err(Error::Backend)
            );
        }
    }

    #[test]
    fn signers_report_a_failed_random_source() {
        let mut rng = Rng::new(random::failing);
        assert_eq!(
            MlDsa65::sign(&[1; 32], b"m", b"", &mut rng),
            Err(Error::RandomSource)
        );
        let mut rng = Rng::new(random::failing);
        let seed = [1; SLHDSA_SEED_LEN];
        assert_eq!(
            SlhDsa::sign(&seed, &seed, &seed, b"m", b"", &mut rng),
            Err(Error::RandomSource)
        );
        let mut one = [0; 32];
        one[31] = 1;
        let mut rng = Rng::new(random::failing);
        assert_eq!(
            EcdsaP256::sign_prehash(&one, &[1; 32], &mut rng),
            Err(Error::RandomSource)
        );
    }
}
