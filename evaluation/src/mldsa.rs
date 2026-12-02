//! ML-DSA-65 candidates (FIPS 204).

#[cfg(any(feature = "fips204", feature = "libcrux-ml-dsa"))]
use crate::array;

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const PRIVATE_KEY_BYTES: usize = 4032;
pub const SIGNATURE_BYTES: usize = 3309;

/// Common interface. Private keys use the expanded encoding of FIPS 204.
pub trait MlDsa65: Sync {
    fn name(&self) -> &'static str;
    /// Algorithm 6, `ML-DSA.KeyGen_internal`. Returns the public and the private key.
    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>);
    /// Algorithm 2, `ML-DSA.Sign`, with the given randomness. Zero randomness is the deterministic variant.
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>>;
    /// Algorithm 3, `ML-DSA.Verify`.
    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
    /// Algorithm 7, `ML-DSA.Sign_internal`.
    fn sign_internal(&self, sk: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>>;
    /// Algorithm 8, `ML-DSA.Verify_internal`.
    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

pub fn candidates() -> Vec<Box<dyn MlDsa65>> {
    vec![
        #[cfg(feature = "ml-dsa")]
        (Box::new(RustCrypto) as Box<dyn MlDsa65>),
        #[cfg(feature = "fips204")]
        (Box::new(Fips204) as Box<dyn MlDsa65>),
        #[cfg(feature = "libcrux-ml-dsa")]
        (Box::new(Libcrux) as Box<dyn MlDsa65>),
    ]
}

/// `ml-dsa` from RustCrypto.
#[cfg(feature = "ml-dsa")]
pub struct RustCrypto;

#[cfg(feature = "ml-dsa")]
#[allow(deprecated)]
impl MlDsa65 for RustCrypto {
    fn name(&self) -> &'static str {
        "ml-dsa"
    }

    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
        let expanded = key.expanded_key();
        (
            expanded.verifying_key().encode().to_vec(),
            expanded.to_expanded().to_vec(),
        )
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        let length = u8::try_from(ctx.len()).ok()?;
        let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_expanded(&sk.try_into().ok()?);
        let signature = key.sign_internal(&[&[0, length], ctx, msg], &(*rnd).into());
        Some(signature.encode().to_vec())
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = pk.try_into() else { return false };
        let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig) else {
            return false;
        };
        ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&pk).verify_with_context(msg, ctx, &sig)
    }

    fn sign_internal(&self, sk: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_expanded(&sk.try_into().ok()?);
        Some(key.sign_internal(&[msg], &(*rnd).into()).encode().to_vec())
    }

    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = pk.try_into() else { return false };
        let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig) else {
            return false;
        };
        ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&pk).verify_internal(msg, &sig)
    }
}

/// `fips204` from IntegrityChain.
#[cfg(feature = "fips204")]
pub struct Fips204;

#[cfg(feature = "fips204")]
#[allow(deprecated)]
impl MlDsa65 for Fips204 {
    fn name(&self) -> &'static str {
        "fips204"
    }

    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use fips204::traits::{KeyGen, SerDes};
        let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(seed);
        (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        use fips204::traits::{SerDes, Signer};
        let key = fips204::ml_dsa_65::PrivateKey::try_from_bytes(array(sk)?).ok()?;
        key.try_sign_with_seed(rnd, msg, ctx).ok().map(|s| s.to_vec())
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        use fips204::traits::{SerDes, Verifier};
        let (Some(pk), Some(sig)) = (array(pk), array(sig)) else {
            return false;
        };
        match fips204::ml_dsa_65::PublicKey::try_from_bytes(pk) {
            Ok(key) => key.verify(msg, &sig, ctx),
            Err(_) => false,
        }
    }

    fn sign_internal(&self, sk: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        use fips204::traits::SerDes;
        let key = fips204::ml_dsa_65::PrivateKey::try_from_bytes(array(sk)?).ok()?;
        key.sign_internal(&mut crate::FixedRng::new(rnd), msg, true)
            .ok()
            .map(|s| s.to_vec())
    }

    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use fips204::traits::SerDes;
        let (Some(pk), Some(sig)) = (array(pk), array(sig)) else {
            return false;
        };
        match fips204::ml_dsa_65::PublicKey::try_from_bytes(pk) {
            Ok(key) => key.verify_internal(msg, &sig),
            Err(_) => false,
        }
    }
}

/// `libcrux-ml-dsa` from Cryspen, portable implementation.
#[cfg(feature = "libcrux-ml-dsa")]
pub struct Libcrux;

#[cfg(feature = "libcrux-ml-dsa")]
impl MlDsa65 for Libcrux {
    fn name(&self) -> &'static str {
        "libcrux-ml-dsa"
    }

    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let pair = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*seed);
        (
            pair.verification_key.as_slice().to_vec(),
            pair.signing_key.as_slice().to_vec(),
        )
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        let key = libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey::new(array(sk)?);
        libcrux_ml_dsa::ml_dsa_65::sign(&key, msg, ctx, *rnd)
            .ok()
            .map(|s| s.as_slice().to_vec())
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let (Some(pk), Some(sig)) = (array(pk), array(sig)) else {
            return false;
        };
        libcrux_ml_dsa::ml_dsa_65::verify(
            &libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::new(pk),
            msg,
            ctx,
            &libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(sig),
        )
        .is_ok()
    }

    fn sign_internal(&self, sk: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        let key = libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey::new(array(sk)?);
        libcrux_ml_dsa::ml_dsa_65::sign_internal(&key, msg, *rnd)
            .ok()
            .map(|s| s.as_slice().to_vec())
    }

    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Some(pk), Some(sig)) = (array(pk), array(sig)) else {
            return false;
        };
        libcrux_ml_dsa::ml_dsa_65::verify_internal(
            &libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::new(pk),
            msg,
            &libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(sig),
        )
        .is_ok()
    }
}
