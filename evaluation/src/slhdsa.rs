//! SLH-DSA-SHA2-192s candidates (FIPS 205).

#[cfg(feature = "fips205")]
use crate::{FixedRng, array};

pub const N: usize = 24;
pub const PUBLIC_KEY_BYTES: usize = 48;
pub const PRIVATE_KEY_BYTES: usize = 96;
pub const SIGNATURE_BYTES: usize = 16224;

/// Common interface. `addrnd` is the additional randomness of the hedged
/// variant, `None` selects the deterministic variant.
pub trait SlhDsa192s: Sync {
    fn name(&self) -> &'static str;
    /// Algorithm 18, `slh_keygen_internal`. Returns the public and the private key.
    fn keygen(&self, sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> (Vec<u8>, Vec<u8>);
    /// Algorithm 22, `slh_sign`.
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>>;
    /// Algorithm 24, `slh_verify`.
    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
    /// Algorithm 19, `slh_sign_internal`.
    fn sign_internal(&self, sk: &[u8], msg: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>>;
    /// Algorithm 20, `slh_verify_internal`.
    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

pub fn candidates() -> Vec<Box<dyn SlhDsa192s>> {
    vec![
        #[cfg(feature = "slh-dsa")]
        (Box::new(RustCrypto) as Box<dyn SlhDsa192s>),
        #[cfg(feature = "fips205")]
        (Box::new(Fips205) as Box<dyn SlhDsa192s>),
    ]
}

#[cfg(feature = "slh-dsa")]
type RcSigningKey = slh_dsa::SigningKey<slh_dsa::Sha2_192s>;
#[cfg(feature = "slh-dsa")]
type RcVerifyingKey = slh_dsa::VerifyingKey<slh_dsa::Sha2_192s>;
#[cfg(feature = "slh-dsa")]
type RcSignature = slh_dsa::Signature<slh_dsa::Sha2_192s>;

/// `slh-dsa` from RustCrypto.
#[cfg(feature = "slh-dsa")]
pub struct RustCrypto;

#[cfg(feature = "slh-dsa")]
impl RustCrypto {
    fn signing_key(sk: &[u8]) -> Option<RcSigningKey> {
        (sk.len() == PRIVATE_KEY_BYTES).then_some(())?;
        RcSigningKey::try_from(sk).ok()
    }

    fn keys(pk: &[u8], sig: &[u8]) -> Option<(RcVerifyingKey, RcSignature)> {
        (pk.len() == PUBLIC_KEY_BYTES && sig.len() == SIGNATURE_BYTES).then_some(())?;
        Some((
            RcVerifyingKey::try_from(pk).ok()?,
            RcSignature::try_from(sig).ok()?,
        ))
    }
}

#[cfg(feature = "slh-dsa")]
impl SlhDsa192s for RustCrypto {
    fn name(&self) -> &'static str {
        "slh-dsa"
    }

    fn keygen(&self, sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> (Vec<u8>, Vec<u8>) {
        use slh_dsa::signature::Keypair;
        let key = RcSigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
        (key.verifying_key().to_vec(), key.to_vec())
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>> {
        let key = Self::signing_key(sk)?;
        let signature = key
            .try_sign_with_context(msg, ctx, addrnd.map(|r| r.as_slice()))
            .ok()?;
        Some(signature.to_vec())
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        match Self::keys(pk, sig) {
            Some((key, signature)) => key.try_verify_with_context(msg, ctx, &signature).is_ok(),
            None => false,
        }
    }

    fn sign_internal(&self, sk: &[u8], msg: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>> {
        let key = Self::signing_key(sk)?;
        Some(
            key.slh_sign_internal(&[msg], addrnd.map(|r| r.as_slice()))
                .to_vec(),
        )
    }

    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        match Self::keys(pk, sig) {
            Some((key, signature)) => key.slh_verify_internal(&[msg], &signature).is_ok(),
            None => false,
        }
    }
}

/// `fips205` from IntegrityChain.
#[cfg(feature = "fips205")]
pub struct Fips205;

#[cfg(feature = "fips205")]
#[allow(deprecated)]
impl SlhDsa192s for Fips205 {
    fn name(&self) -> &'static str {
        "fips205"
    }

    fn keygen(&self, sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> (Vec<u8>, Vec<u8>) {
        use fips205::traits::{KeyGen, SerDes};
        let (pk, sk) = fips205::slh_dsa_sha2_192s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>> {
        use fips205::traits::{SerDes, Signer};
        let key = fips205::slh_dsa_sha2_192s::PrivateKey::try_from_bytes(array(sk)?).ok()?;
        let mut rng = FixedRng::new(addrnd.map_or(&[0u8; N][..], |r| r.as_slice()));
        key.try_sign_with_rng(&mut rng, msg, ctx, addrnd.is_some())
            .ok()
            .map(|s| s.to_vec())
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        use fips205::traits::{SerDes, Verifier};
        let (Some(pk), Some(sig)) = (array(pk), array::<SIGNATURE_BYTES>(sig)) else {
            return false;
        };
        match fips205::slh_dsa_sha2_192s::PublicKey::try_from_bytes(pk) {
            Ok(key) => key.verify(msg, &sig, ctx),
            Err(_) => false,
        }
    }

    fn sign_internal(&self, sk: &[u8], msg: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>> {
        use fips205::traits::SerDes;
        let key = fips205::slh_dsa_sha2_192s::PrivateKey::try_from_bytes(array(sk)?).ok()?;
        let mut rng = FixedRng::new(addrnd.map_or(&[0u8; N][..], |r| r.as_slice()));
        key.sign_internal(&mut rng, msg, addrnd.is_some())
            .ok()
            .map(|s| s.to_vec())
    }

    fn verify_internal(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use fips205::traits::SerDes;
        let (Some(pk), Some(sig)) = (array(pk), array::<SIGNATURE_BYTES>(sig)) else {
            return false;
        };
        match fips205::slh_dsa_sha2_192s::PublicKey::try_from_bytes(pk) {
            Ok(key) => key.verify_internal(msg, &sig),
            Err(_) => false,
        }
    }
}
