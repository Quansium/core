//! `id-MLDSA65-ECDSA-P256-SHA512` of RFC 10073, as used by account signatures.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::backend::{EcdsaP256, EcdsaP256Verifier, MLDSA65_SIGNATURE_LEN, MlDsa65, MlDsa65Verifier};
use crate::ecdsa::EcdsaSignature;
use crate::{MlDsaPublicKey, P256PublicKey};

/// `Prefix` of RFC 10073.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// `Label` of `id-MLDSA65-ECDSA-P256-SHA512`, also the context of the ML-DSA-65 component.
const LABEL: &[u8; 33] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

/// The message representative `M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)`, or `None` if
/// `ctx` has more than 255 bytes.
fn representative(ctx: &[u8], message_sha512: &[u8; 64]) -> Option<Vec<u8>> {
    let len = u8::try_from(ctx.len()).ok()?;
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(message_sha512);
    Some(out)
}

/// Verifies a composite signature for the context `ctx` and `SHA-512(M)`. Both components must be valid.
pub(crate) fn verify(
    mldsa_public_key: &MlDsaPublicKey,
    ecdsa_public_key: &P256PublicKey,
    ctx: &[u8],
    message_sha512: &[u8; 64],
    mldsa_signature: &[u8; MLDSA65_SIGNATURE_LEN],
    ecdsa_signature: &EcdsaSignature,
) -> bool {
    let Some(representative) = representative(ctx, message_sha512) else {
        return false;
    };
    let digest: [u8; 32] = Sha256::digest(&representative).into();
    EcdsaP256::verify_prehash(ecdsa_public_key, &digest, ecdsa_signature)
        && MlDsa65::verify(
            mldsa_public_key.as_bytes(),
            &representative,
            LABEL,
            mldsa_signature,
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;
    use crate::{Address, Context, Purpose};
    use sha2::Sha512;

    #[test]
    fn representative_of_an_account_signature_has_172_bytes() {
        let ctx = Context::new(Purpose::Message, 99_901, &Address::new([0x11; 20]));
        let m = representative(ctx.as_bytes(), &[0x22; 64]).unwrap();
        assert_eq!(m.len(), 172);
        assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m[32..65], b"COMPSIG-MLDSA65-ECDSA-P256-SHA512");
        assert_eq!(m[65], 42);
        assert_eq!(&m[66..108], ctx.as_bytes());
        assert_eq!(&m[108..], &[0x22; 64]);
        assert_eq!(representative(&[], &[0; 64]).unwrap().len(), 130);
        assert_eq!(representative(&[0; 255], &[0; 64]).unwrap()[65], 255);
        assert!(representative(&[0; 256], &[0; 64]).is_none());
    }

    /// The vector of RFC 10073 for `id-MLDSA65-ECDSA-P256-SHA512`, with an empty and with a given context.
    #[test]
    fn rfc_10073_vector() {
        let value = |name: &str| {
            let file = include_str!("../tests/data/rfc10073-mldsa65-ecdsa-p256-sha512.txt");
            let line = file
                .lines()
                .find(|line| line.split(' ').next() == Some(name))
                .unwrap();
            hex(line.split(' ').nth(1).unwrap())
        };
        let public_key = value("pk");
        let (mldsa, ecdsa) = public_key.split_at(MlDsaPublicKey::LEN);
        let mldsa = MlDsaPublicKey::try_from(mldsa).unwrap();
        let ecdsa = P256PublicKey::try_from(ecdsa).unwrap();
        let message_sha512: [u8; 64] = Sha512::digest(value("m")).into();
        let ctx = value("ctx");

        for (signature, ctx, other_ctx) in [
            (value("s"), &[][..], &ctx[..]),
            (value("sWithContext"), &ctx[..], &[][..]),
        ] {
            let (mldsa_signature, der) = signature.split_at(MLDSA65_SIGNATURE_LEN);
            let mldsa_signature = <&[u8; MLDSA65_SIGNATURE_LEN]>::try_from(mldsa_signature).unwrap();
            let ecdsa_signature = EcdsaSignature::from_der(der).unwrap();
            assert!(verify(
                &mldsa,
                &ecdsa,
                ctx,
                &message_sha512,
                mldsa_signature,
                &ecdsa_signature
            ));
            assert!(!verify(
                &mldsa,
                &ecdsa,
                other_ctx,
                &message_sha512,
                mldsa_signature,
                &ecdsa_signature
            ));
            assert!(!verify(
                &mldsa,
                &ecdsa,
                ctx,
                &[0; 64],
                mldsa_signature,
                &ecdsa_signature
            ));
            assert!(!verify(
                &mldsa,
                &ecdsa,
                &[0; 256],
                &message_sha512,
                mldsa_signature,
                &ecdsa_signature
            ));

            // Each component is checked: a changed ML-DSA-65 signature or a changed s fails.
            let mut changed = *mldsa_signature;
            changed[100] ^= 1;
            assert!(!verify(
                &mldsa,
                &ecdsa,
                ctx,
                &message_sha512,
                &changed,
                &ecdsa_signature
            ));
            let mut s = *ecdsa_signature.s();
            s[31] ^= 1;
            let changed = EcdsaSignature::from_scalars(*ecdsa_signature.r(), s).unwrap();
            assert!(!verify(
                &mldsa,
                &ecdsa,
                ctx,
                &message_sha512,
                mldsa_signature,
                &changed
            ));
        }
    }
}
