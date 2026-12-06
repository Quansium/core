//! Backends of the primitives.
//!
//! Each primitive is reached through a trait, and one backend is selected for each trait when the crate
//! is built, as required by CORE-204. The backends are the crates of decision 0031. They handle public
//! data only, because this crate verifies and holds no secrets.

use p256::ecdsa::signature::hazmat::PrehashVerifier;

use crate::P256PublicKey;
use crate::ecdsa::EcdsaSignature;

/// Length of an ML-DSA-65 signature in bytes.
pub(crate) const MLDSA65_SIGNATURE_LEN: usize = 3_309;

/// Verification of ML-DSA-65.
pub(crate) trait MlDsa65Verifier {
    /// `ML-DSA.Verify` of FIPS 204, Algorithm 3, with the context string `ctx`. A context of more than
    /// 255 bytes makes the signature invalid.
    fn verify(
        public_key: &[u8; 1_952],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8; MLDSA65_SIGNATURE_LEN],
    ) -> bool;
}

/// Verification of ECDSA on P-256.
pub(crate) trait EcdsaP256Verifier {
    /// ECDSA verification of FIPS 186-5 for the 32 byte hash `digest` of the message.
    fn verify_prehash(public_key: &P256PublicKey, digest: &[u8; 32], signature: &EcdsaSignature) -> bool;
}

/// `fips204` 0.5.0.
pub(crate) enum Fips204 {}

impl MlDsa65Verifier for Fips204 {
    fn verify(
        public_key: &[u8; 1_952],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8; MLDSA65_SIGNATURE_LEN],
    ) -> bool {
        use fips204::ml_dsa_65::PublicKey;
        use fips204::traits::{SerDes, Verifier};

        PublicKey::try_from_bytes(*public_key).is_ok_and(|key| key.verify(message, signature, ctx))
    }
}

/// `p256` 0.14.0.
pub(crate) enum P256 {}

impl EcdsaP256Verifier for P256 {
    fn verify_prehash(public_key: &P256PublicKey, digest: &[u8; 32], signature: &EcdsaSignature) -> bool {
        let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key.as_bytes()) else {
            return false;
        };
        let Ok(signature) = p256::ecdsa::Signature::from_scalars(*signature.r(), *signature.s()) else {
            return false;
        };
        key.verify_prehash(digest, &signature).is_ok()
    }
}

/// Backend of ML-DSA-65.
pub(crate) type MlDsa65 = Fips204;

/// Backend of ECDSA on P-256.
pub(crate) type EcdsaP256 = P256;

/// SLH-DSA-SHA2-192s, the algorithm of the recovery key.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the recovery request of the next step uses it")
)]
pub(crate) mod slh_dsa {
    /// Length of an SLH-DSA-SHA2-192s signature in bytes.
    pub(crate) const SIGNATURE_LEN: usize = 16_224;

    /// Verification of SLH-DSA-SHA2-192s.
    pub(crate) trait SlhDsaVerifier {
        /// `slh_verify` of FIPS 205, Algorithm 24, with the context string `ctx`. A context of more than
        /// 255 bytes makes the signature invalid.
        fn verify(public_key: &[u8; 48], message: &[u8], ctx: &[u8], signature: &[u8; SIGNATURE_LEN])
        -> bool;
    }

    /// `fips205` 0.5.0.
    pub(crate) enum Fips205 {}

    impl SlhDsaVerifier for Fips205 {
        fn verify(
            public_key: &[u8; 48],
            message: &[u8],
            ctx: &[u8],
            signature: &[u8; SIGNATURE_LEN],
        ) -> bool {
            use fips205::slh_dsa_sha2_192s::PublicKey;
            use fips205::traits::{SerDes, Verifier};

            PublicKey::try_from_bytes(*public_key).is_ok_and(|key| key.verify(message, signature, ctx))
        }
    }

    /// Backend of SLH-DSA-SHA2-192s.
    pub(crate) type SlhDsa = Fips205;
}

#[cfg(test)]
mod tests {
    use super::slh_dsa::{SIGNATURE_LEN as SLHDSA_SIGNATURE_LEN, SlhDsa, SlhDsaVerifier};
    use super::*;
    use crate::tests::hex;

    /// Runs the lines `tcId result pk message ctx signature` of an ACVP file through `verify`.
    fn acvp(file: &str, verify: impl Fn(&[u8], &[u8], &[u8], &[u8]) -> bool) -> (usize, usize) {
        let (mut valid, mut invalid) = (0, 0);
        for line in file.lines().filter(|line| !line.starts_with('#')) {
            let fields: alloc::vec::Vec<&str> = line.split(' ').collect();
            let [tc_id, result, pk, message, ctx, signature] = fields[..] else {
                panic!("malformed line");
            };
            let expected = result == "valid";
            let got = verify(&hex(pk), &hex(message), &hex(ctx), &hex(signature));
            assert_eq!(got, expected, "tcId {tc_id}");
            if expected {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
        (valid, invalid)
    }

    #[test]
    fn ml_dsa_65_passes_the_acvp_vectors() {
        let counts = acvp(
            include_str!("../tests/data/acvp-mldsa65-sigver.txt"),
            |pk, message, ctx, signature| {
                let pk = <&[u8; 1_952]>::try_from(pk).unwrap();
                <&[u8; MLDSA65_SIGNATURE_LEN]>::try_from(signature)
                    .is_ok_and(|signature| MlDsa65::verify(pk, message, ctx, signature))
            },
        );
        assert_eq!(counts, (3, 12));
    }

    #[test]
    fn slh_dsa_passes_the_acvp_vectors() {
        let counts = acvp(
            include_str!("../tests/data/acvp-slhdsa-sha2-192s-sigver.txt"),
            |pk, message, ctx, signature| {
                let pk = <&[u8; 48]>::try_from(pk).unwrap();
                <&[u8; SLHDSA_SIGNATURE_LEN]>::try_from(signature)
                    .is_ok_and(|signature| SlhDsa::verify(pk, message, ctx, signature))
            },
        );
        assert_eq!(counts, (2, 12));
    }

    #[test]
    fn contexts_longer_than_255_bytes_are_rejected() {
        let file = include_str!("../tests/data/acvp-mldsa65-sigver.txt");
        let line = file
            .lines()
            .find(|line| line.split(' ').nth(1) == Some("valid"))
            .unwrap();
        let fields: alloc::vec::Vec<&str> = line.split(' ').collect();
        let pk = <[u8; 1_952]>::try_from(hex(fields[2])).unwrap();
        let signature = <[u8; MLDSA65_SIGNATURE_LEN]>::try_from(hex(fields[5])).unwrap();
        let message = hex(fields[3]);
        assert!(MlDsa65::verify(&pk, &message, &hex(fields[4]), &signature));
        assert!(!MlDsa65::verify(&pk, &message, &[0; 256], &signature));
        assert!(!SlhDsa::verify(
            &[0; 48],
            b"",
            &[0; 256],
            &[0; SLHDSA_SIGNATURE_LEN]
        ));
    }
}
