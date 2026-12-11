//! Derivation of the account keys from the master secret and of the recovery key from the recovery
//! secret, as defined in the specification of key derivation.

use crypto_bigint::{NonZero, U256, U384};
use quansium_verify::{KeyCommitment, MlDsaPublicKey, P256PublicKey, RecoveryPublicKey};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    EcdsaP256, EcdsaP256KeyGen, HkdfSha512, Kdf, MlDsa65, MlDsa65KeyGen, SLHDSA_SEED_LEN, SlhDsa,
    SlhDsaKeyGen,
};
use crate::{Error, MasterSecret, RecoverySecret, labels, random};

/// Version of the derivation, the first byte of `info`.
const VERSION: u8 = 1;

/// Purpose of the account key, the composite key of decision 0023.
const PURPOSE_ACCOUNT_KEY: u8 = 1;

/// Algorithm ML-DSA-65.
pub(crate) const ALGORITHM_MLDSA65: u8 = 1;

/// Algorithm ECDSA P-256.
pub(crate) const ALGORITHM_ECDSA_P256: u8 = 2;

/// Algorithm SLH-DSA-SHA2-192s.
const ALGORITHM_SLHDSA: u8 = 3;

/// Length of `info` of an account key in bytes.
const INFO_LEN: usize = 19;

/// Length of the input to the P-256 private key in bytes.
pub(crate) const P256_INPUT_LEN: usize = 48;

/// `n - 1`, where `n` is the order of P-256.
pub(crate) const ORDER_MINUS_ONE: NonZero<U256> = NonZero::<U256>::new_unwrap(U256::from_be_hex(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
));

/// Identifies an account key by its chain, the number of its account and its own number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountKeyId {
    /// Chain of the account.
    pub chain_id: u64,
    /// Number of the account in the wallet. The first account has number 0.
    pub account_index: u32,
    /// Number of the key of the account. The first key has number 0, and each key rotation moves to the
    /// next number.
    pub key_index: u32,
}

impl AccountKeyId {
    /// `info = u8(1) || u8(purpose) || u8(algorithm) || u64(chain ID) || u32(account index) ||
    /// u32(key index)` for the algorithm of a component of the account key, 19 bytes.
    pub(crate) fn info(&self, algorithm: u8) -> [u8; INFO_LEN] {
        let head = [VERSION, PURPOSE_ACCOUNT_KEY, algorithm];
        let chain = self.chain_id.to_be_bytes();
        let account = self.account_index.to_be_bytes();
        let key = self.key_index.to_be_bytes();
        let mut out = [0u8; INFO_LEN];
        let parts = head.iter().chain(&chain).chain(&account).chain(&key);
        for (dst, src) in out.iter_mut().zip(parts) {
            *dst = *src;
        }
        out
    }
}

/// Public keys of an account key: the ML-DSA-65 public key, the P-256 public key and their key
/// commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPublicKey {
    mldsa_public_key: MlDsaPublicKey,
    p256_public_key: P256PublicKey,
    commitment: KeyCommitment,
}

impl AccountPublicKey {
    /// Returns the ML-DSA-65 public key.
    #[must_use]
    pub const fn mldsa_public_key(&self) -> &MlDsaPublicKey {
        &self.mldsa_public_key
    }

    /// Returns the P-256 public key `Q`.
    #[must_use]
    pub const fn p256_public_key(&self) -> &P256PublicKey {
        &self.p256_public_key
    }

    /// Returns the key commitment `C`, which an account stores and from which its address is computed.
    #[must_use]
    pub const fn commitment(&self) -> &KeyCommitment {
        &self.commitment
    }
}

impl MasterSecret {
    /// Derives the public keys of an account key, as defined in the specification of key derivation.
    ///
    /// The P-256 public key is computed with a new random mask, so that its time does not depend on the
    /// private key. The keys are the same for every mask.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the random source fails, and [`Error::Backend`] if a backend fails,
    /// which the backends of this crate do not.
    pub fn account_public_key(&self, id: &AccountKeyId) -> Result<AccountPublicKey, Error> {
        let mldsa_public_key = MlDsaPublicKey::new(MlDsa65::public_key(&*self.mldsa_seed(id)?));
        let q = p256_public_key(&*self.p256_private_key(id)?, random::fill)?;
        let p256_public_key = P256PublicKey::try_from(q.as_slice()).map_err(|_| Error::Backend)?;
        let commitment = KeyCommitment::from_public_keys(&mldsa_public_key, &p256_public_key);
        Ok(AccountPublicKey {
            mldsa_public_key,
            p256_public_key,
            commitment,
        })
    }

    /// The seed `xi` of the ML-DSA-65 key pair: HKDF with algorithm 1 and `L = 32`.
    pub(crate) fn mldsa_seed(&self, id: &AccountKeyId) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut xi = Zeroizing::new([0u8; 32]);
        self.expand(id, ALGORITHM_MLDSA65, xi.as_mut_slice())?;
        Ok(xi)
    }

    /// The P-256 private key `d = (x mod (n - 1)) + 1`, where `x` is HKDF with algorithm 2 and `L = 48`.
    pub(crate) fn p256_private_key(&self, id: &AccountKeyId) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut x = Zeroizing::new([0u8; P256_INPUT_LEN]);
        self.expand(id, ALGORITHM_ECDSA_P256, x.as_mut_slice())?;
        Ok(p256_private_key(&x))
    }

    pub(crate) fn expand(&self, id: &AccountKeyId, algorithm: u8, okm: &mut [u8]) -> Result<(), Error> {
        Kdf::derive(labels::DERIVATION, self.as_bytes(), &id.info(algorithm), okm)
    }
}

/// The public key `d * G` of the P-256 private key `d`, computed as `(d - m) * G + m * G` with a new random
/// mask `m` from `source`, reduced like a private key from 48 random bytes. The time of each multiplication
/// then depends on a random value instead of `d`: in WebAssembly in V8, the time of the multiplication
/// depended on its scalar.
pub(crate) fn p256_public_key(
    d: &[u8; 32],
    mut source: impl FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<[u8; 65], Error> {
    let mut x = Zeroizing::new([0u8; P256_INPUT_LEN]);
    source(x.as_mut_slice())?;
    EcdsaP256::public_key(d, &p256_private_key(&x)).ok_or(Error::Backend)
}

/// `d = (x mod (n - 1)) + 1` of FIPS 186-5, Appendix A.2.1, as 32 big-endian bytes.
///
/// The remainder of `crypto-bigint` takes the same time for every `x`, as required by CORE-103.
pub(crate) fn p256_private_key(x: &[u8; P256_INPUT_LEN]) -> Zeroizing<[u8; 32]> {
    let mut wide = U384::from_be_slice(x);
    let mut d = wide.rem(&ORDER_MINUS_ONE).wrapping_add(&U256::ONE);
    let mut encoded = d.to_be_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    for (dst, src) in out.iter_mut().zip(encoded.as_ref()) {
        *dst = *src;
    }
    wide.zeroize();
    d.zeroize();
    encoded.zeroize();
    out
}

impl RecoverySecret {
    /// Derives the recovery public key `R`, as defined in the specification of key derivation. One
    /// recovery secret gives one recovery key, which depends on no chain and no account.
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] if a backend fails, which the backends of this crate do not.
    pub fn recovery_public_key(&self) -> Result<RecoveryPublicKey, Error> {
        let seeds = self.recovery_seeds()?;
        let [sk_seed, sk_prf, pk_seed] = &*seeds;
        Ok(RecoveryPublicKey::new(SlhDsa::public_key(
            sk_seed, sk_prf, pk_seed,
        )))
    }

    /// `SK.seed`, `SK.prf` and `PK.seed`: HKDF with `info = u8(1) || u8(3)` and `L = 72`.
    pub(crate) fn recovery_seeds(&self) -> Result<Zeroizing<[[u8; SLHDSA_SEED_LEN]; 3]>, Error> {
        let mut seeds = Zeroizing::new([[0u8; SLHDSA_SEED_LEN]; 3]);
        Kdf::derive(
            labels::RECOVERY_KEY,
            self.as_bytes(),
            &[VERSION, ALGORITHM_SLHDSA],
            seeds.as_flattened_mut(),
        )?;
        Ok(seeds)
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountKeyId, p256_private_key, p256_public_key};
    use crate::backend::{MlDsa65, MlDsa65KeyGen, SlhDsa, SlhDsaKeyGen};
    use crate::tests::hex;
    use crate::{MasterSecret, RecoverySecret};
    use quansium_verify::{KeyCommitment, MlDsaPublicKey, P256PublicKey, chains};

    // The expected values of these tests were computed independently with the HMAC and SHA-512 of the
    // Python standard library, Python integers and affine arithmetic on P-256.

    fn master() -> MasterSecret {
        MasterSecret::from_bytes(core::array::from_fn(|i| i as u8))
    }

    fn recovery() -> RecoverySecret {
        RecoverySecret::from_bytes(core::array::from_fn(|i| 32 + i as u8))
    }

    const FIRST: AccountKeyId = AccountKeyId {
        chain_id: chains::ELYSIUM_TESTNET,
        account_index: 0,
        key_index: 0,
    };

    const LAST_ACCOUNT: AccountKeyId = AccountKeyId {
        chain_id: chains::ELYSIUM_MAINNET,
        account_index: u32::MAX,
        key_index: 1,
    };

    #[test]
    fn info_layout() {
        assert_eq!(
            FIRST.info(1).as_slice(),
            hex("01010100000000000185d90000000000000000")
        );
        assert_eq!(
            LAST_ACCOUNT.info(1).as_slice(),
            hex("010101000000000001863dffffffff00000001")
        );
        let id = AccountKeyId {
            chain_id: 0x0102_0304_0506_0708,
            account_index: 0x090a_0b0c,
            key_index: 0x0d0e_0f10,
        };
        assert_eq!(
            id.info(2).as_slice(),
            hex("0101020102030405060708090a0b0c0d0e0f10")
        );
    }

    #[test]
    fn account_keys_match_the_independent_values() {
        let cases = [
            (
                FIRST,
                "aa72b4cf8fcbd1c8e0873977e3f1a97376b158a50a2a8c26c491606c17edc2cf",
                "0fed6e400db26080adda3cb2729d642f97d6c185665d0550c24e3d1347e44d59",
                concat!(
                    "04cea7c8bc2ade6d2ef173b0244695f2f59e863ef9620d8b9e7e51dd5280a209d5",
                    "5401fabe5a56c3d206df1747ec3aeec40ae8e2633c77fffdac825ab152b19bab"
                ),
            ),
            (
                LAST_ACCOUNT,
                "e68b054b4dd7cf7edfb5759a3eb19a41b967d08ee9d5e405f62cafd0b2cf246b",
                "a045ac02f3d9b17173af7c3c2cef4572b1b0c4c43231cb0f3f53057068ca7b1a",
                concat!(
                    "046fd74059acce6b3f3ea3ca7a925d475e9f9108f4e39b544a1a9d29c2ae441fdc",
                    "f9a040a0ba057c021995a3b39427172d27e9e0f7d022b8da56dd6867fb7ae487"
                ),
            ),
        ];
        let master = master();
        for (id, xi, d, q) in cases {
            assert_eq!(master.mldsa_seed(&id).unwrap().as_slice(), hex(xi));
            assert_eq!(master.p256_private_key(&id).unwrap().as_slice(), hex(d));

            let key = master.account_public_key(&id).unwrap();
            let xi = <[u8; 32]>::try_from(hex(xi)).unwrap();
            let mldsa = MlDsaPublicKey::new(MlDsa65::public_key(&xi));
            let p256 = P256PublicKey::try_from(hex(q).as_slice()).unwrap();
            assert_eq!(key.mldsa_public_key(), &mldsa);
            assert_eq!(key.p256_public_key(), &p256);
            assert_eq!(key.commitment(), &KeyCommitment::from_public_keys(&mldsa, &p256));
        }
    }

    #[test]
    fn every_field_of_the_id_changes_the_key() {
        let master = master();
        let base = master.account_public_key(&FIRST).unwrap();
        let others = [
            AccountKeyId {
                chain_id: chains::ELYSIUM_MAINNET,
                ..FIRST
            },
            AccountKeyId {
                account_index: 1,
                ..FIRST
            },
            AccountKeyId {
                key_index: 1,
                ..FIRST
            },
        ];
        for id in others {
            let other = master.account_public_key(&id).unwrap();
            assert_ne!(other.mldsa_public_key(), base.mldsa_public_key(), "{id:?}");
            assert_ne!(other.p256_public_key(), base.p256_public_key(), "{id:?}");
            assert_ne!(other.commitment(), base.commitment(), "{id:?}");
        }
        assert_eq!(master.account_public_key(&FIRST).unwrap(), base);
    }

    #[test]
    fn p256_reduction_at_the_bounds() {
        let n_minus_1 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
        let n_minus_2 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f";
        let wide = |low: &str| {
            let mut x = [0u8; 48];
            x[16..].copy_from_slice(&hex(low));
            x
        };
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut two = [0u8; 32];
        two[31] = 2;

        assert_eq!(*p256_private_key(&[0; 48]), one);
        assert_eq!(p256_private_key(&wide(n_minus_2)).as_slice(), hex(n_minus_1));
        assert_eq!(*p256_private_key(&wide(n_minus_1)), one);
        assert_eq!(
            *p256_private_key(&wide(
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
            )),
            two
        );
        assert_eq!(
            p256_private_key(&[0xff; 48]).as_slice(),
            hex("431905529c0166ce652e96b7ccca0a9a679b73e29ad16947f01cf012fc632550")
        );
        assert!(p256_public_key(&p256_private_key(&[0xff; 48]), crate::random::fill).is_ok());
    }

    #[test]
    fn p256_public_key_needs_the_random_source() {
        let d = p256_private_key(&[0x11; 48]);
        assert_eq!(
            p256_public_key(&d, crate::random::failing),
            Err(crate::Error::RandomSource)
        );
        // Different masks give the same key.
        let a = p256_public_key(&d, crate::random::fixed(&[0x22; 48])).unwrap();
        let b = p256_public_key(&d, crate::random::fixed(&[0x33; 48])).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, p256_public_key(&d, crate::random::fill).unwrap());
    }

    #[test]
    fn recovery_key_matches_the_independent_values() {
        let okm = hex(concat!(
            "c564bc9975596d6dde15d8bc72b404edbd16ec1e8d32e4938c450cd3754ffaa6",
            "4baea76c885ff03ce8943eb9b85a6409edec9e84b74fa60a2bf556f9be2ef44c",
            "70d5a216d47cf802"
        ));
        let recovery = recovery();
        let seeds = recovery.recovery_seeds().unwrap();
        assert_eq!(seeds.as_flattened(), okm);

        let r = recovery.recovery_public_key().unwrap();
        let [sk_seed, sk_prf, pk_seed] = &*seeds;
        assert_eq!(r.as_bytes(), &SlhDsa::public_key(sk_seed, sk_prf, pk_seed));
        // R = PK.seed || PK.root, and PK.seed is the last third of the seeds.
        assert_eq!(&r.as_bytes()[..24], &okm[48..]);
    }

    #[test]
    fn the_two_secrets_derive_apart() {
        let bytes = [0x42; 32];
        let master = MasterSecret::from_bytes(bytes);
        let recovery = RecoverySecret::from_bytes(bytes);
        let seeds = recovery.recovery_seeds().unwrap();
        let xi = master.mldsa_seed(&FIRST).unwrap();
        assert_ne!(&seeds.as_flattened()[..32], xi.as_slice());
    }
}
