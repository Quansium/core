//! The recovery request, as defined in the specification of the recovery request.

use core::fmt;

use crate::backend::slh_dsa::{SIGNATURE_LEN, SlhDsa, SlhDsaVerifier};
use crate::{Address, Context, Error, KeyCommitment, RecoveryPublicKey, context, labels};

/// Recovery request: the recovery counter of the account and the commitment `C_new` of the new account
/// key, signed with the recovery key.
///
/// The account and the chain are not part of the request. They are bound through the context
/// `"QUANSIUM-REC-1" || u64(chain ID) || account` and given when the request is verified.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryRequest {
    counter: u64,
    new_key: KeyCommitment,
}

impl RecoveryRequest {
    /// Length of the message `M = u64(counter) || C_new` in bytes.
    pub const MESSAGE_LEN: usize = 40;

    /// Length of the SLH-DSA-SHA2-192s signature of a request in bytes.
    pub const SIGNATURE_LEN: usize = SIGNATURE_LEN;

    /// Creates the request for the recovery counter of the account and the commitment of the new account
    /// key.
    #[must_use]
    pub const fn new(counter: u64, new_key: KeyCommitment) -> Self {
        Self { counter, new_key }
    }

    /// Returns the recovery counter of the account at the time of signing.
    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns the commitment `C_new` of the new account key.
    #[must_use]
    pub const fn new_key(&self) -> &KeyCommitment {
        &self.new_key
    }

    /// Returns the message `M = u64(counter) || C_new`, 40 bytes.
    #[must_use]
    pub fn message(&self) -> [u8; Self::MESSAGE_LEN] {
        let counter = self.counter.to_be_bytes();
        let mut out = [0u8; Self::MESSAGE_LEN];
        for (dst, src) in out.iter_mut().zip(counter.iter().chain(self.new_key.as_bytes())) {
            *dst = *src;
        }
        out
    }

    /// Returns the context `ctx = "QUANSIUM-REC-1" || u64(chain ID) || account`, 42 bytes.
    #[must_use]
    pub fn context(chain_id: u64, account: &Address) -> [u8; Context::LEN] {
        context::encode(labels::RECOVERY, chain_id, account)
    }

    /// Verifies the signature as an account does in condition 4 of the specification: `slh_verify` of
    /// FIPS 205, Algorithm 24, with SLH-DSA-SHA2-192s, the message `M`, the context of the chain and the
    /// account, and the recovery key.
    ///
    /// Conditions 1 to 3 depend on the state of the account: a recovery key is registered, no request is
    /// pending and the counter equals the counter stored in the account.
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidLength`] if the signature does not have 16,224 bytes.
    /// * [`Error::InvalidSignature`] if the signature is not valid.
    pub fn verify(
        &self,
        recovery_key: &RecoveryPublicKey,
        chain_id: u64,
        account: &Address,
        signature: &[u8],
    ) -> Result<(), Error> {
        let signature = <&[u8; SIGNATURE_LEN]>::try_from(signature).map_err(|_| Error::InvalidLength)?;
        let context = Self::context(chain_id, account);
        if SlhDsa::verify(recovery_key.as_bytes(), &self.message(), &context, signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl TryFrom<&[u8]> for RecoveryRequest {
    type Error = Error;

    /// Reads a request from its message `M = u64(counter) || C_new`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the message does not have 40 bytes.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let (counter, new_key) = bytes.split_first_chunk().ok_or(Error::InvalidLength)?;
        let new_key = <[u8; 32]>::try_from(new_key).map_err(|_| Error::InvalidLength)?;
        Ok(Self::new(
            u64::from_be_bytes(*counter),
            KeyCommitment::from_bytes(new_key),
        ))
    }
}

impl fmt::Debug for RecoveryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryRequest")
            .field("counter", &self.counter)
            .field("new_key", &self.new_key)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::RecoveryRequest;
    use crate::{Address, Error, KeyCommitment, RecoveryPublicKey, chains};
    use alloc::format;

    fn account() -> Address {
        Address::new(core::array::from_fn(|i| 0xa0 + i as u8))
    }

    fn request() -> RecoveryRequest {
        RecoveryRequest::new(
            0x0102_0304_0506_0708,
            KeyCommitment::from_bytes(core::array::from_fn(|i| 0xc0 + i as u8)),
        )
    }

    #[test]
    fn message_layout() {
        let message = request().message();
        assert_eq!(message.len(), 40);
        assert_eq!(&message[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&message[8..], request().new_key().as_bytes());
    }

    #[test]
    fn context_layout() {
        let ctx = RecoveryRequest::context(chains::ELYSIUM_MAINNET, &account());
        assert_eq!(ctx.len(), 42);
        assert_eq!(&ctx[..14], b"QUANSIUM-REC-1");
        assert_eq!(&ctx[14..22], &[0, 0, 0, 0, 0, 0x01, 0x86, 0x3d]);
        assert_eq!(&ctx[22..], account().as_bytes());
        let largest = RecoveryRequest::context(u64::MAX, &account());
        assert_eq!(&largest[14..22], &[0xff; 8]);
    }

    #[test]
    fn message_roundtrip() {
        let request = request();
        assert_eq!(RecoveryRequest::try_from(&request.message()[..]), Ok(request));
        assert_eq!(request.counter(), 0x0102_0304_0506_0708);
        let largest = RecoveryRequest::new(u64::MAX, KeyCommitment::from_bytes([0xff; 32]));
        assert_eq!(&largest.message(), &[0xff; 40]);
        assert_eq!(RecoveryRequest::try_from(&[0xff; 40][..]), Ok(largest));
    }

    #[test]
    fn messages_of_other_lengths_are_rejected() {
        for len in [0, 8, 32, 39, 41, 80] {
            assert_eq!(
                RecoveryRequest::try_from(&alloc::vec![0; len][..]),
                Err(Error::InvalidLength),
                "length {len}"
            );
        }
    }

    #[test]
    fn signatures_of_other_lengths_are_rejected() {
        let key = RecoveryPublicKey::new([0; 48]);
        for len in [0, 16_223, 16_225] {
            assert_eq!(
                request().verify(&key, 1, &account(), &alloc::vec![0; len]),
                Err(Error::InvalidLength),
                "length {len}"
            );
        }
        assert_eq!(
            request().verify(&key, 1, &account(), &[0; RecoveryRequest::SIGNATURE_LEN]),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn debug_names_the_fields() {
        let request = RecoveryRequest::new(7, KeyCommitment::from_bytes([0; 32]));
        assert_eq!(
            format!("{request:?}"),
            "RecoveryRequest { counter: 7, new_key: KeyCommitment(0x0000000000000000000000000000000000000000000000000000000000000000) }"
        );
    }
}
