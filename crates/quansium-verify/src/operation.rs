use alloc::vec::Vec;

use sha2::{Digest, Sha512};

use crate::{Address, Error};

/// Version of the encoding of user operations, the first byte of `M`.
const VERSION: u8 = 1;

/// Value that EntryPoint 0.9 expects at the end of `paymasterAndData` after a paymaster signature.
const PAYMASTER_SIG_MAGIC: [u8; 8] = [0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56];

/// Shortest `paymasterAndData` that can contain a paymaster signature: the paymaster address, its two gas
/// limits, the signature length and the magic value.
const MIN_PAYMASTER_DATA_WITH_SUFFIX: usize = 52 + 2 + 8;

/// Length of the part of `M` that does not depend on the variable fields.
#[cfg(test)]
const FIXED_LEN: usize = 1 + Address::LEN + 4 * 32 + 3 * 4;

/// User operation of ERC-4337, with the fields of the `PackedUserOperation` that the EntryPoint passes to
/// `validateUserOp`, except its signature.
///
/// Numbers are given as 32 bytes in big-endian order, as in the user operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserOperation<'a> {
    /// Account that sends the operation. It is part of the context, not of `M`.
    pub sender: Address,
    /// `nonce`.
    pub nonce: [u8; 32],
    /// `initCode`.
    pub init_code: &'a [u8],
    /// `callData`.
    pub call_data: &'a [u8],
    /// `accountGasLimits`.
    pub account_gas_limits: [u8; 32],
    /// `preVerificationGas`.
    pub pre_verification_gas: [u8; 32],
    /// `gasFees`.
    pub gas_fees: [u8; 32],
    /// `paymasterAndData`.
    pub paymaster_and_data: &'a [u8],
}

impl UserOperation<'_> {
    /// Encodes the message `M` that an account signs for this user operation, as defined in the
    /// specification of account signatures, for the EntryPoint that calls the account.
    ///
    /// # Errors
    ///
    /// * [`Error::FieldTooLong`] if `initCode`, `callData` or the signed part of `paymasterAndData` has more
    ///   than `2^32 - 1` bytes.
    /// * [`Error::InvalidPaymasterSignatureLength`] if the paymaster signature at the end of
    ///   `paymasterAndData` does not fit into the field, so the EntryPoint rejects the operation.
    pub fn encode(&self, entry_point: &Address) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.write(entry_point, |part| out.extend_from_slice(part))?;
        Ok(out)
    }

    /// Returns `SHA-512(M)` for the EntryPoint that calls the account, without keeping `M` in memory.
    ///
    /// # Errors
    ///
    /// The same as [`UserOperation::encode`].
    pub fn sha512(&self, entry_point: &Address) -> Result<[u8; 64], Error> {
        let mut hash = Sha512::new();
        self.write(entry_point, |part| hash.update(part))?;
        Ok(hash.finalize().into())
    }

    /// Passes the parts of `M` in order. Every check runs before the first part is passed.
    fn write(&self, entry_point: &Address, mut out: impl FnMut(&[u8])) -> Result<(), Error> {
        let (paymaster, magic) = paymaster_signed(self.paymaster_and_data)?;
        let paymaster_len = paymaster
            .len()
            .checked_add(magic.len())
            .ok_or(Error::FieldTooLong)?;
        let init_code_len = len32(self.init_code.len())?;
        let call_data_len = len32(self.call_data.len())?;
        let paymaster_len = len32(paymaster_len)?;

        out(&[VERSION]);
        out(entry_point.as_bytes());
        out(&self.nonce);
        out(&self.account_gas_limits);
        out(&self.pre_verification_gas);
        out(&self.gas_fees);
        out(&init_code_len);
        out(self.init_code);
        out(&call_data_len);
        out(self.call_data);
        out(&paymaster_len);
        out(paymaster);
        out(magic);
        Ok(())
    }
}

/// Encodes a length as `u32`.
fn len32(len: usize) -> Result<[u8; 4], Error> {
    u32::try_from(len)
        .map(u32::to_be_bytes)
        .map_err(|_| Error::FieldTooLong)
}

/// Splits `paymasterAndData` into the part that EntryPoint 0.9 includes in its operation hash and the
/// magic value that follows it there, which is empty if the field carries no paymaster signature.
fn paymaster_signed(data: &[u8]) -> Result<(&[u8], &'static [u8]), Error> {
    let Some((head, magic)) = data.split_last_chunk::<8>() else {
        return Ok((data, &[]));
    };
    if data.len() < MIN_PAYMASTER_DATA_WITH_SUFFIX || *magic != PAYMASTER_SIG_MAGIC {
        return Ok((data, &[]));
    }
    let Some((rest, len)) = head.split_last_chunk::<2>() else {
        return Ok((data, &[]));
    };
    let sig_len = usize::from(u16::from_be_bytes(*len));
    if sig_len == 0 {
        return Ok((data, &[]));
    }
    // The signature must not reach into the paymaster address and gas limits.
    let room = data.len() - MIN_PAYMASTER_DATA_WITH_SUFFIX;
    if sig_len > room {
        return Err(Error::InvalidPaymasterSignatureLength);
    }
    let signed = rest
        .get(..rest.len() - sig_len)
        .ok_or(Error::InvalidPaymasterSignatureLength)?;
    Ok((signed, &PAYMASTER_SIG_MAGIC))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::ENTRY_POINT_V0_9;
    use alloc::vec;

    fn op<'a>(init_code: &'a [u8], call_data: &'a [u8], paymaster: &'a [u8]) -> UserOperation<'a> {
        UserOperation {
            sender: Address::new([0x11; 20]),
            nonce: [0x22; 32],
            init_code,
            call_data,
            account_gas_limits: [0x33; 32],
            pre_verification_gas: [0x44; 32],
            gas_fees: [0x55; 32],
            paymaster_and_data: paymaster,
        }
    }

    /// `paymasterAndData` with `data_len` bytes before a signature of `sig_len` bytes and the suffix.
    fn with_signature(data_len: usize, sig_len: u16, sig_byte: u8) -> Vec<u8> {
        let mut out = vec![0x77; data_len];
        out.extend(vec![sig_byte; usize::from(sig_len)]);
        out.extend_from_slice(&sig_len.to_be_bytes());
        out.extend_from_slice(&PAYMASTER_SIG_MAGIC);
        out
    }

    #[test]
    fn fixed_part_has_161_bytes() {
        assert_eq!(FIXED_LEN, 161);
        assert_eq!(op(&[], &[], &[]).encode(&ENTRY_POINT_V0_9).unwrap().len(), 161);
    }

    #[test]
    fn layout() {
        let m = op(&[1, 2], &[3, 4, 5], &[6]).encode(&ENTRY_POINT_V0_9).unwrap();
        let mut expected = vec![1];
        expected.extend_from_slice(ENTRY_POINT_V0_9.as_bytes());
        expected.extend_from_slice(&[0x22; 32]);
        expected.extend_from_slice(&[0x33; 32]);
        expected.extend_from_slice(&[0x44; 32]);
        expected.extend_from_slice(&[0x55; 32]);
        expected.extend_from_slice(&[0, 0, 0, 2, 1, 2]);
        expected.extend_from_slice(&[0, 0, 0, 3, 3, 4, 5]);
        expected.extend_from_slice(&[0, 0, 0, 1, 6]);
        assert_eq!(m, expected);
        assert_eq!(m.len(), 161 + 2 + 3 + 1);
    }

    #[test]
    fn sender_is_not_encoded() {
        let a = op(&[], &[9], &[]);
        let b = UserOperation {
            sender: Address::new([0x99; 20]),
            ..a
        };
        assert_eq!(a.encode(&ENTRY_POINT_V0_9), b.encode(&ENTRY_POINT_V0_9));
    }

    #[test]
    fn entry_point_is_encoded() {
        let a = op(&[], &[], &[]);
        let other = Address::new([0xee; 20]);
        assert_ne!(a.encode(&ENTRY_POINT_V0_9), a.encode(&other));
        assert_eq!(&a.encode(&other).unwrap()[1..21], other.as_bytes());
    }

    #[test]
    fn sha512_hashes_the_encoding() {
        let paymaster = with_signature(60, 5, 0xaa);
        let o = op(&[1; 100], &[2; 300], &paymaster);
        let m = o.encode(&ENTRY_POINT_V0_9).unwrap();
        let expected: [u8; 64] = Sha512::digest(&m).into();
        assert_eq!(o.sha512(&ENTRY_POINT_V0_9).unwrap(), expected);
    }

    #[test]
    fn paymaster_signature_is_not_signed() {
        let data = with_signature(60, 5, 0xaa);
        let (signed, magic) = paymaster_signed(&data).unwrap();
        assert_eq!(signed, &data[..60]);
        assert_eq!(magic, &PAYMASTER_SIG_MAGIC);

        // Another paymaster signature gives the same message.
        let other = with_signature(60, 5, 0xbb);
        let a = op(&[], &[], &data).encode(&ENTRY_POINT_V0_9).unwrap();
        let b = op(&[], &[], &other).encode(&ENTRY_POINT_V0_9).unwrap();
        assert_eq!(a, b);
        let mut tail = vec![0, 0, 0, 68];
        tail.extend_from_slice(&data[..60]);
        tail.extend_from_slice(&PAYMASTER_SIG_MAGIC);
        assert!(a.ends_with(&tail));
    }

    #[test]
    fn longest_paymaster_signature() {
        // 52 bytes of paymaster address and gas limits, then a signature that fills the rest.
        let data = with_signature(52, 40, 0xaa);
        let (signed, magic) = paymaster_signed(&data).unwrap();
        assert_eq!(signed, &data[..52]);
        assert_eq!(magic, &PAYMASTER_SIG_MAGIC);
    }

    #[test]
    fn paymaster_signature_too_long() {
        let mut data = with_signature(52, 40, 0xaa);
        // Claim one byte more than the field holds after the paymaster address and gas limits.
        let at = data.len() - 10;
        data[at..at + 2].copy_from_slice(&41u16.to_be_bytes());
        assert_eq!(
            paymaster_signed(&data),
            Err(Error::InvalidPaymasterSignatureLength)
        );
        assert_eq!(
            op(&[], &[], &data).encode(&ENTRY_POINT_V0_9),
            Err(Error::InvalidPaymasterSignatureLength)
        );
        assert_eq!(
            op(&[], &[], &data).sha512(&ENTRY_POINT_V0_9),
            Err(Error::InvalidPaymasterSignatureLength)
        );

        let mut data = with_signature(52, 0, 0);
        let at = data.len() - 10;
        data[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            paymaster_signed(&data),
            Err(Error::InvalidPaymasterSignatureLength)
        );
    }

    #[test]
    fn fields_without_paymaster_signature_are_signed_whole() {
        let cases: [Vec<u8>; 5] = [
            vec![],
            vec![0x77; 52],
            // The magic value, but the field is shorter than 62 bytes.
            with_signature(50, 1, 0xaa),
            // A signature length of zero.
            with_signature(52, 0, 0),
            // No magic value at the end.
            {
                let mut d = with_signature(60, 5, 0xaa);
                let last = d.len() - 1;
                d[last] ^= 1;
                d
            },
        ];
        for data in cases {
            assert_eq!(paymaster_signed(&data), Ok((&data[..], &[][..])));
        }
    }

    #[test]
    fn lengths_above_u32_are_rejected() {
        assert_eq!(len32(0), Ok([0, 0, 0, 0]));
        assert_eq!(len32(u32::MAX as usize), Ok([0xff; 4]));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(len32(u32::MAX as usize + 1), Err(Error::FieldTooLong));
    }
}
