use core::fmt;

/// Error of `quansium-verify`.
///
/// Every error has a stable numeric code, returned by [`Error::code`], which is the same in Rust and
/// TypeScript. The codes of this crate lie between 1000 and 1999. Messages name the reason and contain
/// no input data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A byte string does not have the length of its type. Code 1001.
    InvalidLength,
    /// A variable field of a user operation has more than `2^32 - 1` bytes, so its length cannot be
    /// encoded. Code 1002.
    FieldTooLong,
    /// The length of the paymaster signature at the end of `paymasterAndData` does not fit into the
    /// field. The EntryPoint rejects such a user operation. Code 1003.
    InvalidPaymasterSignatureLength,
    /// A public key is not valid for its algorithm, such as a P-256 point that is not on the curve or not
    /// in uncompressed form. Code 1004.
    InvalidPublicKey,
    /// The version of a format is not supported. Code 1005.
    UnsupportedVersion,
    /// A signature is not encoded as its specification requires, such as an ECDSA signature that is not
    /// the minimal DER encoding of `r` and `s` in `[1, n - 1]`. Code 1006.
    InvalidSignatureEncoding,
    /// The keys in a signature field do not match the key commitment of the account. Code 1007.
    CommitmentMismatch,
    /// The expanded key in a signature field is not the expanded key of the given ML-DSA-65 public key.
    /// Code 1008.
    KeyMismatch,
    /// A component of a signature is not valid. Code 1009.
    InvalidSignature,
    /// The content of a user operation cannot be read: it does not call a function of an account in the
    /// strict encoding of Solidity, or its numbers are too large. Code 1010.
    UnreadableOperation,
}

impl Error {
    /// Returns the stable numeric code of the error.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::InvalidLength => 1001,
            Self::FieldTooLong => 1002,
            Self::InvalidPaymasterSignatureLength => 1003,
            Self::InvalidPublicKey => 1004,
            Self::UnsupportedVersion => 1005,
            Self::InvalidSignatureEncoding => 1006,
            Self::CommitmentMismatch => 1007,
            Self::KeyMismatch => 1008,
            Self::InvalidSignature => 1009,
            Self::UnreadableOperation => 1010,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "the byte string has the wrong length",
            Self::FieldTooLong => "a field of the user operation is too long to be encoded",
            Self::InvalidPaymasterSignatureLength => {
                "the paymaster signature length does not fit into paymasterAndData"
            }
            Self::InvalidPublicKey => "the public key is not valid",
            Self::UnsupportedVersion => "the version of the format is not supported",
            Self::InvalidSignatureEncoding => "the signature is not encoded as its specification requires",
            Self::CommitmentMismatch => "the keys in the signature do not match the key commitment",
            Self::KeyMismatch => "the expanded key in the signature does not belong to the public key",
            Self::InvalidSignature => "the signature is not valid",
            Self::UnreadableOperation => "the content of the user operation cannot be read",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use alloc::string::ToString;

    #[test]
    fn codes_are_stable() {
        assert_eq!(Error::InvalidLength.code(), 1001);
        assert_eq!(Error::FieldTooLong.code(), 1002);
        assert_eq!(Error::InvalidPaymasterSignatureLength.code(), 1003);
        assert_eq!(Error::InvalidPublicKey.code(), 1004);
        assert_eq!(Error::UnsupportedVersion.code(), 1005);
        assert_eq!(Error::InvalidSignatureEncoding.code(), 1006);
        assert_eq!(Error::CommitmentMismatch.code(), 1007);
        assert_eq!(Error::KeyMismatch.code(), 1008);
        assert_eq!(Error::InvalidSignature.code(), 1009);
    }

    #[test]
    fn messages_name_the_reason() {
        assert_eq!(
            Error::InvalidLength.to_string(),
            "the byte string has the wrong length"
        );
        assert_eq!(
            Error::FieldTooLong.to_string(),
            "a field of the user operation is too long to be encoded"
        );
        assert_eq!(
            Error::InvalidPaymasterSignatureLength.to_string(),
            "the paymaster signature length does not fit into paymasterAndData"
        );
        assert_eq!(Error::InvalidPublicKey.to_string(), "the public key is not valid");
        assert_eq!(
            Error::UnsupportedVersion.to_string(),
            "the version of the format is not supported"
        );
        assert_eq!(
            Error::InvalidSignatureEncoding.to_string(),
            "the signature is not encoded as its specification requires"
        );
        assert_eq!(
            Error::CommitmentMismatch.to_string(),
            "the keys in the signature do not match the key commitment"
        );
        assert_eq!(
            Error::KeyMismatch.to_string(),
            "the expanded key in the signature does not belong to the public key"
        );
        assert_eq!(Error::InvalidSignature.to_string(), "the signature is not valid");
    }
}
