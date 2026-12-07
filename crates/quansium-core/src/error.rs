use core::fmt;

/// Error of `quansium-core`.
///
/// Every error has a stable numeric code, returned by [`Error::code`], which is the same in Rust and
/// TypeScript. The codes of this crate lie between 2000 and 2999. Messages name the reason and never
/// contain secret data, as required by CORE-108.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A cryptographic backend failed for valid input, such as a derived key that the backend does not
    /// accept. The backends of this crate do not fail in this way, so the error marks a defect. Code 2001.
    Backend,
    /// The random source of the operating system or browser failed, or gave values that no working
    /// source gives. Code 2002.
    RandomSource,
    /// The phrase is a valid BIP-39 phrase of another wallet. Code 2003.
    OtherWalletPhrase,
    /// The phrase does not have 25 words. Code 2004.
    InvalidWordCount,
    /// A word of the phrase is not in the word list. Code 2005.
    UnknownWord,
    /// The phrase has a version of its format other than 1. Code 2006.
    UnknownPhraseVersion,
    /// The checksum of the phrase matches neither kind, so a word is probably mistyped. Code 2007.
    MistypedPhrase,
    /// The checksum of the phrase matches both kinds, so its kind cannot be known. Code 2008.
    AmbiguousPhrase,
    /// A recovery phrase was given where a backup phrase is expected. Code 2009.
    UnexpectedRecoveryPhrase,
    /// A backup phrase was given where a recovery phrase is expected. Code 2010.
    UnexpectedBackupPhrase,
    /// The vault has a version of its format other than 1. Code 2011.
    UnknownVaultVersion,
    /// The vault cannot be opened. The password is wrong or the vault is damaged, and the two cases are
    /// not told apart, as set in decision 0026. Code 2012.
    CannotOpenVault,
    /// There is not enough memory for Argon2id. Code 2013.
    OutOfMemory,
    /// A signature did not pass the verification that Core runs before it releases a signature, as
    /// required by CORE-109, so it was withheld. This marks a defect or a fault of the device. Code 2014.
    SignatureNotVerified,
    /// The session handle is not open: it was closed, or it was never returned by this instance. Code 2015.
    UnknownSession,
    /// The instance has returned every session handle up to `2^32 - 1`. Handles are not reused, so a new
    /// instance is needed for further sessions. Code 2016.
    SessionsExhausted,
    /// An error of `quansium-verify`, such as a user operation that cannot be encoded. Its code is the
    /// code of that error, between 1000 and 1999.
    Verify(quansium_verify::Error),
}

impl Error {
    /// Returns the stable numeric code of the error.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Backend => 2001,
            Self::RandomSource => 2002,
            Self::OtherWalletPhrase => 2003,
            Self::InvalidWordCount => 2004,
            Self::UnknownWord => 2005,
            Self::UnknownPhraseVersion => 2006,
            Self::MistypedPhrase => 2007,
            Self::AmbiguousPhrase => 2008,
            Self::UnexpectedRecoveryPhrase => 2009,
            Self::UnexpectedBackupPhrase => 2010,
            Self::UnknownVaultVersion => 2011,
            Self::CannotOpenVault => 2012,
            Self::OutOfMemory => 2013,
            Self::SignatureNotVerified => 2014,
            Self::UnknownSession => 2015,
            Self::SessionsExhausted => 2016,
            Self::Verify(error) => error.code(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Backend => "a cryptographic backend failed",
            Self::RandomSource => "the random source failed",
            Self::OtherWalletPhrase => "the phrase is a BIP-39 phrase of another wallet",
            Self::InvalidWordCount => "the phrase does not have 25 words",
            Self::UnknownWord => "a word of the phrase is not in the word list",
            Self::UnknownPhraseVersion => "the phrase has an unknown version",
            Self::MistypedPhrase => "the checksum of the phrase does not match, a word may be mistyped",
            Self::AmbiguousPhrase => "the phrase is valid as both a backup phrase and a recovery phrase",
            Self::UnexpectedRecoveryPhrase => "a recovery phrase was given where a backup phrase is expected",
            Self::UnexpectedBackupPhrase => "a backup phrase was given where a recovery phrase is expected",
            Self::UnknownVaultVersion => "the vault has an unknown version",
            Self::CannotOpenVault => {
                "the vault cannot be opened, the password is wrong or the vault is damaged"
            }
            Self::OutOfMemory => "there is not enough memory for Argon2id",
            Self::SignatureNotVerified => "the signature did not pass verification and was withheld",
            Self::UnknownSession => "the session is not open",
            Self::SessionsExhausted => "the instance has no session handles left",
            Self::Verify(error) => return error.fmt(f),
        };
        f.write_str(message)
    }
}

impl core::error::Error for Error {}

impl From<quansium_verify::Error> for Error {
    fn from(error: quansium_verify::Error) -> Self {
        Self::Verify(error)
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use alloc::string::ToString;

    const ALL: [Error; 17] = [
        Error::Backend,
        Error::RandomSource,
        Error::OtherWalletPhrase,
        Error::InvalidWordCount,
        Error::UnknownWord,
        Error::UnknownPhraseVersion,
        Error::MistypedPhrase,
        Error::AmbiguousPhrase,
        Error::UnexpectedRecoveryPhrase,
        Error::UnexpectedBackupPhrase,
        Error::UnknownVaultVersion,
        Error::CannotOpenVault,
        Error::OutOfMemory,
        Error::SignatureNotVerified,
        Error::UnknownSession,
        Error::SessionsExhausted,
        Error::Verify(quansium_verify::Error::FieldTooLong),
    ];

    #[test]
    fn codes_are_stable() {
        let codes: [u16; 17] = ALL.map(Error::code);
        assert_eq!(
            codes,
            [
                2001,
                2002,
                2003,
                2004,
                2005,
                2006,
                2007,
                2008,
                2009,
                2010,
                2011,
                2012,
                2013,
                2014,
                2015,
                2016,
                quansium_verify::Error::FieldTooLong.code()
            ]
        );
    }

    #[test]
    fn messages_name_the_reason() {
        assert_eq!(Error::Backend.to_string(), "a cryptographic backend failed");
        assert_eq!(
            Error::UnexpectedBackupPhrase.to_string(),
            "a backup phrase was given where a recovery phrase is expected"
        );
        assert!(ALL.iter().all(|e| !e.to_string().is_empty()));
        let inner = quansium_verify::Error::FieldTooLong;
        assert_eq!(Error::from(inner), Error::Verify(inner));
        assert_eq!(Error::Verify(inner).to_string(), inner.to_string());
    }
}
