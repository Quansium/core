//! WebAssembly exports of Quansium Core.
//!
//! The crate is compiled to the module of the TypeScript package and is not published on its own, as
//! set in decision 0043. The exports take pointers and lengths into linear memory and return a status:
//! 0 on success, otherwise the code of the error, the same as in Rust.
//!
//! * [`api`] holds the operations on slices and arrays, without `unsafe`.
//! * [`ffi`] holds the exports. All `unsafe` code of Core is in this module, at the foreign function
//!   boundary, as required by CORE-106.
//!
//! Lengths of fixed size are set by the formats, and the wrapper allocates buffers of these sizes.
//! Values of variable length are passed with their length, and outputs of variable length are written
//! to a buffer of the largest size together with the number of bytes written.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod ffi;
mod stack;

/// An error of an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// An error of `quansium-core`, codes 2000 to 2999.
    Core(quansium_core::Error),
    /// An error of `quansium-verify`, codes 1000 to 1999.
    Verify(quansium_verify::Error),
    /// An argument that the wrapper checks before the call is not valid: a null pointer, a phrase that is
    /// not UTF-8 or a purpose outside the range. It marks a defect of the wrapper. Code 3001.
    InvalidArgument,
}

impl Failure {
    /// Returns the status that an export returns for the error.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Core(error) => error.code() as u32,
            Self::Verify(error) => error.code() as u32,
            Self::InvalidArgument => 3001,
        }
    }
}

impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Core(error) => error.fmt(f),
            Self::Verify(error) => error.fmt(f),
            Self::InvalidArgument => f.write_str("an argument of the call is not valid"),
        }
    }
}

impl From<quansium_core::Error> for Failure {
    fn from(error: quansium_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<quansium_verify::Error> for Failure {
    fn from(error: quansium_verify::Error) -> Self {
        Self::Verify(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quansium_core::Error as CoreError;
    use quansium_verify::Error as VerifyError;
    use std::string::ToString;

    /// Every error that an export can return.
    const ALL: [Failure; 27] = [
        Failure::Verify(VerifyError::InvalidLength),
        Failure::Verify(VerifyError::FieldTooLong),
        Failure::Verify(VerifyError::InvalidPaymasterSignatureLength),
        Failure::Verify(VerifyError::InvalidPublicKey),
        Failure::Verify(VerifyError::UnsupportedVersion),
        Failure::Verify(VerifyError::InvalidSignatureEncoding),
        Failure::Verify(VerifyError::CommitmentMismatch),
        Failure::Verify(VerifyError::KeyMismatch),
        Failure::Verify(VerifyError::InvalidSignature),
        Failure::Verify(VerifyError::UnreadableOperation),
        Failure::Core(CoreError::Backend),
        Failure::Core(CoreError::RandomSource),
        Failure::Core(CoreError::OtherWalletPhrase),
        Failure::Core(CoreError::InvalidWordCount),
        Failure::Core(CoreError::UnknownWord),
        Failure::Core(CoreError::UnknownPhraseVersion),
        Failure::Core(CoreError::MistypedPhrase),
        Failure::Core(CoreError::AmbiguousPhrase),
        Failure::Core(CoreError::UnexpectedRecoveryPhrase),
        Failure::Core(CoreError::UnexpectedBackupPhrase),
        Failure::Core(CoreError::UnknownVaultVersion),
        Failure::Core(CoreError::CannotOpenVault),
        Failure::Core(CoreError::OutOfMemory),
        Failure::Core(CoreError::SignatureNotVerified),
        Failure::Core(CoreError::UnknownSession),
        Failure::Core(CoreError::SessionsExhausted),
        Failure::InvalidArgument,
    ];

    #[test]
    fn the_typescript_messages_are_those_of_rust() {
        // Lines of the form `  1001: 'message',` in the table of the wrapper.
        let table: std::vec::Vec<(u32, &str)> = include_str!("../../../typescript/src/errors.ts")
            .lines()
            .filter_map(|line| {
                let (code, message) = line.trim().split_once(": '")?;
                Some((code.parse().ok()?, message.strip_suffix("',")?))
            })
            // Codes above 3001 belong to functions that only the wrapper has.
            .filter(|(code, _)| *code <= 3001)
            .collect();
        let expected: std::vec::Vec<(u32, std::string::String)> = ALL
            .iter()
            .map(|failure| (failure.code(), failure.to_string()))
            .collect();
        assert_eq!(table.len(), expected.len());
        for ((code, message), (expected_code, expected_message)) in table.iter().zip(&expected) {
            assert_eq!(code, expected_code);
            assert_eq!(message, expected_message);
        }
        let mut codes: std::vec::Vec<u32> = ALL.iter().map(|failure| failure.code()).collect();
        codes.dedup();
        assert_eq!(codes.len(), ALL.len());
    }

    #[test]
    fn the_typescript_chains_are_those_of_rust() {
        use quansium_verify::chains;
        let file = include_str!("../../../typescript/src/chains.ts");
        let value = |name: &str| {
            let line = file
                .lines()
                .find(|line| line.starts_with(&std::format!("export const {name} = ")))
                .unwrap();
            line.split(" = ")
                .nth(1)
                .unwrap()
                .trim_end_matches(';')
                .replace('_', "")
        };
        assert_eq!(
            value("ELYSIUM_MAINNET"),
            std::format!("{}n", chains::ELYSIUM_MAINNET)
        );
        assert_eq!(
            value("ELYSIUM_TESTNET"),
            std::format!("{}n", chains::ELYSIUM_TESTNET)
        );
        let address: std::string::String = chains::ENTRY_POINT_V0_9
            .as_bytes()
            .iter()
            .map(|b| std::format!("{b:02x}"))
            .collect();
        assert_eq!(
            value("ENTRY_POINT_V0_9").to_lowercase(),
            std::format!("'0x{address}'")
        );
    }

    #[test]
    fn statuses_are_the_codes_of_the_errors() {
        assert_eq!(Failure::from(quansium_core::Error::UnknownSession).code(), 2015);
        assert_eq!(
            Failure::from(quansium_verify::Error::InvalidSignature).code(),
            1009
        );
        // The core error that passes a verify error through keeps the code of the verify error.
        let inner = quansium_core::Error::Verify(quansium_verify::Error::FieldTooLong);
        assert_eq!(Failure::from(inner).code(), 1002);
        assert_eq!(Failure::InvalidArgument.code(), 3001);
    }
}
