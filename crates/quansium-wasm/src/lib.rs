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
