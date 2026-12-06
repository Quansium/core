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
}

impl Error {
    /// Returns the stable numeric code of the error.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Backend => 2001,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Backend => "a cryptographic backend failed",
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
        assert_eq!(Error::Backend.code(), 2001);
    }

    #[test]
    fn messages_name_the_reason() {
        assert_eq!(Error::Backend.to_string(), "a cryptographic backend failed");
    }
}
