//! The source of randomness of this crate.
//!
//! It fills buffers from the source of the operating system or of the browser through `getrandom`, as
//! required by CORE-104. A failure ends the operation with an error, and no other source is tried.
//! WebAssembly builds and builds for targets without an operating system use the custom backend of
//! `getrandom`, so the application provides the function that fills the buffers.

use crate::Error;

/// Fills `buf` with random bytes.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::RandomSource)
}

#[cfg(test)]
mod tests {
    use super::fill;

    #[test]
    fn fills_buffers_with_different_bytes() {
        let mut a = [0; 32];
        let mut b = [0; 32];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, [0; 32]);
        assert_ne!(a, b);
    }
}
