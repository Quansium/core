//! The source of randomness of this crate.
//!
//! It fills buffers from the source of the operating system or of the browser through `getrandom`, as
//! required by CORE-104. A failure ends the operation with an error, and no other source is tried.
//! WebAssembly builds and builds for targets without an operating system use the custom backend of
//! `getrandom`, so the application provides the function that fills the buffers.

use core::num::NonZeroU32;

use crate::Error;

/// Fills `buf` with random bytes.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::RandomSource)
}

/// A random number generator for the signing backends, which take the traits of `rand_core` 0.6
/// (`fips204`, `fips205`) and 0.10 (`p256`).
///
/// It fills buffers from `source`, which is [`fill`] outside the tests. A failure of the source is kept,
/// so the signing functions end with [`Error::RandomSource`] even where a trait cannot return an error.
pub(crate) struct Rng<F> {
    source: F,
    failed: bool,
}

impl Rng<fn(&mut [u8]) -> Result<(), Error>> {
    /// The generator over the source of the operating system or browser.
    pub(crate) fn system() -> Self {
        Self::new(fill)
    }
}

impl<F: FnMut(&mut [u8]) -> Result<(), Error>> Rng<F> {
    /// A generator over `source`.
    pub(crate) const fn new(source: F) -> Self {
        Self {
            source,
            failed: false,
        }
    }

    /// Whether the source has failed at least once.
    pub(crate) const fn failed(&self) -> bool {
        self.failed
    }

    /// Fills `buf` from the source. After a failure, `buf` holds zeros and the failure is kept.
    fn try_fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let result = (self.source)(buf);
        if result.is_err() {
            self.failed = true;
            buf.fill(0);
        }
        result
    }
}

impl<F: FnMut(&mut [u8]) -> Result<(), Error>> rand_core_06::RngCore for Rng<F> {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    /// Fills `dest`. The trait cannot return an error, so a failure is only kept.
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let _ = self.try_fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        // Codes from `CUSTOM_START` up belong to the generator, so `u32::MAX` names this failure.
        self.try_fill(dest)
            .map_err(|_| rand_core_06::Error::from(NonZeroU32::MAX))
    }
}

impl<F: FnMut(&mut [u8]) -> Result<(), Error>> rand_core_06::CryptoRng for Rng<F> {}

impl<F: FnMut(&mut [u8]) -> Result<(), Error>> rand_core::TryRng for Rng<F> {
    type Error = Error;

    fn try_next_u32(&mut self) -> Result<u32, Error> {
        let mut bytes = [0; 4];
        self.try_fill(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Error> {
        let mut bytes = [0; 8];
        self.try_fill(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Error> {
        self.try_fill(dst)
    }
}

impl<F: FnMut(&mut [u8]) -> Result<(), Error>> rand_core::TryCryptoRng for Rng<F> {}

/// A source that always fails, for tests of the error paths.
#[cfg(test)]
pub(crate) fn failing(_: &mut [u8]) -> Result<(), Error> {
    Err(Error::RandomSource)
}

/// A source that gives the bytes of `data` in order and zeros after them, for test vectors.
#[cfg(test)]
pub(crate) fn fixed(data: &[u8]) -> impl FnMut(&mut [u8]) -> Result<(), Error> + '_ {
    let mut rest = data;
    move |buf: &mut [u8]| {
        for byte in buf.iter_mut() {
            *byte = match rest.split_first() {
                Some((&first, tail)) => {
                    rest = tail;
                    first
                }
                None => 0,
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::TryRng;
    use rand_core_06::RngCore;

    #[test]
    fn fills_buffers_with_different_bytes() {
        let mut a = [0; 32];
        let mut b = [0; 32];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, [0; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn the_generator_passes_the_bytes_of_its_source() {
        let data: [u8; 16] = core::array::from_fn(|i| i as u8 + 1);
        let mut rng = Rng::new(fixed(&data));
        assert_eq!(RngCore::next_u32(&mut rng), 0x0403_0201);
        assert_eq!(TryRng::try_next_u32(&mut rng), Ok(0x0807_0605));
        assert_eq!(RngCore::next_u64(&mut rng), 0x100f_0e0d_0c0b_0a09);
        assert_eq!(TryRng::try_next_u64(&mut rng), Ok(0));
        let mut buf = [0xff; 4];
        RngCore::try_fill_bytes(&mut rng, &mut buf).unwrap();
        assert_eq!(buf, [0; 4]);
        assert!(!rng.failed());
    }

    #[test]
    fn a_failure_is_kept_and_leaves_zeros() {
        let mut rng = Rng::new(failing);
        let mut buf = [0xff; 8];
        RngCore::fill_bytes(&mut rng, &mut buf);
        assert_eq!(buf, [0; 8]);
        assert!(rng.failed());
        assert!(RngCore::try_fill_bytes(&mut rng, &mut buf).is_err());
        assert_eq!(
            TryRng::try_fill_bytes(&mut rng, &mut buf),
            Err(Error::RandomSource)
        );
        assert_eq!(TryRng::try_next_u64(&mut rng), Err(Error::RandomSource));
        assert_eq!(RngCore::next_u64(&mut rng), 0);
    }

    #[test]
    fn the_system_generator_fills_buffers() {
        let mut rng = Rng::system();
        let mut buf = [0; 32];
        TryRng::try_fill_bytes(&mut rng, &mut buf).unwrap();
        assert_ne!(buf, [0; 32]);
        assert!(!rng.failed());
    }
}
