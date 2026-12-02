//! Evaluation of cryptographic libraries for Quansium Core.
//!
//! Each candidate library is wrapped in an adapter with a common interface per
//! algorithm, so that test vectors and differential tests run unchanged against
//! every candidate. Adapters reject inputs of the wrong length before calling a
//! library, because the libraries take fixed-size arrays.

#[cfg(any(feature = "ecdsa", feature = "symmetric"))]
pub mod classic;
pub mod mldsa;
pub mod mlkem;
pub mod slhdsa;
#[cfg(feature = "vectors")]
pub mod timing;
#[cfg(feature = "vectors")]
pub mod vectors;

/// Random number generator that returns a fixed byte string, used to pass the
/// randomness of a test vector to libraries that only accept a generator.
#[cfg(any(feature = "fips204", feature = "fips205"))]
pub struct FixedRng {
    data: Vec<u8>,
    position: usize,
}

#[cfg(any(feature = "fips204", feature = "fips205"))]
impl FixedRng {
    pub fn new(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
            position: 0,
        }
    }

    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.data[self.position % self.data.len()];
            self.position += 1;
        }
    }
}

#[cfg(any(feature = "fips204", feature = "fips205"))]
macro_rules! fixed_rng_for {
    ($krate:ident) => {
        impl $krate::RngCore for FixedRng {
            fn next_u32(&mut self) -> u32 {
                let mut out = [0u8; 4];
                self.fill(&mut out);
                u32::from_le_bytes(out)
            }

            fn next_u64(&mut self) -> u64 {
                let mut out = [0u8; 8];
                self.fill(&mut out);
                u64::from_le_bytes(out)
            }

            fn fill_bytes(&mut self, out: &mut [u8]) {
                self.fill(out);
            }

            fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), $krate::RngError> {
                self.fill(out);
                Ok(())
            }
        }

        impl $krate::CryptoRng for FixedRng {}
    };
}

// fips204 and fips205 use the same version of rand_core, so one implementation serves both.
#[cfg(feature = "fips204")]
pub(crate) mod rng {
    pub use fips204::{CryptoRng, RngCore, RngError};
}
#[cfg(all(feature = "fips205", not(feature = "fips204")))]
pub(crate) mod rng {
    pub use fips205::{CryptoRng, RngCore, RngError};
}

#[cfg(any(feature = "fips204", feature = "fips205"))]
fixed_rng_for!(rng);

/// Converts a slice into an array, or returns `None` if the length differs.
pub fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}
