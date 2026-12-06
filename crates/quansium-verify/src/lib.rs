//! Formats and signature verification of Quansium.
//!
//! This crate contains the chains, encodings and formats of the Quansium specifications and verifies
//! composite and SLH-DSA signatures. It holds no secret types and uses no randomness, so a program
//! that only verifies does not contain the signing interfaces of `quansium-core`.
//!
//! The crate is in development. It provides the chains, the context of account signatures, the encoding
//! of user operations, the public keys, the expanded ML-DSA-65 key, the key commitment, the events and the
//! address of an account so far.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod account;
mod address;
pub mod chains;
mod commitment;
mod context;
mod error;
pub mod events;
mod expanded;
mod hex;
mod keys;
mod labels;
mod operation;

pub use address::Address;
pub use commitment::KeyCommitment;
pub use context::{Context, Purpose};
pub use error::Error;
pub use expanded::ExpandedKey;
pub use keys::{MlDsaPublicKey, P256PublicKey, RecoveryPublicKey};
pub use operation::UserOperation;

#[cfg(test)]
pub(crate) mod tests {
    /// The base point of P-256 from SEC 2, uncompressed.
    pub(crate) const P256_BASE_POINT: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f,
        0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce,
        0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
}
