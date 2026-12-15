//! Key derivation, phrases, vault, sessions and signing of Quansium.
//!
//! This crate handles the master secret, the recovery secret and the private keys of an account. It
//! builds on `quansium-verify` for the formats of the specifications and for verification.
//!
//! The crate is experimental and not audited. It provides the secret types, the derivation of the public
//! keys of account keys and of the recovery key, the backup phrase and the recovery phrase, the vault,
//! the sessions, and the signing of user operations, messages and recovery requests.
//!
//! Secret types and the backends erase their memory when they are dropped. Copies that the compiler made on
//! the stack, for example when a secret is returned, can remain in native programs. The WebAssembly module
//! of the TypeScript package erases the stack after every operation with a secret.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

/// Compiles the example of the README as a test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(any(test, feature = "std"))]
extern crate std;

mod backend;
mod derivation;
mod error;
mod labels;
mod phrase;
mod random;
mod secret;
mod sessions;
mod signing;
#[cfg(test)]
mod timing;
mod vault;
#[cfg(test)]
mod vectors;
mod wordlist;

pub use derivation::{AccountKeyId, AccountPublicKey};
pub use error::Error;
pub use phrase::Phrase;
pub use secret::{MasterSecret, RecoverySecret};
pub use sessions::Sessions;
pub use signing::sign_recovery_request;
pub use vault::VAULT_LEN;

#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec::Vec;

    /// Decodes hex from a test vector file, where `-` stands for an empty value.
    pub(crate) fn hex(text: &str) -> Vec<u8> {
        if text == "-" {
            return Vec::new();
        }
        assert_eq!(text.len() % 2, 0);
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The base point of P-256 from SEC 2, uncompressed.
    pub(crate) const P256_BASE_POINT: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f,
        0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce,
        0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
}
