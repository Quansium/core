//! Key derivation, phrases, vault, sessions and signing of Quansium.
//!
//! This crate handles the master secret, the recovery secret and the private keys of an account. It
//! builds on `quansium-verify` for the formats of the specifications and for verification.
//!
//! The crate is in development and has no public interface yet.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;
