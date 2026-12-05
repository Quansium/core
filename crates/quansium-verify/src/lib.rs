//! Formats and signature verification of Quansium.
//!
//! This crate contains the chains, encodings and formats of the Quansium specifications and verifies
//! composite and SLH-DSA signatures. It holds no secret types and uses no randomness, so a program
//! that only verifies does not contain the signing interfaces of `quansium-core`.
//!
//! The crate is in development and has no public interface yet.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;
