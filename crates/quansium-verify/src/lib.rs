//! Formats and signature verification of Quansium.
//!
//! This crate contains the chains, encodings and formats of the Quansium specifications and verifies
//! composite and SLH-DSA signatures. It holds no secret types and uses no randomness, so a program
//! that only verifies does not contain the signing interfaces of `quansium-core`.
//!
//! The crate is in development. It provides the chains, the context of account signatures and the
//! encoding of user operations so far.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod address;
pub mod chains;
mod context;
mod error;
mod hex;
mod labels;
mod operation;

pub use address::Address;
pub use context::{Context, Purpose};
pub use error::Error;
pub use operation::UserOperation;
