//! SPAKE2 balanced PAKE protocol implementation.
//!
//! Implements the SPAKE2 protocol per RFC 9382 with pluggable ciphersuites.
//!
//! # What is left to the application
//!
//! The section numbers are those of RFC 9382.
//!
//! - **Check the peer's confirmation MAC before using the session key.**
//!   `finish` also succeeds when the passwords differ. Only
//!   [`Spake2Output::verify_peer_confirmation`] tells, and the protocol is not
//!   complete until it succeeds (3.1). A different AAD does not even change the
//!   session key: it shows in that check and nowhere else (4).
//! - **Derive `w` from the password with a memory-hard hash** (3.2), as the
//!   example in the README does.
//! - **Give the parties different roles.** One is [`PartyA`], the other
//!   [`PartyB`] (3.1). The variant for parties that cannot agree on roles
//!   (Section 5) is not implemented.
//! - **Name both parties.** An empty identity is only for applications where it
//!   is implicit; otherwise the two sides may disagree over who is
//!   authenticated (3.3).

#![cfg_attr(not(feature = "std"), no_std)]
// docs.rs passes `--cfg docsrs` (see `[package.metadata.docs.rs]`), which
// turns this on and makes rustdoc label every `#[cfg(feature = ...)]` item
// with the feature that gates it. Inert everywhere else, so stable builds
// never see a `feature(...)` attribute.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod ciphersuite;
pub mod encoding;
pub mod error;
pub mod party_a;
pub mod party_b;
#[cfg(test)]
pub(crate) mod test_mocks;
pub mod transcript;

pub use ciphersuite::Spake2Ciphersuite;
pub use error::Spake2Error;
pub use party_a::{PartyA, PartyAState};
pub use party_b::{PartyB, PartyBState};
pub use transcript::Spake2Output;
