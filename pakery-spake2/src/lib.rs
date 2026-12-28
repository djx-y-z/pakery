//! SPAKE2 balanced PAKE protocol implementation.
//!
//! Implements the SPAKE2 protocol per RFC 9382 with pluggable ciphersuites.
//!
//! # What is left to the application
//!
//! The section numbers are those of RFC 9382.
//!
//! - **Send your confirmation MAC, and wait for the peer's.** `finish` also
//!   succeeds when the passwords differ. The protocol is not complete before the
//!   peer's MAC is verified (3.1), so only [`Spake2Unconfirmed::confirm`] gives
//!   out the session key. If it fails, start a new run.
//! - **Derive `w` from the password with a memory-hard hash** (3.2), as the
//!   example in the README does.
//! - **Give the parties different roles.** One is [`PartyA`], the other
//!   [`PartyB`] (3.1). The variant for parties that cannot agree on roles
//!   (Section 5) is not implemented.
//! - **Name both parties.** An empty identity is only for applications where it
//!   is implicit; otherwise the two sides may disagree over who is
//!   authenticated (3.3).
//! - **Clear the stack**, if copies of a secret there matter to you. The compiler
//!   can leave some in the part that a finished call has used, and
//!   [`zeroize_stack`](https://docs.rs/zeroize/latest/zeroize/fn.zeroize_stack.html)
//!   wipes that part.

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
pub use transcript::Spake2Unconfirmed;
