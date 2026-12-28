//! SPAKE2+ augmented PAKE protocol implementation.
//!
//! Implements the SPAKE2+ protocol per RFC 9383 with pluggable ciphersuites.
//! Unlike balanced SPAKE2, the server (Verifier) stores only a verifier
//! `(w0, L)` derived from the password — not the password itself.
//!
//! # What is left to the application
//!
//! The section numbers are those of RFC 9383.
//!
//! - **Derive `w0` and `w1` with a password hash** such as Argon2id, over the
//!   password and both identities (3.2), as the example in the README does.
//!   Whoever steals the record `(w0, L)` can guess passwords offline, and this
//!   hash is what makes a guess expensive.
//! - **Store only `w0` and `L`** on the server. Whoever steals `w1` as well, or the
//!   hash that both scalars come from, can log in as the client. Write `w0` with
//!   [`scalar_to_bytes`], and read it back with [`scalar_from_bytes`].
//! - **Register over a channel** that authenticates the server and keeps `w0` and
//!   `L` confidential, such as TLS. Whoever reads them can guess the password
//!   offline, and can play the server to this client.
//! - **Check what a client registers** (6), if it computes `w0` and `L` itself.
//!   [`scalar_from_bytes`] refuses a bad `w0`. `L` has to decode with
//!   [`from_bytes`], and must not be the identity. Without the check a bad one is
//!   noticed only at a login, and looks like damage to what the server stored.
//! - **Count every run as a guess.** One run tests one password, and the server's
//!   MAC tells the client whether it was right. Count a run that ends without a
//!   valid `confirmP` as failed, and limit how many there can be.
//! - **Answer unknown clients like known ones**, if it has to stay secret which
//!   clients exist. The RFC says nothing about them. Run [`Verifier::start`] on a
//!   record made once from random scalars, with the name that was asked for: that
//!   client then fails as with a wrong password. Do the same for a client whose
//!   stored `w0` or `L` turns out to be damaged. Looking up a client that does not
//!   exist has to take as long as looking up one that does. A registration still
//!   shows which names are taken, so limit the rate of those requests.
//! - **Name both parties.** An empty identity is only for applications where it
//!   is implicit; otherwise the two sides may disagree over who is
//!   authenticated (3.3).
//! - **Clear the stack**, if copies of a secret there matter to you. The compiler
//!   can leave some in the part that a finished call has used, and
//!   [`zeroize_stack`](https://docs.rs/zeroize/latest/zeroize/fn.zeroize_stack.html)
//!   wipes that part.
//!
//! [`scalar_to_bytes`]: pakery_core::crypto::CpaceGroup::scalar_to_bytes
//! [`scalar_from_bytes`]: pakery_core::crypto::CpaceGroup::scalar_from_bytes
//! [`from_bytes`]: pakery_core::crypto::CpaceGroup::from_bytes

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
pub mod prover;
pub mod registration;
#[cfg(test)]
pub(crate) mod test_mocks;
pub mod transcript;
pub mod verifier;

pub use ciphersuite::Spake2PlusCiphersuite;
pub use error::Spake2PlusError;
pub use prover::{Prover, ProverOutput, ProverState};
pub use registration::compute_verifier;
pub use transcript::Spake2PlusOutput;
pub use verifier::{Verifier, VerifierState};
