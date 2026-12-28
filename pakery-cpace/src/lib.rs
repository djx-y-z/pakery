//! CPace balanced PAKE protocol implementation.
//!
//! Implements the CPace protocol per draft-irtf-cfrg-cpace-21 with
//! pluggable ciphersuites.
//!
//! # What is left to the application
//!
//! The section numbers are the draft's.
//!
//! - **A result is not a login.** [`CpaceResponder::respond`] and
//!   [`InitiatorState::finish`] also succeed when the passwords differ. The two
//!   sides then hold different keys, and neither is told. Before a party trusts
//!   its peer, the peer has to show that it has the key: in a key confirmation
//!   round (10.4), or in the protocol that uses the key. The session identifier in
//!   [`CpaceOutput`] shows nothing: both sides get the same one with different
//!   passwords too (10.6).
//! - **Count every run as a guess.** One run tests one password (2), and whoever
//!   is guessing can stop before the other side notices. Count a run that ends
//!   without the peer's confirmation as failed, and limit how many there can be.
//! - **Derive keys from the ISK** with a KDF rather than using it directly (4,
//!   10.3).
//! - **Put the identities in** if it matters who the peer is. Where several
//!   parties share a password, or one runs several sessions at once, an attacker
//!   who relays messages can connect a party to one it did not mean, or to
//!   itself (10.1.2). Either `ci` holds both identities, the initiator's first
//!   and each with its length in front, so that no other pair gives the same
//!   bytes, or the associated data of each party holds its own, and the receiver
//!   checks it (10.1.1). Without roles, only the second is possible.
//! - **Use a new `sid`** for every session (10.9).
//! - **[`CpaceMode::Symmetric`]** is for parties without roles: both run
//!   [`CpaceInitiator`] and finish with the other's share. It needs associated
//!   data that is unique in every session, such as random bytes from each side;
//!   without that, use [`CpaceMode::InitiatorResponder`] (10.1.1). A party that
//!   has several sessions open at once also has to check the associated data it
//!   receives: that it names the peer, or that none of those sessions sent it.
//!   Otherwise an attacker can connect two of them to each other (10.1.2).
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
pub mod error;
pub mod generator;
pub mod initiator;
pub mod responder;
pub mod transcript;

pub use ciphersuite::CpaceCiphersuite;
pub use error::CpaceError;
pub use initiator::{CpaceInitiator, CpaceOutput, InitiatorState};
pub use responder::CpaceResponder;
pub use transcript::CpaceMode;
