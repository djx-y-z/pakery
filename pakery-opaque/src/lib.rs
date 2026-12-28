//! OPAQUE augmented PAKE protocol (RFC 9807).
//!
//! OPAQUE allows a client to authenticate to a server using a password
//! without the server ever learning the password. The server stores only
//! a registration record derived from the password.
//!
//! # What is left to the application
//!
//! The section numbers are those of RFC 9807.
//!
//! - **Register over a channel** that authenticates the server and keeps the
//!   messages confidential, such as TLS (3.2). A login does not need one.
//! - **Give each client a `credential_id` of its own** (8), the same at every
//!   login.
//! - **Give [`ClientRecord::restore`] only what the server stored.** It does not
//!   validate the client's public key (5, 10.7).
//!   [`ServerRegistration::finish`] does that, once, when the client sends its
//!   record.
//! - **Treat a registration request for an existing client as a password
//!   guess.** [`ServerRegistration::start`] evaluates the same OPRF as a login.
//!   Whoever has one KE2 for that client can test a password offline with each
//!   answer, and a count of failed logins does not see it. Let only the client
//!   itself register again, once it is logged in, and limit the rate of
//!   requests.
//! - **Count a login that gets no KE3 as failed** (9.2): the client knows from
//!   KE2 whether its password was right.
//! - **Answer logins for unknown clients** with [`ServerLogin::start_fake`]
//!   (10.9), and go on as with a registered client. Its documentation has the
//!   details.
//! - **Store the server's OPRF seed and private key**, apart from the records
//!   and better protected: with the seed and one KE2, which anyone can request,
//!   a registered client's password can be guessed offline. Bring the setup
//!   back with [`ServerSetup::restore`] when the server starts. With a new
//!   setup, no registered client can log in.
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
#![warn(missing_docs, clippy::all)]

extern crate alloc;

pub mod ciphersuite;
pub mod envelope;
pub mod error;
pub mod key_derivation;
pub mod login;
pub mod messages;
pub mod oprf;
pub mod record;
pub mod registration;
pub mod server_setup;
#[cfg(all(test, feature = "std"))]
mod source_scan;
#[cfg(test)]
pub(crate) mod test_mocks;

pub use ciphersuite::OpaqueCiphersuite;
pub use error::OpaqueError;
pub use login::{ClientLogin, ClientLoginState, ServerLogin, ServerLoginState};
pub use messages::{
    CredentialResponse, Envelope, RegistrationRecord, RegistrationRequest, RegistrationResponse,
    KE1, KE2, KE3,
};
pub use record::ClientRecord;
pub use registration::{ClientRegistration, ClientRegistrationState, ServerRegistration};
pub use server_setup::ServerSetup;
