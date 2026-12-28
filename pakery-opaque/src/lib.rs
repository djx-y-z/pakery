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
//!   messages confidential, such as TLS (3.2). A login is safe without one, but
//!   over such a channel nobody else can answer in the server's place to test
//!   guesses, or see which client logs in (9.2).
//! - **Give each client a `credential_id` of its own** (8), the same at every
//!   login.
//! - **Use a real key stretching function, and keep it.** The client runs it, and
//!   the server cannot see which one that was. It is what makes a guess expensive
//!   for whoever steals a record and the server's secrets (10.8). A record opens
//!   only with the function and the settings it was made with: after a change, the
//!   right password fails like a wrong one (8). To change them, the client logs in
//!   with the old ones once more and registers again with the new ones. The record
//!   does not say which ones it was made with, so store that with it, and tell the
//!   client before it starts a login. For an unknown client, name the current ones.
//!   So whoever is told older ones knows that this client exists.
//! - **Use the same identities at every login as at registration.** An empty one
//!   stands for the party's public key (4), so a name at registration does not
//!   match an empty identity at login, and the right password fails.
//! - **Hash the identities together with the password**, if they stay the same as
//!   long as the record does (9.1): what the client passes as its password is then
//!   the password and both identities, an empty one included, each with its length
//!   in front. Do this from the first registration on. A record made from the
//!   password alone does not open that way.
//! - **Name the application in `context`**, with its version and settings, on
//!   both sides (7). A login fails if the two differ.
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
//! - **Encrypt again what the export key protects** (10.4) when a client registers
//!   again. The client's `finish` returns that key, the same one at every login
//!   with the same record, and the server never has it. Each registration gives
//!   another one, also with the same password (4.1.2), and a login gives only the
//!   one of the record that the server has then. So save the data under the new
//!   key before the client sends the new record, and keep the old copy until the
//!   key from a login has opened the new copy.
//! - **Count a login that gets no KE3 as failed** (9.2): the client knows from
//!   KE2 whether its password was right.
//! - **Answer logins for unknown clients** with [`ServerLogin::start_fake`]
//!   (10.9), and go on as with a registered client. Its documentation has the
//!   details. A registration still shows which clients exist, because a name that
//!   is taken gets another answer. Limit the rate of those requests too.
//! - **Store the server's OPRF seed and private key**, apart from the records
//!   and better protected: with the seed and one KE2, which anyone can request,
//!   a registered client's password can be guessed offline. Bring the setup
//!   back with [`ServerSetup::restore`] when the server starts. With a new
//!   setup, no registered client can log in.
//! - **Tie what follows a login to its session key.** The login proves who took
//!   part in it, not who sends the next message. Protect that with the session key
//!   or a key derived from it.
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
