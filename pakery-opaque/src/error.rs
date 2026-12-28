//! Error types for the OPAQUE protocol.

use core::fmt;

/// Errors that can occur during the OPAQUE protocol.
///
/// # Security
///
/// The variants are for a log, not for the other side.
///
/// - **A server** answers every login that fails in the same way, whether the
///   password was wrong, the client is unknown, its record is damaged or a
///   message was broken.
/// - **A client** does not show the server which error a KE2 gave it. After a wrong
///   password it is [`EnvelopeRecoveryError`]. [`ServerAuthenticationError`], or
///   [`DeserializationError`] for the server's key share, comes only once the
///   password has opened the envelope. So the difference would tell an attacker
///   who plays the server whether a guess was right.
///
/// [`DeserializationError`]: OpaqueError::DeserializationError
/// [`ServerAuthenticationError`]: OpaqueError::ServerAuthenticationError
/// [`EnvelopeRecoveryError`]: OpaqueError::EnvelopeRecoveryError
#[derive(Debug)]
#[non_exhaustive]
pub enum OpaqueError {
    /// The server's MAC did not verify during login. Only a client returns this.
    ServerAuthenticationError,
    /// The client's MAC did not verify during login.
    ClientAuthenticationError,
    /// The envelope could not be recovered. Most often the password is wrong. It can
    /// also be that something differs from the registration (an identity, the key
    /// stretching function, the `credential_id`, the server's setup), or that the
    /// server has no record of this client. Only a client returns this.
    EnvelopeRecoveryError,
    /// A message has the wrong length, or holds something that is not a valid
    /// group element or public key.
    DeserializationError,
    /// An internal error occurred.
    InternalError(&'static str),
    /// This party's own input is wrong: a damaged record or key that it stored, or a
    /// password, an identity or `context` that is too long. The peer can cause it only
    /// where the application takes an identity or `context` from a message and does
    /// not limit its length, or stored a client's public key unchecked, as versions
    /// before 0.7 did.
    InvalidInput(&'static str),
}

impl fmt::Display for OpaqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServerAuthenticationError => write!(f, "server authentication failed"),
            Self::ClientAuthenticationError => write!(f, "client authentication failed"),
            Self::EnvelopeRecoveryError => write!(f, "envelope recovery failed"),
            Self::DeserializationError => write!(f, "deserialization error"),
            Self::InternalError(msg) => write!(f, "internal error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

// Not behind `std`: `core::error::Error` is stable since Rust 1.81.
impl core::error::Error for OpaqueError {}

impl From<pakery_core::PakeError> for OpaqueError {
    fn from(e: pakery_core::PakeError) -> Self {
        match e {
            pakery_core::PakeError::InvalidInput(msg) => OpaqueError::InvalidInput(msg),
            // The traits promise these two only for an element that the peer
            // sent.
            pakery_core::PakeError::InvalidPoint | pakery_core::PakeError::IdentityPoint => {
                OpaqueError::DeserializationError
            }
            pakery_core::PakeError::ProtocolError(msg) => OpaqueError::InternalError(msg),
            // A variant that a later pakery-core has.
            _ => OpaqueError::InternalError("unknown error"),
        }
    }
}

impl From<OpaqueError> for pakery_core::PakeError {
    fn from(e: OpaqueError) -> Self {
        match e {
            OpaqueError::InvalidInput(msg) => pakery_core::PakeError::InvalidInput(msg),
            _ => pakery_core::PakeError::ProtocolError("OPAQUE error"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use pakery_core::PakeError;

    /// The `Error` impl must not depend on the `std` feature: CI builds this
    /// test with it off.
    #[test]
    fn implements_error_without_std() {
        fn assert_error<E: core::error::Error>() {}
        assert_error::<OpaqueError>();
    }

    #[test]
    fn display_output_per_variant() {
        assert_eq!(
            OpaqueError::ServerAuthenticationError.to_string(),
            "server authentication failed"
        );
        assert_eq!(
            OpaqueError::ClientAuthenticationError.to_string(),
            "client authentication failed"
        );
        assert_eq!(
            OpaqueError::EnvelopeRecoveryError.to_string(),
            "envelope recovery failed"
        );
        assert_eq!(
            OpaqueError::DeserializationError.to_string(),
            "deserialization error"
        );
        assert_eq!(
            OpaqueError::InternalError("oprf").to_string(),
            "internal error: oprf"
        );
        assert_eq!(
            OpaqueError::InvalidInput("length").to_string(),
            "invalid input: length"
        );
    }

    #[test]
    fn from_pake_error_maps_every_variant() {
        assert!(matches!(
            OpaqueError::from(PakeError::InvalidInput("x")),
            OpaqueError::InvalidInput("x")
        ));
        assert!(matches!(
            OpaqueError::from(PakeError::InvalidPoint),
            OpaqueError::DeserializationError
        ));
        assert!(matches!(
            OpaqueError::from(PakeError::IdentityPoint),
            OpaqueError::DeserializationError
        ));
        assert!(matches!(
            OpaqueError::from(PakeError::ProtocolError("x")),
            OpaqueError::InternalError("x")
        ));
    }

    #[test]
    fn into_pake_error_maps_every_variant() {
        assert!(matches!(
            PakeError::from(OpaqueError::InvalidInput("x")),
            PakeError::InvalidInput("x")
        ));
        for e in [
            OpaqueError::ServerAuthenticationError,
            OpaqueError::ClientAuthenticationError,
            OpaqueError::EnvelopeRecoveryError,
            OpaqueError::DeserializationError,
            OpaqueError::InternalError("x"),
        ] {
            assert!(matches!(
                PakeError::from(e),
                PakeError::ProtocolError("OPAQUE error")
            ));
        }
    }
}
