//! Common error types for PAKE protocols.

use core::fmt;

/// Errors that can occur during PAKE protocol execution.
#[derive(Debug)]
#[non_exhaustive]
pub enum PakeError {
    /// A received point could not be decoded as a valid group element.
    InvalidPoint,
    /// A computed or received point is the group identity element.
    IdentityPoint,
    /// The caller's own argument is wrong, such as a key that is zero. A bad element
    /// from the peer is [`InvalidPoint`](Self::InvalidPoint) or
    /// [`IdentityPoint`](Self::IdentityPoint).
    InvalidInput(&'static str),
    /// A protocol-level error occurred.
    ProtocolError(&'static str),
}

impl fmt::Display for PakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PakeError::InvalidPoint => write!(f, "invalid point encoding"),
            PakeError::IdentityPoint => write!(f, "identity point encountered"),
            PakeError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            PakeError::ProtocolError(msg) => write!(f, "protocol error: {msg}"),
        }
    }
}

// Not behind `std`: `core::error::Error` is stable since Rust 1.81.
impl core::error::Error for PakeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    /// The `Error` impl must not depend on the `std` feature: CI builds this
    /// test with it off.
    #[test]
    fn implements_error_without_std() {
        fn assert_error<E: core::error::Error>() {}
        assert_error::<PakeError>();
    }

    #[test]
    fn display_output_per_variant() {
        assert_eq!(
            PakeError::InvalidPoint.to_string(),
            "invalid point encoding"
        );
        assert_eq!(
            PakeError::IdentityPoint.to_string(),
            "identity point encountered"
        );
        assert_eq!(
            PakeError::InvalidInput("bad length").to_string(),
            "invalid input: bad length"
        );
        assert_eq!(
            PakeError::ProtocolError("mac mismatch").to_string(),
            "protocol error: mac mismatch"
        );
    }
}
