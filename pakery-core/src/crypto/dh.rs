//! Diffie-Hellman group trait for byte-level DH operations.

use crate::error::PakeError;
use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// A Diffie-Hellman group operating on byte-serialized keys.
///
/// # Errors
///
/// The error says whose key is bad, and callers rely on it:
///
/// - [`PakeError::InvalidPoint`]: the public key is not the encoding of a group
///   element, or has the wrong length;
/// - [`PakeError::IdentityPoint`]: the public key is the identity;
/// - [`PakeError::InvalidInput`]: the secret key is not a valid one. Zero is
///   not.
pub trait DhGroup {
    /// The serialized secret key length in bytes.
    ///
    /// This is OPAQUE's `Nsk`. An `OpaqueCiphersuite` whose `NSK` disagrees
    /// with this value is rejected at compile time.
    const SK_LEN: usize;

    /// The serialized public key length in bytes.
    ///
    /// This is OPAQUE's `Npk`. An `OpaqueCiphersuite` whose `NPK` disagrees
    /// with this value is rejected at compile time.
    const PK_LEN: usize;

    /// Perform a Diffie-Hellman key exchange: `sk * pk`.
    fn diffie_hellman(sk: &[u8], pk: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError>;

    /// Derive a keypair deterministically from a seed.
    ///
    /// Returns `(secret_key, public_key)`.
    fn derive_keypair(seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError>;

    /// Generate a random keypair.
    ///
    /// Returns `(secret_key, public_key)`.
    fn generate_keypair(
        rng: &mut impl CryptoRng,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError>;

    /// Compute the public key from a private key.
    fn public_key_from_private(sk: &[u8]) -> Result<Vec<u8>, PakeError>;
}
