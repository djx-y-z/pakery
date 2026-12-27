//! Diffie-Hellman group trait for byte-level DH operations.

use crate::error::PakeError;
use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// A Diffie-Hellman group operating on byte-serialized keys.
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
    ///
    /// A zero private key is an error: its public key would be the identity,
    /// which [`diffie_hellman`](Self::diffie_hellman) never accepts.
    fn public_key_from_private(sk: &[u8]) -> Result<Vec<u8>, PakeError>;
}
