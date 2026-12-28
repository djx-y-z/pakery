//! SPAKE2+ ciphersuite trait.

use pakery_core::crypto::{CpaceGroup, Hash, Kdf, Mac};

/// Defines a SPAKE2+ ciphersuite: group, hash, KDF, MAC, and protocol constants.
pub trait Spake2PlusCiphersuite: Sized + 'static {
    /// The prime-order group used for the protocol.
    type Group: CpaceGroup;
    /// The hash function used for transcript hashing.
    type Hash: Hash;
    /// The key derivation function.
    type Kdf: Kdf;
    /// The message authentication code.
    type Mac: Mac;

    /// Hash output length in bytes (e.g. 64 for SHA-512).
    ///
    /// It has to be [`Hash::OUTPUT_SIZE`], because K_main is the whole digest (RFC
    /// 9383 Section 3.4). A suite with any other value does not build.
    const NH: usize;
    /// Pre-computed M point (compressed).
    const M_BYTES: &'static [u8];
    /// Pre-computed N point (compressed).
    const N_BYTES: &'static [u8];
}
