//! SPAKE2 ciphersuite trait.

use pakery_core::crypto::{CpaceGroup, Hash, Kdf, Mac};

/// Defines a SPAKE2 ciphersuite: group, hash, KDF, MAC, and protocol constants.
pub trait Spake2Ciphersuite: Sized + 'static {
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
    /// It has to be [`Hash::OUTPUT_SIZE`], because the session key is half of the
    /// digest (RFC 9382 Section 4), and at least 32 (Section 3.2). A suite with
    /// any other value does not build.
    const NH: usize;
    /// Pre-computed M point (compressed).
    ///
    /// The protocol is secure only if nobody knows the discrete logarithm of M or
    /// of N (RFC 9382 Section 7). Take the points that the RFC lists for the group
    /// (Section 6), or derive them by hashing to the curve (Section 3.2).
    const M_BYTES: &'static [u8];
    /// Pre-computed N point (compressed). What [`M_BYTES`](Self::M_BYTES) says goes
    /// for N as well.
    const N_BYTES: &'static [u8];
}
