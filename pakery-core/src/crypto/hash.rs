//! Hash function trait.

use alloc::vec::Vec;

/// A cryptographic hash function.
pub trait Hash: Sized + Clone {
    /// Output size in bytes (e.g. 32 for SHA-256, 64 for SHA-512).
    const OUTPUT_SIZE: usize;

    /// Input block size in bytes (e.g. 64 for SHA-256, 128 for SHA-512). For a
    /// sponge it is the rate, 136 for SHAKE-256. CPace pads the password to it;
    /// the other protocols do not use it.
    const BLOCK_SIZE: usize;

    /// Create a new hasher.
    fn new() -> Self;

    /// Feed data into the hasher.
    fn update(&mut self, data: &[u8]);

    /// Finalize and return the hash digest.
    fn finalize(self) -> Vec<u8>;

    /// One-shot: hash data and return the digest.
    fn digest(data: &[u8]) -> Vec<u8> {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}
