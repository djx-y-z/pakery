//! SHA-256 implementation of the Hash trait.

use alloc::vec::Vec;
use digest::block_api::BlockSizeUser;
use digest::typenum::Unsigned;
use pakery_core::crypto::Hash;
use sha2::Digest;

/// SHA-256 hash function.
#[derive(Clone)]
pub struct Sha256Hash {
    inner: sha2::Sha256,
}

impl Hash for Sha256Hash {
    const OUTPUT_SIZE: usize = 32;
    const BLOCK_SIZE: usize = <sha2::Sha256 as BlockSizeUser>::BlockSize::USIZE;

    fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize(self) -> Vec<u8> {
        self.inner.finalize().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_those_of_the_hash() {
        assert_eq!(Sha256Hash::digest(b"").len(), Sha256Hash::OUTPUT_SIZE);
        assert_eq!(Sha256Hash::BLOCK_SIZE, 64);
    }
}
