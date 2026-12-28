//! Server long-term setup for OPAQUE.

use alloc::vec;
use alloc::vec::Vec;

use crate::ciphersuite::OpaqueCiphersuite;
use crate::record::ClientRecord;
use pakery_core::crypto::DhGroup;
#[cfg(feature = "test-utils")]
use pakery_core::crypto::Hash;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Server's long-term configuration: OPRF seed and authentication keypair.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ServerSetup<C: OpaqueCiphersuite> {
    oprf_seed: Vec<u8>,
    server_private_key: Vec<u8>,
    server_public_key: Vec<u8>,
    // What `ServerLogin::start_fake` answers with. Created once, as RFC 9807
    // Section 6.3.2.2 recommends: creating one per login costs a scalar
    // multiplication that a login for a registered client does not do.
    fake_record: ClientRecord<C>,
    #[zeroize(skip)]
    _marker: core::marker::PhantomData<C>,
}

// Not derived: a derive would ask for `C: Clone`.
impl<C: OpaqueCiphersuite> Clone for ServerSetup<C> {
    fn clone(&self) -> Self {
        Self {
            oprf_seed: self.oprf_seed.clone(),
            server_private_key: self.server_private_key.clone(),
            server_public_key: self.server_public_key.clone(),
            fake_record: self.fake_record.clone(),
            _marker: core::marker::PhantomData,
        }
    }
}

impl<C: OpaqueCiphersuite> ServerSetup<C> {
    /// Create a new server setup with random seed and keypair.
    pub fn new(rng: &mut impl CryptoRng) -> Result<Self, crate::OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        // oprf_seed must be Nh bytes per the spec (not Nseed).
        //
        // Zeroizing while it is a local: `generate_keypair` below is fallible,
        // and on that `?` this buffer — already filled with the server's
        // long-term secret — would otherwise drop unwiped. The struct's own
        // `ZeroizeOnDrop` only starts covering it once it is a field.
        let mut oprf_seed = Zeroizing::new(vec![0u8; C::NH]);
        rng.fill_bytes(oprf_seed.as_mut_slice());
        // ctgrind: the OPRF seed is the server's long-term secret.
        pakery_core::ct::mark_secret(&oprf_seed);

        let (server_private_key, server_public_key) = C::Dh::generate_keypair(rng)?;
        Self::with_fake_record(oprf_seed, server_private_key, server_public_key, rng)
    }

    /// Restore a setup from the two secrets a server stored:
    /// [`oprf_seed`](Self::oprf_seed) and [`private_key`](Self::private_key).
    ///
    /// Both have to be kept for as long as the registration records are in use:
    /// with another OPRF seed or another keypair, no registered client can log
    /// in. Keep them apart from the records, and better protected. Whoever has
    /// the seed can test password guesses offline against any registered
    /// client, without its record: the KE2 that the server sends to anyone who
    /// asks is enough.
    ///
    /// The public key is computed from the private key, so the two cannot
    /// disagree. If it is known, compare it with
    /// [`public_key`](Self::public_key): on P-256 both secrets have 32 bytes,
    /// and swapped ones can give a setup too, with another keypair. The record
    /// behind
    /// [`ServerLogin::start_fake`](crate::ServerLogin::start_fake) is drawn
    /// anew; it never reaches a client, so nothing needs to be stored for it.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](crate::OpaqueError::InvalidInput) if either value has
    /// the wrong length, or if the private key is not one that the group
    /// accepts.
    pub fn restore(
        oprf_seed: &[u8],
        server_private_key: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, crate::OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        if oprf_seed.len() != C::NH {
            return Err(crate::OpaqueError::InvalidInput(
                "OPRF seed has the wrong length",
            ));
        }
        if server_private_key.len() != C::NSK {
            return Err(crate::OpaqueError::InvalidInput(
                "server private key has the wrong length",
            ));
        }
        // ctgrind: the server's long-term secrets.
        pakery_core::ct::mark_secret(oprf_seed);
        pakery_core::ct::mark_secret(server_private_key);
        let server_public_key = C::Dh::public_key_from_private(server_private_key)?;
        Self::with_fake_record(
            Zeroizing::new(oprf_seed.to_vec()),
            Zeroizing::new(server_private_key.to_vec()),
            server_public_key,
            rng,
        )
    }

    fn with_fake_record(
        mut oprf_seed: Zeroizing<Vec<u8>>,
        mut server_private_key: Zeroizing<Vec<u8>>,
        server_public_key: Vec<u8>,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, crate::OpaqueError> {
        let fake_record = ClientRecord::fake(rng)?;
        Ok(Self {
            oprf_seed: core::mem::take(&mut *oprf_seed),
            server_private_key: core::mem::take(&mut *server_private_key),
            server_public_key,
            fake_record,
            _marker: core::marker::PhantomData,
        })
    }

    /// Create a server setup with pre-determined values (for testing).
    ///
    /// # Security
    ///
    /// Allows construction with arbitrary (potentially weak) keys.
    /// This method is gated behind the `test-utils` feature.
    #[cfg(feature = "test-utils")]
    pub fn new_with_key(
        oprf_seed: Vec<u8>,
        server_private_key: Vec<u8>,
        server_public_key: Vec<u8>,
    ) -> Self {
        crate::ciphersuite::assert_lengths::<C>();
        // There is no RNG here, and any valid public key can stand in for the
        // fake client's, so this takes the one at hand.
        let fake_record = ClientRecord::with_zero_envelope(
            server_public_key.clone(),
            C::Hash::digest(&oprf_seed),
        );
        Self {
            oprf_seed,
            server_private_key,
            server_public_key,
            fake_record,
            _marker: core::marker::PhantomData,
        }
    }

    /// The OPRF seed.
    pub fn oprf_seed(&self) -> &[u8] {
        &self.oprf_seed
    }

    /// The server's private key.
    pub fn private_key(&self) -> &[u8] {
        &self.server_private_key
    }

    /// The server's public key.
    pub fn public_key(&self) -> &[u8] {
        &self.server_public_key
    }

    /// The record of a client that does not exist.
    pub(crate) fn fake_record(&self) -> &ClientRecord<C> {
        &self.fake_record
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::MockSuite;

    fn setup() -> ServerSetup<MockSuite> {
        ServerSetup {
            oprf_seed: vec![0xAA; 64],
            server_private_key: vec![0xBB; 32],
            server_public_key: vec![0xCC; 32],
            fake_record: ClientRecord::with_zero_envelope(vec![0xDD; 32], vec![0xEE; 64]),
            _marker: core::marker::PhantomData,
        }
    }

    /// A setup can be cloned although its suite, like every one in
    /// `pakery-crypto`, cannot, and the clone answers as the original does: also
    /// for a client that does not exist, which takes the same fake record.
    #[test]
    fn a_clone_holds_the_same_secrets() {
        let (setup, clone) = (setup(), setup().clone());
        assert_eq!(clone.oprf_seed, setup.oprf_seed);
        assert_eq!(clone.server_private_key, setup.server_private_key);
        assert_eq!(clone.server_public_key, setup.server_public_key);
        assert_eq!(clone.fake_record.serialize(), setup.fake_record.serialize());
    }

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    /// The public key is not secret, but it is not skipped either — the
    /// derive clears it along with the rest.
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut setup = setup();
        setup.zeroize();
        assert!(setup.oprf_seed.is_empty());
        assert!(setup.server_private_key.is_empty());
        assert!(setup.server_public_key.is_empty());
        assert!(setup.fake_record.message.masking_key.is_empty());
    }
}
