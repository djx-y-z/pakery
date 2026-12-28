//! Test-only mock ciphersuite for zeroize assert-tests (roadmap item 7).
//!
//! Only the associated types matter: the mock OPRF client state is a plain
//! `[u8; 32]` wrapper so tests can construct protocol states directly and
//! inspect the bytes after `.zeroize()`. Of the operations that a test calls,
//! `Kdf::expand` and `Oprf::derive_key` return their own call as text, and
//! `DhGroup::validate_public_key` accepts everything.

use crate::ciphersuite::OpaqueCiphersuite;
use alloc::string::ToString;
use alloc::vec::Vec;
use pakery_core::crypto::{DhGroup, Hash, Kdf, Ksf, Mac, Oprf, OprfClientState};
use pakery_core::PakeError;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `name(arg, arg)`.
fn call(name: &str, args: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([name.as_bytes(), b"(", &args.join(&b", "[..]), b")"].concat())
}

#[derive(Clone)]
pub(crate) struct MockHash;

impl Hash for MockHash {
    const OUTPUT_SIZE: usize = 64;
    const BLOCK_SIZE: usize = 128;

    fn new() -> Self {
        unimplemented!()
    }
    fn update(&mut self, _data: &[u8]) {
        unimplemented!()
    }
    fn finalize(self) -> Vec<u8> {
        unimplemented!()
    }
}

pub(crate) struct MockKdf;

impl Kdf for MockKdf {
    const EXTRACT_SIZE: usize = 64;

    fn extract(_salt: &[u8], _ikm: &[u8]) -> Zeroizing<Vec<u8>> {
        unimplemented!()
    }
    fn expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        Ok(call("Expand", &[prk, info, len.to_string().as_bytes()]))
    }
}

pub(crate) struct MockMac;

impl Mac for MockMac {
    const OUTPUT_SIZE: usize = 64;

    fn mac(_key: &[u8], _msg: &[u8]) -> Result<Vec<u8>, PakeError> {
        unimplemented!()
    }
}

pub(crate) struct MockDh;

impl DhGroup for MockDh {
    const SK_LEN: usize = 32;
    const PK_LEN: usize = 32;

    fn validate_public_key(_pk: &[u8]) -> Result<(), PakeError> {
        Ok(())
    }
    fn diffie_hellman(_sk: &[u8], _pk: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        unimplemented!()
    }
    fn derive_keypair(_seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        unimplemented!()
    }
    fn generate_keypair(
        _rng: &mut impl CryptoRng,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        unimplemented!()
    }
    fn public_key_from_private(_sk: &[u8]) -> Result<Vec<u8>, PakeError> {
        unimplemented!()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct MockOprfClientState {
    pub(crate) blind: [u8; 32],
}

impl OprfClientState for MockOprfClientState {
    fn finalize(
        &self,
        _password: &[u8],
        _evaluated_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        unimplemented!()
    }
}

pub(crate) struct MockOprf<const NOK: usize = 32>;

impl<const NOK: usize> Oprf for MockOprf<NOK> {
    type ClientState = MockOprfClientState;

    const KEY_LEN: usize = NOK;
    const ELEMENT_LEN: usize = 32;
    const OUTPUT_LEN: usize = 64;

    fn client_blind(
        _password: &[u8],
        _rng: &mut impl CryptoRng,
    ) -> Result<(Self::ClientState, Vec<u8>), PakeError> {
        unimplemented!()
    }
    fn server_evaluate(_oprf_key: &[u8], _blinded_bytes: &[u8]) -> Result<Vec<u8>, PakeError> {
        unimplemented!()
    }
    fn derive_key(seed: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        Ok(call("DeriveKey", &[seed, info]))
    }
}

pub(crate) struct MockKsf;

impl Ksf for MockKsf {
    fn stretch(_input: &[u8], _output_len: usize) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        unimplemented!()
    }
}

pub(crate) struct MockSuite<const NOK: usize = 32>;

impl<const NOK: usize> OpaqueCiphersuite for MockSuite<NOK> {
    type Hash = MockHash;
    type Kdf = MockKdf;
    type Mac = MockMac;
    type Dh = MockDh;
    type Oprf = MockOprf<NOK>;
    type Ksf = MockKsf;

    const NN: usize = 32;
    const NSEED: usize = 32;
    const NOE: usize = 32;
    const NOK: usize = NOK;
    const NM: usize = 64;
    const NH: usize = 64;
    const NPK: usize = 32;
    const NSK: usize = 32;
    const NX: usize = 64;
}
