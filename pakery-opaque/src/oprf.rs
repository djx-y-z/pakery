//! OPRF operations for OPAQUE, delegating to the ciphersuite's Oprf trait.

use alloc::vec::Vec;

use crate::ciphersuite::OpaqueCiphersuite;
use crate::OpaqueError;
use pakery_core::crypto::{Kdf, Oprf as OprfTrait, OprfClientState as OprfClientStateTrait};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// State held by the client between blind and finalize.
///
/// The inner OPRF blinding scalar is zeroed on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OprfClientState<C: OpaqueCiphersuite> {
    pub(crate) state: <C::Oprf as OprfTrait>::ClientState,
}

/// Blind a password for the OPRF protocol.
///
/// Returns the client state (to keep) and the serialized blinded element (to send).
pub fn oprf_client_blind<C: OpaqueCiphersuite>(
    password: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(OprfClientState<C>, Vec<u8>), OpaqueError> {
    crate::ciphersuite::assert_lengths::<C>();
    let (state, blinded_bytes) = C::Oprf::client_blind(password, rng)?;
    Ok((OprfClientState { state }, blinded_bytes))
}

/// Finalize the OPRF output on the client side.
pub fn oprf_client_finalize<C: OpaqueCiphersuite>(
    state: &OprfClientState<C>,
    password: &[u8],
    evaluated_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OpaqueError> {
    crate::ciphersuite::assert_lengths::<C>();
    let output = state.state.finalize(password, evaluated_bytes)?;
    // ctgrind: the OPRF output is secret — it seeds the randomized password
    // and everything derived from it.
    pakery_core::ct::mark_secret(&output);
    Ok(output)
}

/// Server-side OPRF evaluation: evaluate the blinded element with the given key.
pub fn oprf_server_evaluate<C: OpaqueCiphersuite>(
    oprf_key: &[u8],
    blinded_bytes: &[u8],
) -> Result<Vec<u8>, OpaqueError> {
    crate::ciphersuite::assert_lengths::<C>();
    Ok(C::Oprf::server_evaluate(oprf_key, blinded_bytes)?)
}

/// Derive an OPRF key from the server's oprf_seed and a credential identifier.
///
/// ```text
/// seed = Expand(oprf_seed, concat(credential_id, "OprfKey"), Nok)
/// (oprf_key, _) = OPRF.DeriveKeyPair(seed, "OPAQUE-DeriveKeyPair")
/// ```
///
/// See RFC 9807 Sections 5.2.2 and 6.3.2.2.
pub fn derive_oprf_key<C: OpaqueCiphersuite>(
    oprf_seed: &[u8],
    credential_id: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OpaqueError> {
    crate::ciphersuite::assert_lengths::<C>();
    let mut info = Vec::with_capacity(credential_id.len() + 7);
    info.extend_from_slice(credential_id);
    info.extend_from_slice(b"OprfKey");

    // oprf_seed is used directly as the PRK for KDF-Expand
    let seed = C::Kdf::expand(oprf_seed, &info, C::NOK)?;

    // Use OPRF DeriveKeyPair to get the actual scalar key
    Ok(C::Oprf::derive_key(&seed, b"OPAQUE-DeriveKeyPair")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::{MockOprfClientState, MockSuite};

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut state = OprfClientState::<MockSuite> {
            state: MockOprfClientState { blind: [0xAA; 32] },
        };
        state.zeroize();
        assert_eq!(state.state.blind, [0u8; 32]);
    }

    /// In a suite whose `Nok` is not `Nseed`: all suites of pakery-crypto have 32
    /// for both, so they cannot tell the two apart.
    #[test]
    fn the_seed_of_the_oprf_key_has_nok_bytes() {
        let key = derive_oprf_key::<MockSuite<48>>(b"seed", b"alice").unwrap();
        assert_eq!(
            *key,
            b"DeriveKey(Expand(seed, aliceOprfKey, 48), OPAQUE-DeriveKeyPair)"
        );
    }
}
