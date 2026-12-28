//! Registration protocol for OPAQUE (RFC 9807 Section 5).

use alloc::vec;
use alloc::vec::Vec;

use crate::ciphersuite::OpaqueCiphersuite;
use crate::envelope;
use crate::key_derivation::derive_randomized_password;
use crate::messages::{RegistrationRecord, RegistrationRequest, RegistrationResponse};
use crate::oprf::{self, OprfClientState};
use crate::record::ClientRecord;
use crate::server_setup::ServerSetup;
use crate::OpaqueError;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Client-side registration state held between start and finish.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientRegistrationState<C: OpaqueCiphersuite> {
    oprf_state: OprfClientState<C>,
    password: Vec<u8>,
}

/// Client-side registration operations.
pub struct ClientRegistration<C: OpaqueCiphersuite>(core::marker::PhantomData<C>);

impl<C: OpaqueCiphersuite> ClientRegistration<C> {
    /// Start registration by blinding the password.
    ///
    /// Returns `(RegistrationRequest, state)`.
    pub fn start(
        password: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(RegistrationRequest, ClientRegistrationState<C>), OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        // ctgrind: the password is the protocol's secret input.
        pakery_core::ct::mark_secret(password);
        let (oprf_state, blinded_message) = oprf::oprf_client_blind::<C>(password, rng)?;

        let request = RegistrationRequest { blinded_message };
        let state = ClientRegistrationState {
            oprf_state,
            password: password.to_vec(),
        };

        Ok((request, state))
    }
}

impl<C: OpaqueCiphersuite> ClientRegistrationState<C> {
    /// Finish registration after receiving the server's response.
    ///
    /// Returns `(RegistrationRecord, export_key)`. The record is for the server.
    /// Fails if the response holds an invalid OPRF element or an invalid server
    /// public key.
    pub fn finish(
        self,
        response: &RegistrationResponse,
        server_identity: &[u8],
        client_identity: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(RegistrationRecord, Zeroizing<Vec<u8>>), OpaqueError> {
        // Finalize OPRF
        let oprf_output = oprf::oprf_client_finalize::<C>(
            &self.oprf_state,
            &self.password,
            &response.evaluated_message,
        )?;

        // Derive randomized password
        let randomized_pwd = derive_randomized_password::<C>(&oprf_output)?;

        // Generate envelope nonce
        let mut nonce = vec![0u8; C::NN];
        rng.fill_bytes(&mut nonce);

        // Store envelope
        let (env, client_public_key, mut masking_key, export_key) = envelope::store::<C>(
            &randomized_pwd,
            &response.server_public_key,
            server_identity,
            client_identity,
            &nonce,
        )?;

        let record = RegistrationRecord {
            client_public_key,
            masking_key: core::mem::take(&mut *masking_key),
            envelope: env,
        };

        Ok((record, export_key))
    }

    /// Finish registration with a pre-determined nonce (for test vectors).
    ///
    /// # Security
    ///
    /// The client's private key and its export key are derived from this nonce and
    /// from what the OPRF makes of the password. With a nonce that is used again, the
    /// client gets the same keys when it registers the same password again.
    /// This method is gated behind the `test-utils` feature.
    #[cfg(feature = "test-utils")]
    pub fn finish_with_nonce(
        self,
        response: &RegistrationResponse,
        server_identity: &[u8],
        client_identity: &[u8],
        nonce: &[u8],
    ) -> Result<(RegistrationRecord, Zeroizing<Vec<u8>>), OpaqueError> {
        let oprf_output = oprf::oprf_client_finalize::<C>(
            &self.oprf_state,
            &self.password,
            &response.evaluated_message,
        )?;
        let randomized_pwd = derive_randomized_password::<C>(&oprf_output)?;

        let (env, client_public_key, mut masking_key, export_key) = envelope::store::<C>(
            &randomized_pwd,
            &response.server_public_key,
            server_identity,
            client_identity,
            nonce,
        )?;

        let record = RegistrationRecord {
            client_public_key,
            masking_key: core::mem::take(&mut *masking_key),
            envelope: env,
        };

        Ok((record, export_key))
    }
}

/// Server-side registration. The server keeps no state between the two steps.
pub struct ServerRegistration<C: OpaqueCiphersuite>(core::marker::PhantomData<C>);

impl<C: OpaqueCiphersuite> ServerRegistration<C> {
    /// Process a registration request and return a response.
    ///
    /// `credential_id` belongs to one client only, and every login of that
    /// client has to use the same one. If the client already has a record, the
    /// response lets whoever asked for it test one password; see
    /// [What is left to the application](crate#what-is-left-to-the-application).
    pub fn start(
        setup: &ServerSetup<C>,
        request: &RegistrationRequest,
        credential_id: &[u8],
    ) -> Result<RegistrationResponse, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        // Derive OPRF key from seed
        let oprf_key = oprf::derive_oprf_key::<C>(setup.oprf_seed(), credential_id)?;

        // Evaluate OPRF
        let evaluated_message =
            oprf::oprf_server_evaluate::<C>(&oprf_key, &request.blinded_message)?;

        Ok(RegistrationResponse {
            evaluated_message,
            server_public_key: setup.public_key().to_vec(),
        })
    }

    /// Check the record that a client sent, and turn it into the one to store.
    ///
    /// The server has to validate the client's public key before it uses it (RFC
    /// 9807 Sections 5 and 10.7). This does it once, so that no login has to.
    ///
    /// # Errors
    ///
    /// [`DeserializationError`](OpaqueError::DeserializationError) if the public
    /// key is not a valid one, or if a field has the wrong length.
    pub fn finish(record: RegistrationRecord) -> Result<ClientRecord<C>, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        ClientRecord::from_message(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::{MockOprfClientState, MockSuite};

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut state = ClientRegistrationState::<MockSuite> {
            oprf_state: OprfClientState {
                state: MockOprfClientState { blind: [0xAA; 32] },
            },
            password: vec![0xBB; 16],
        };
        state.zeroize();
        assert_eq!(state.oprf_state.state.blind, [0u8; 32]);
        assert!(state.password.is_empty());
    }
}
