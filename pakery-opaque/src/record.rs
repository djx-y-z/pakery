//! The client record that a server stores (RFC 9807 Section 5).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::ciphersuite::OpaqueCiphersuite;
use crate::messages::{Envelope, RegistrationRecord};
use crate::OpaqueError;
use pakery_core::crypto::DhGroup;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A client's record, as the server stores it and uses it at every login.
///
/// A [`RegistrationRecord`] is what the client sends, and it can hold anything.
/// [`ServerRegistration::finish`](crate::ServerRegistration::finish) checks it and
/// returns this type, the only one that
/// [`ServerLogin::start`](crate::ServerLogin::start) takes.
///
/// Store the bytes that [`serialize`](Self::serialize) returns, and bring the
/// record back with [`restore`](Self::restore).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientRecord<C: OpaqueCiphersuite> {
    pub(crate) message: RegistrationRecord,
    #[zeroize(skip)]
    _marker: core::marker::PhantomData<C>,
}

impl<C: OpaqueCiphersuite> ClientRecord<C> {
    /// Check what a client sent.
    pub(crate) fn from_message(message: RegistrationRecord) -> Result<Self, OpaqueError> {
        // The fields are public, so they need not come from `deserialize`.
        if message.client_public_key.len() != C::NPK
            || message.masking_key.len() != C::NH
            || message.envelope.nonce.len() != C::NN
            || message.envelope.auth_tag.len() != C::NM
        {
            return Err(OpaqueError::DeserializationError);
        }
        C::Dh::validate_public_key(&message.client_public_key)?;
        Ok(Self::unchecked(message))
    }

    /// Bring back a record that this server stored: the bytes that
    /// [`serialize`](Self::serialize) returned. Versions before 0.7 stored the same
    /// bytes, from `RegistrationRecord::serialize`.
    ///
    /// This checks nothing but the length, so it is not for bytes that a client
    /// has just sent. They have to go through
    /// [`ServerRegistration::finish`](crate::ServerRegistration::finish) once. A
    /// check of the public key at every login would take time that the answer to
    /// an unknown client does not take, and so tell which clients exist.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](OpaqueError::InvalidInput) if the length is wrong. What the
    /// server stored is damaged, or belongs to another suite. Answer this client with
    /// [`ServerLogin::start_fake`](crate::ServerLogin::start_fake), so that the login
    /// fails like any other. Do not delete the record: the client's export key would
    /// be lost.
    pub fn restore(stored: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let message = RegistrationRecord::deserialize::<C>(stored)
            .map_err(|_| OpaqueError::InvalidInput("stored record has the wrong length"))?;
        Ok(Self::unchecked(message))
    }

    /// Create the record of a client that does not exist: a random public key, a
    /// random masking key and an envelope of zeros (RFC 9807 Section 6.3.2.2).
    ///
    /// It is for a server that keeps a fake record among the real ones, so that it
    /// takes as long to look up an unknown client as a registered one. Create it
    /// once, store it, and pass it to
    /// [`ServerLogin::start`](crate::ServerLogin::start) whenever a client has no
    /// record. A server that does not need this calls
    /// [`ServerLogin::start_fake`](crate::ServerLogin::start_fake).
    ///
    /// The `credential_id` that goes to `start` with it must not be the same for
    /// all unknown clients. Make it from the name that the login asks for, in the
    /// same way as for a registered client. Otherwise one KE1, sent under two
    /// names, would bring the same evaluated element twice, which never happens for
    /// two registered clients.
    pub fn fake(rng: &mut impl CryptoRng) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        // The private key is dropped here, so nobody holds it.
        let (_, client_public_key) = C::Dh::generate_keypair(rng)?;
        let mut masking_key = vec![0u8; C::NH];
        rng.fill_bytes(&mut masking_key);
        Ok(Self::with_zero_envelope(client_public_key, masking_key))
    }

    pub(crate) fn with_zero_envelope(client_public_key: Vec<u8>, masking_key: Vec<u8>) -> Self {
        // ctgrind: secret, as a real masking key is. With it, a client could unmask
        // the response and see the zeros.
        pakery_core::ct::mark_secret(&masking_key);
        Self::unchecked(RegistrationRecord {
            client_public_key,
            masking_key,
            envelope: Envelope {
                nonce: vec![0u8; C::NN],
                auth_tag: vec![0u8; C::NM],
            },
        })
    }

    fn unchecked(message: RegistrationRecord) -> Self {
        Self {
            message,
            _marker: core::marker::PhantomData,
        }
    }

    /// The bytes to store, the same as those the client sent.
    ///
    /// They are secret: with them and the server's OPRF seed, password guesses
    /// can be tested offline.
    #[must_use]
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        self.message.serialize()
    }

    /// The client's public key.
    #[must_use]
    pub fn client_public_key(&self) -> &[u8] {
        &self.message.client_public_key
    }
}

// Not derived: a derive would ask for `C: Clone`.
impl<C: OpaqueCiphersuite> Clone for ClientRecord<C> {
    fn clone(&self) -> Self {
        Self::unchecked(self.message.clone())
    }
}

impl<C: OpaqueCiphersuite> fmt::Debug for ClientRecord<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientRecord([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::MockSuite;

    fn record() -> ClientRecord<MockSuite> {
        ClientRecord::with_zero_envelope(vec![0xAA; 32], vec![0xBB; 64])
    }

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut record = record();
        record.zeroize();
        assert!(record.message.client_public_key.is_empty());
        assert!(record.message.masking_key.is_empty());
        assert!(record.message.envelope.nonce.is_empty());
        assert!(record.message.envelope.auth_tag.is_empty());
    }

    /// The mock group accepts any public key, so its length is checked here too.
    #[test]
    fn a_field_of_the_wrong_length_is_refused() {
        let good = record().message.clone();
        assert!(ClientRecord::<MockSuite>::from_message(good.clone()).is_ok());
        let fields: [fn(&mut RegistrationRecord) -> &mut Vec<u8>; 4] = [
            |r| &mut r.client_public_key,
            |r| &mut r.masking_key,
            |r| &mut r.envelope.nonce,
            |r| &mut r.envelope.auth_tag,
        ];
        for field in fields {
            let (mut short, mut long) = (good.clone(), good.clone());
            field(&mut short).pop();
            field(&mut long).push(0);
            for bad in [short, long] {
                assert!(matches!(
                    ClientRecord::<MockSuite>::from_message(bad),
                    Err(OpaqueError::DeserializationError)
                ));
            }
        }
    }

    #[test]
    fn debug_shows_no_field() {
        assert_eq!(alloc::format!("{:?}", record()), "ClientRecord([REDACTED])");
    }

    #[test]
    fn a_clone_holds_the_same_bytes() {
        let record = record();
        assert_eq!(record.clone().serialize(), record.serialize());
    }
}
