//! Wire-format message types for the OPAQUE protocol.

use alloc::vec::Vec;
use core::fmt;

use crate::ciphersuite::OpaqueCiphersuite;
use crate::OpaqueError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Client's first registration message containing the blinded password.
#[derive(Clone)]
pub struct RegistrationRequest {
    /// OPRF blinded element (Noe bytes).
    pub blinded_message: Vec<u8>,
}

impl RegistrationRequest {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        self.blinded_message.clone()
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        if bytes.len() != C::NOE {
            return Err(OpaqueError::DeserializationError);
        }
        Ok(Self {
            blinded_message: bytes.to_vec(),
        })
    }
}

/// Server's registration response containing the evaluated element and server public key.
#[derive(Clone)]
pub struct RegistrationResponse {
    /// OPRF evaluated element (Noe bytes).
    pub evaluated_message: Vec<u8>,
    /// Server's long-term public key (Npk bytes).
    pub server_public_key: Vec<u8>,
}

impl RegistrationResponse {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(self.evaluated_message.len() + self.server_public_key.len());
        out.extend_from_slice(&self.evaluated_message);
        out.extend_from_slice(&self.server_public_key);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let expected = C::NOE + C::NPK;
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        Ok(Self {
            evaluated_message: bytes[..C::NOE].to_vec(),
            server_public_key: bytes[C::NOE..].to_vec(),
        })
    }
}

/// The envelope: a nonce, and a tag that authenticates the credentials. Nothing in
/// it is encrypted: the client derives its keys again at each login, from the nonce
/// and from what the OPRF makes of the password.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Envelope {
    /// Random nonce (Nn bytes).
    pub nonce: Vec<u8>,
    /// Authentication tag (Nm bytes).
    pub auth_tag: Vec<u8>,
}

impl Envelope {
    /// Returns the serialized size in bytes.
    pub fn size<C: OpaqueCiphersuite>() -> usize {
        crate::ciphersuite::assert_lengths::<C>();
        C::NN + C::NM
    }

    /// Serialize to bytes.
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.nonce.len() + self.auth_tag.len()));
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.auth_tag);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let expected = C::NN + C::NM;
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        Ok(Self {
            nonce: bytes[..C::NN].to_vec(),
            auth_tag: bytes[C::NN..].to_vec(),
        })
    }
}

/// The client's second registration message: its record, for the server to keep.
///
/// The server passes it to
/// [`ServerRegistration::finish`](crate::ServerRegistration::finish), which checks
/// it and returns the [`ClientRecord`](crate::ClientRecord) to store.
///
/// Contains `masking_key` which is a password-derived key.
/// Zeroized on drop to prevent key material from lingering in memory.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RegistrationRecord {
    /// Client's public key (Npk bytes).
    pub client_public_key: Vec<u8>,
    /// Masking key for credential response (Nh bytes).
    pub masking_key: Vec<u8>,
    /// The envelope (Nn + Nm bytes).
    pub envelope: Envelope,
}

impl RegistrationRecord {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        let env = self.envelope.serialize();
        let mut out = Zeroizing::new(Vec::with_capacity(
            self.client_public_key.len() + self.masking_key.len() + env.len(),
        ));
        out.extend_from_slice(&self.client_public_key);
        out.extend_from_slice(&self.masking_key);
        out.extend_from_slice(&env);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let env_size = Envelope::size::<C>();
        let expected = C::NPK + C::NH + env_size;
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        let mut offset = 0;
        let client_public_key = bytes[offset..offset + C::NPK].to_vec();
        offset += C::NPK;
        let masking_key = bytes[offset..offset + C::NH].to_vec();
        offset += C::NH;
        let envelope = Envelope::deserialize::<C>(&bytes[offset..])?;
        Ok(Self {
            client_public_key,
            masking_key,
            envelope,
        })
    }
}

/// Client's first login message (KE1).
#[derive(Clone)]
pub struct KE1 {
    /// OPRF blinded element (Noe bytes).
    pub blinded_message: Vec<u8>,
    /// Client nonce (Nn bytes).
    pub client_nonce: Vec<u8>,
    /// Client ephemeral public key (Npk bytes).
    pub client_keyshare: Vec<u8>,
}

impl KE1 {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.blinded_message.len() + self.client_nonce.len() + self.client_keyshare.len(),
        );
        out.extend_from_slice(&self.blinded_message);
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.client_keyshare);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let expected = C::NOE + C::NN + C::NPK;
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        let mut offset = 0;
        let blinded_message = bytes[offset..offset + C::NOE].to_vec();
        offset += C::NOE;
        let client_nonce = bytes[offset..offset + C::NN].to_vec();
        offset += C::NN;
        let client_keyshare = bytes[offset..].to_vec();
        Ok(Self {
            blinded_message,
            client_nonce,
            client_keyshare,
        })
    }
}

/// Credential response embedded in KE2, masked by XOR with HKDF output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CredentialResponse {
    /// Server's long-term public key (Npk bytes).
    pub server_public_key: Vec<u8>,
    /// The envelope (Nn + Nm bytes).
    pub envelope: Envelope,
}

impl CredentialResponse {
    /// Returns the serialized size in bytes.
    pub fn size<C: OpaqueCiphersuite>() -> usize {
        crate::ciphersuite::assert_lengths::<C>();
        C::NPK + Envelope::size::<C>()
    }

    /// Serialize to bytes.
    pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
        let env = self.envelope.serialize();
        let mut out = Zeroizing::new(Vec::with_capacity(self.server_public_key.len() + env.len()));
        out.extend_from_slice(&self.server_public_key);
        out.extend_from_slice(&env);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let expected = CredentialResponse::size::<C>();
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        let server_public_key = bytes[..C::NPK].to_vec();
        let envelope = Envelope::deserialize::<C>(&bytes[C::NPK..])?;
        Ok(Self {
            server_public_key,
            envelope,
        })
    }
}

/// Server's login response (KE2).
#[derive(Clone)]
pub struct KE2 {
    /// OPRF evaluated element (Noe bytes).
    pub evaluated_message: Vec<u8>,
    /// Masking nonce (Nn bytes).
    pub masking_nonce: Vec<u8>,
    /// XOR-masked credential response (Npk + Nn + Nm bytes).
    pub masked_response: Vec<u8>,
    /// Server nonce (Nn bytes).
    pub server_nonce: Vec<u8>,
    /// Server ephemeral public key (Npk bytes).
    pub server_keyshare: Vec<u8>,
    /// Server MAC (Nm bytes).
    pub server_mac: Vec<u8>,
}

impl KE2 {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.evaluated_message.len()
                + self.masking_nonce.len()
                + self.masked_response.len()
                + self.server_nonce.len()
                + self.server_keyshare.len()
                + self.server_mac.len(),
        );
        out.extend_from_slice(&self.evaluated_message);
        out.extend_from_slice(&self.masking_nonce);
        out.extend_from_slice(&self.masked_response);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.server_keyshare);
        out.extend_from_slice(&self.server_mac);
        out
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        let cred_resp_size = CredentialResponse::size::<C>();
        let expected = C::NOE + C::NN + cred_resp_size + C::NN + C::NPK + C::NM;
        if bytes.len() != expected {
            return Err(OpaqueError::DeserializationError);
        }
        let mut offset = 0;

        let evaluated_message = bytes[offset..offset + C::NOE].to_vec();
        offset += C::NOE;

        let masking_nonce = bytes[offset..offset + C::NN].to_vec();
        offset += C::NN;

        let masked_response = bytes[offset..offset + cred_resp_size].to_vec();
        offset += cred_resp_size;

        let server_nonce = bytes[offset..offset + C::NN].to_vec();
        offset += C::NN;

        let server_keyshare = bytes[offset..offset + C::NPK].to_vec();
        offset += C::NPK;

        let server_mac = bytes[offset..].to_vec();

        Ok(Self {
            evaluated_message,
            masking_nonce,
            masked_response,
            server_nonce,
            server_keyshare,
            server_mac,
        })
    }

    /// Extract the portion of KE2 used in the preamble (everything before server_mac).
    pub fn inner_ke2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.evaluated_message.len()
                + self.masking_nonce.len()
                + self.masked_response.len()
                + self.server_nonce.len()
                + self.server_keyshare.len(),
        );
        out.extend_from_slice(&self.evaluated_message);
        out.extend_from_slice(&self.masking_nonce);
        out.extend_from_slice(&self.masked_response);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.server_keyshare);
        out
    }
}

/// Client's final login message (KE3).
#[derive(Clone)]
pub struct KE3 {
    /// Client MAC (Nm bytes).
    pub client_mac: Vec<u8>,
}

impl KE3 {
    /// Serialize to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        self.client_mac.clone()
    }

    /// Deserialize from bytes.
    pub fn deserialize<C: OpaqueCiphersuite>(bytes: &[u8]) -> Result<Self, OpaqueError> {
        crate::ciphersuite::assert_lengths::<C>();
        if bytes.len() != C::NM {
            return Err(OpaqueError::DeserializationError);
        }
        Ok(Self {
            client_mac: bytes.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Debug impls — redact sensitive cryptographic fields
// ---------------------------------------------------------------------------

impl fmt::Debug for RegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("blinded_message", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for RegistrationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationResponse")
            .field("evaluated_message", &"[REDACTED]")
            .field("server_public_key", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("nonce", &"[REDACTED]")
            .field("auth_tag", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for RegistrationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRecord")
            .field("client_public_key", &"[REDACTED]")
            .field("masking_key", &"[REDACTED]")
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl fmt::Debug for KE1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KE1")
            .field("blinded_message", &"[REDACTED]")
            .field("client_nonce", &"[REDACTED]")
            .field("client_keyshare", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for CredentialResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialResponse")
            .field("server_public_key", &"[REDACTED]")
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl fmt::Debug for KE2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KE2")
            .field("evaluated_message", &"[REDACTED]")
            .field("masking_nonce", &"[REDACTED]")
            .field("masked_response", &"[REDACTED]")
            .field("server_nonce", &"[REDACTED]")
            .field("server_keyshare", &"[REDACTED]")
            .field("server_mac", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for KE3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KE3")
            .field("client_mac", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    #[test]
    fn envelope_zeroize_clears_all_secret_fields() {
        let mut env = Envelope {
            nonce: vec![0xAA; 32],
            auth_tag: vec![0xBB; 64],
        };
        env.zeroize();
        assert!(env.nonce.is_empty());
        assert!(env.auth_tag.is_empty());
    }

    #[test]
    fn registration_record_zeroize_clears_all_secret_fields() {
        let mut record = RegistrationRecord {
            client_public_key: vec![0xAA; 32],
            masking_key: vec![0xBB; 64],
            envelope: Envelope {
                nonce: vec![0xCC; 32],
                auth_tag: vec![0xDD; 64],
            },
        };
        record.zeroize();
        assert!(record.client_public_key.is_empty());
        assert!(record.masking_key.is_empty());
        assert!(record.envelope.nonce.is_empty());
        assert!(record.envelope.auth_tag.is_empty());
    }

    #[test]
    fn credential_response_zeroize_clears_all_secret_fields() {
        let mut resp = CredentialResponse {
            server_public_key: vec![0xAA; 32],
            envelope: Envelope {
                nonce: vec![0xBB; 32],
                auth_tag: vec![0xCC; 64],
            },
        };
        resp.zeroize();
        assert!(resp.server_public_key.is_empty());
        assert!(resp.envelope.nonce.is_empty());
        assert!(resp.envelope.auth_tag.is_empty());
    }

    /// Every message Debug impl must redact its cryptographic fields
    /// (security convention; roadmap item 8 caught the redaction being
    /// unasserted for all eight impls).
    #[test]
    fn debug_impls_redact_all_fields() {
        let envelope = || Envelope {
            nonce: vec![0xAB; 4],
            auth_tag: vec![0xAB; 4],
        };
        let rendered = alloc::format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
            RegistrationRequest {
                blinded_message: vec![0xAB; 4],
            },
            RegistrationResponse {
                evaluated_message: vec![0xAB; 4],
                server_public_key: vec![0xAB; 4],
            },
            envelope(),
            RegistrationRecord {
                client_public_key: vec![0xAB; 4],
                masking_key: vec![0xAB; 4],
                envelope: envelope(),
            },
            KE1 {
                blinded_message: vec![0xAB; 4],
                client_nonce: vec![0xAB; 4],
                client_keyshare: vec![0xAB; 4],
            },
            CredentialResponse {
                server_public_key: vec![0xAB; 4],
                envelope: envelope(),
            },
            KE2 {
                evaluated_message: vec![0xAB; 4],
                masking_nonce: vec![0xAB; 4],
                masked_response: vec![0xAB; 4],
                server_nonce: vec![0xAB; 4],
                server_keyshare: vec![0xAB; 4],
                server_mac: vec![0xAB; 4],
            },
            KE3 {
                client_mac: vec![0xAB; 4],
            },
        );
        // Every struct renders its name, every field is redacted, and no
        // byte value leaks (0xAB = 171 would render as "171" in Vec Debug).
        for name in [
            "RegistrationRequest",
            "RegistrationResponse",
            "Envelope",
            "RegistrationRecord",
            "KE1",
            "CredentialResponse",
            "KE2",
            "KE3",
        ] {
            assert!(rendered.contains(name), "missing {name} in {rendered}");
        }
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("171"), "leaked bytes: {rendered}");
    }
}
