//! OPAQUE test vectors from RFC 9807 Appendix C.1.1 and C.1.2.
//!
//! Verified byte-for-byte against the published RFC, not against the draft
//! these were originally transcribed from.
//!
//! Vectors 1-2: ristretto255 + SHA-512 + IdentityKSF.
//! Vector 1: default identities (public keys)
//! Vector 2: explicit identities (client=alice, server=bob)

use pakery_crypto::Ristretto255Dh;
use pakery_opaque::OpaqueCiphersuite;
use pakery_opaque::{
    ClientLogin, ClientRecord, ClientRegistration, OpaqueError, RegistrationRecord,
    RegistrationRequest, ServerLogin, ServerRegistration, ServerSetup, KE1,
};

/// The ready-made suite and not a copy of it, so that the vectors check its constants too.
type OpaqueRistretto255Sha512 = pakery_crypto::OpaqueRistretto255Unstretched;

/// Deterministic RNG that returns pre-determined bytes, one scalar at a time.
struct SequentialRng {
    chunks: Vec<Vec<u8>>,
    index: usize,
    current_chunk: Vec<u8>,
    chunk_offset: usize,
}

impl SequentialRng {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
        let current_chunk = if chunks.is_empty() {
            vec![]
        } else {
            chunks[0].clone()
        };
        Self {
            chunks,
            index: 0,
            current_chunk,
            chunk_offset: 0,
        }
    }

    fn from_single(data: &[u8]) -> Self {
        Self::new(vec![data.to_vec()])
    }
}

// rand_core 0.10 made `Rng` and `CryptoRng` blanket impls over the fallible
// `TryRng`/`TryCryptoRng`, so a generator is written once, with
// `Error = Infallible`, and gets the infallible traits for free.
impl rand_core::TryRng for SequentialRng {
    type Error = rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let mut written = 0;
        while written < dest.len() {
            if self.chunk_offset >= self.current_chunk.len() {
                self.index += 1;
                if self.index < self.chunks.len() {
                    self.current_chunk = self.chunks[self.index].clone();
                    self.chunk_offset = 0;
                } else {
                    // Pad with zeros if we run out
                    for b in &mut dest[written..] {
                        *b = 0;
                    }
                    return Ok(());
                }
            }
            let available = self.current_chunk.len() - self.chunk_offset;
            let needed = dest.len() - written;
            let to_copy = available.min(needed);
            dest[written..written + to_copy].copy_from_slice(
                &self.current_chunk[self.chunk_offset..self.chunk_offset + to_copy],
            );
            self.chunk_offset += to_copy;
            written += to_copy;
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SequentialRng {}

// ==========================================================================
// Test Vector 1: Default identities (empty client_identity, empty server_identity)
// ==========================================================================

mod vector1 {
    pub const OPRF_SEED: &str = "f433d0227b0b9dd54f7c4422b600e764e47fb503f1f9a0f0a47c6606b054a7fdc65347f1a08f277e22358bbabe26f823fca82c7848e9a75661f4ec5d5c1989ef";
    pub const CREDENTIAL_ID: &str = "31323334";
    pub const PASSWORD: &str = "436f7272656374486f72736542617474657279537461706c65";
    pub const ENVELOPE_NONCE: &str =
        "ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec";
    pub const MASKING_NONCE: &str =
        "38fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6d";
    pub const SERVER_PRIVATE_KEY: &str =
        "47451a85372f8b3537e249d7b54188091fb18edde78094b43e2ba42b5eb89f0d";
    pub const SERVER_PUBLIC_KEY: &str =
        "b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78";
    pub const BLIND_REGISTRATION: &str =
        "76cfbfe758db884bebb33582331ba9f159720ca8784a2a070a265d9c2d6abe01";
    pub const BLIND_LOGIN: &str =
        "6ecc102d2e7a7cf49617aad7bbe188556792d4acd60a1a8a8d2b65d4b0790308";
    pub const CLIENT_NONCE: &str =
        "da7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc";
    pub const SERVER_NONCE: &str =
        "71cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1";
    pub const CLIENT_KEYSHARE_SEED: &str =
        "82850a697b42a505f5b68fcdafce8c31f0af2b581f063cf1091933541936304b";
    pub const SERVER_KEYSHARE_SEED: &str =
        "05a4f54206eef1ba2f615bc0aa285cb22f26d1153b5b40a1e85ff80da12f982f";
    pub const CONTEXT: &str = "4f50415155452d504f43";

    // Intermediates
    pub const OPRF_KEY: &str = "5d4c6a8b7c7138182afb4345d1fae6a9f18a1744afbcc3854f8f5a2b4b4c6d05";
    pub const CLIENT_PUBLIC_KEY: &str =
        "76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c3675";
    pub const MASKING_KEY: &str = "1ac5844383c7708077dea41cbefe2fa15724f449e535dd7dd562e66f5ecfb95864eadddec9db5874959905117dad40a4524111849799281fefe3c51fa82785c5";
    pub const ENVELOPE: &str = "ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec634b0f5b96109c198a8027da51854c35bee90d1e1c781806d07d49b76de6a28b8d9e9b6c93b9f8b64d16dddd9c5bfb5fea48ee8fd2f75012a8b308605cdd8ba5";

    // Outputs
    pub const REGISTRATION_REQUEST: &str =
        "5059ff249eb1551b7ce4991f3336205bde44a105a032e747d21bf382e75f7a71";
    pub const REGISTRATION_RESPONSE: &str = "7408a268083e03abc7097fc05b587834539065e86fb0c7b6342fcf5e01e5b019b2fe7af9f48cc502d016729d2fe25cdd433f2c4bc904660b2a382c9b79df1a78";
    pub const REGISTRATION_UPLOAD: &str = "76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c36751ac5844383c7708077dea41cbefe2fa15724f449e535dd7dd562e66f5ecfb95864eadddec9db5874959905117dad40a4524111849799281fefe3c51fa82785c5ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec634b0f5b96109c198a8027da51854c35bee90d1e1c781806d07d49b76de6a28b8d9e9b6c93b9f8b64d16dddd9c5bfb5fea48ee8fd2f75012a8b308605cdd8ba5";
    pub const KE1_HEX: &str = "c4dedb0ba6ed5d965d6f250fbe554cd45cba5dfcce3ce836e4aee778aa3cd44dda7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc6e29bee50701498605b2c085d7b241ca15ba5c32027dd21ba420b94ce60da326";
    pub const KE2_HEX: &str = "7e308140890bcde30cbcea28b01ea1ecfbd077cff62c4def8efa075aabcbb47138fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6dd6ec60bcdb26dc455ddf3e718f1020490c192d70dfc7e403981179d8073d1146a4f9aa1ced4e4cd984c657eb3b54ced3848326f70331953d91b02535af44d9fedc80188ca46743c52786e0382f95ad85c08f6afcd1ccfbff95e2bdeb015b166c6b20b92f832cc6df01e0b86a7efd92c1c804ff865781fa93f2f20b446c8371b671cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1c4f62198a9d6fa9170c42c3c71f1971b29eb1d5d0bd733e40816c91f7912cc4a660c48dae03e57aaa38f3d0cffcfc21852ebc8b405d15bd6744945ba1a93438a162b6111699d98a16bb55b7bdddfe0fc5608b23da246e7bd73b47369169c5c90";
    pub const KE3_HEX: &str = "4455df4f810ac31a6748835888564b536e6da5d9944dfea9e34defb9575fe5e2661ef61d2ae3929bcf57e53d464113d364365eb7d1a57b629707ca48da18e442";
    pub const EXPORT_KEY: &str = "1ef15b4fa99e8a852412450ab78713aad30d21fa6966c9b8c9fb3262a970dc62950d4dd4ed62598229b1b72794fc0335199d9f7fcc6eaedde92cc04870e63f16";
    pub const SESSION_KEY: &str = "42afde6f5aca0cfa5c163763fbad55e73a41db6b41bc87b8e7b62214a8eedc6731fa3cb857d657ab9b3764b89a84e91ebcb4785166fbb02cedfcbdfda215b96f";

    pub const CLIENT_IDENTITY: &str = "";
    pub const SERVER_IDENTITY: &str = "";
}

// ==========================================================================
// Vector 2: Explicit identities (client=alice, server=bob)
// ==========================================================================

mod vector2 {
    pub const CLIENT_IDENTITY: &str = "616c696365";
    pub const SERVER_IDENTITY: &str = "626f62";

    // Same inputs
    pub use super::vector1::{
        BLIND_LOGIN, BLIND_REGISTRATION, CLIENT_KEYSHARE_SEED, CLIENT_NONCE, CONTEXT,
        CREDENTIAL_ID, ENVELOPE_NONCE, MASKING_NONCE, OPRF_SEED, PASSWORD, SERVER_KEYSHARE_SEED,
        SERVER_NONCE, SERVER_PRIVATE_KEY, SERVER_PUBLIC_KEY,
    };

    // Different registration_upload (different envelope)
    pub const REGISTRATION_UPLOAD: &str = "76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c36751ac5844383c7708077dea41cbefe2fa15724f449e535dd7dd562e66f5ecfb95864eadddec9db5874959905117dad40a4524111849799281fefe3c51fa82785c5ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec1ac902dc5589e9a5f0de56ad685ea8486210ef41449cd4d8712828913c5d2b680b2b3af4a26c765cff329bfb66d38ecf1d6cfa9e7a73c222c6efe0d9520f7d7c";

    // Same KE1 (identity not involved in KE1)
    pub use super::vector1::KE1_HEX;

    // Different KE2, KE3, session_key
    pub const KE2_HEX: &str = "7e308140890bcde30cbcea28b01ea1ecfbd077cff62c4def8efa075aabcbb47138fe59af0df2c79f57b8780278f5ae47355fe1f817119041951c80f612fdfc6dd6ec60bcdb26dc455ddf3e718f1020490c192d70dfc7e403981179d8073d1146a4f9aa1ced4e4cd984c657eb3b54ced3848326f70331953d91b02535af44d9fea502150b67fe36795dd8914f164e49f81c7688a38928372134b7dccd50e09f8fed9518b7b2f94835b3c4fe4c8475e7513f20eb97ff0568a39caee3fd6251876f71cd9960ecef2fe0d0f7494986fa3d8b2bb01963537e60efb13981e138e3d4a1c4f62198a9d6fa9170c42c3c71f1971b29eb1d5d0bd733e40816c91f7912cc4a292371e7809a9031743e943fb3b56f51de903552fc91fba4e7419029951c3970b2e2f0a9dea218d22e9e4e0000855bb6421aa3610d6fc0f4033a6517030d4341";
    pub const KE3_HEX: &str = "7a026de1d6126905736c3f6d92463a08d209833eb793e46d0f7f15b3e0f62c7643763c02bbc6b8d3d15b63250cae98171e9260f1ffa789750f534ac11a0176d5";
    pub const SESSION_KEY: &str = "ae7951123ab5befc27e62e63f52cf472d6236cb386c968cc47b7e34f866aa4bc7638356a73cfce92becf39d6a7d32a1861f12130e824241fe6cab34fbd471a57";
    pub const EXPORT_KEY: &str = "1ef15b4fa99e8a852412450ab78713aad30d21fa6966c9b8c9fb3262a970dc62950d4dd4ed62598229b1b72794fc0335199d9f7fcc6eaedde92cc04870e63f16";
}

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("valid hex")
}

// ==========================================================================
// Tests using vector 1
// ==========================================================================

#[test]
fn test_triple_dh_and_key_derivation() {
    use pakery_core::crypto::DhGroup;

    let expected_server_mac_key = "0d36b26cfe38f51f804f0a9361818f32ee1ce2a4e5578653b527184af058d3b2d8075c296fd84d24677913d1baa109290cd81a13ed383f9091a3804e65298dfc";
    let expected_client_mac_key = "91750adbac54a5e8e53b4c233cc8d369fe83b0de1b6a3cd85575eeb0bb01a6a90a086a2cf5fe75fff2a9379c30ba9049510a33b5b0b1444a88800fc3eee2260d";
    let expected_session_key = vector1::SESSION_KEY;

    // Derive the ephemeral keypairs
    let (server_eph_sk, _) =
        Ristretto255Dh::derive_keypair(&h(vector1::SERVER_KEYSHARE_SEED)).unwrap();
    let (_, client_eph_pk) =
        Ristretto255Dh::derive_keypair(&h(vector1::CLIENT_KEYSHARE_SEED)).unwrap();

    // Server-side TripleDH
    let server_sk = h(vector1::SERVER_PRIVATE_KEY);
    let client_pk = h(vector1::CLIENT_PUBLIC_KEY);

    let ikm = pakery_opaque::key_derivation::triple_dh_ikm::<OpaqueRistretto255Sha512>(
        &server_eph_sk,
        &client_eph_pk,
        &server_sk,
        &client_eph_pk,
        &server_eph_sk,
        &client_pk,
    )
    .unwrap();

    // Build preamble (default identities = public keys)
    let server_pub = h(vector1::SERVER_PUBLIC_KEY);
    let context = h(vector1::CONTEXT);
    let ke1_bytes = h(vector1::KE1_HEX);
    let ke2_bytes = h(vector1::KE2_HEX);
    let inner_ke2 = &ke2_bytes[..ke2_bytes.len() - 64];

    let preamble = pakery_opaque::key_derivation::build_preamble(
        &context,
        &client_pk,
        &ke1_bytes,
        &server_pub,
        inner_ke2,
    )
    .unwrap();

    // Derive keys
    let (km2, km3, session_key) =
        pakery_opaque::key_derivation::derive_keys::<OpaqueRistretto255Sha512>(&ikm, &preamble)
            .unwrap();

    assert_eq!(hex::encode(&km2), expected_server_mac_key);
    assert_eq!(hex::encode(&km3), expected_client_mac_key);
    assert_eq!(hex::encode(&session_key), expected_session_key);
}

#[test]
fn test_oprf_key_derivation() {
    let oprf_key = pakery_opaque::oprf::derive_oprf_key::<OpaqueRistretto255Sha512>(
        &h(vector1::OPRF_SEED),
        &h(vector1::CREDENTIAL_ID),
    )
    .unwrap();
    assert_eq!(hex::encode(&oprf_key), vector1::OPRF_KEY);
}

#[test]
fn test_registration_request() {
    let password = h(vector1::PASSWORD);
    let blind = h(vector1::BLIND_REGISTRATION);
    let mut rng = SequentialRng::from_single(&blind);

    let (request, _state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut rng).unwrap();

    assert_eq!(
        hex::encode(request.serialize()),
        vector1::REGISTRATION_REQUEST
    );
}

#[test]
fn test_registration_response() {
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector1::OPRF_SEED),
        h(vector1::SERVER_PRIVATE_KEY),
        h(vector1::SERVER_PUBLIC_KEY),
    );
    let request = RegistrationRequest {
        blinded_message: h(vector1::REGISTRATION_REQUEST),
    };

    let response = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &request,
        &h(vector1::CREDENTIAL_ID),
    )
    .unwrap();

    assert_eq!(
        hex::encode(response.serialize()),
        vector1::REGISTRATION_RESPONSE
    );
}

#[test]
fn test_intermediate_values() {
    let password = h(vector1::PASSWORD);
    let blind = h(vector1::BLIND_REGISTRATION);
    let mut rng = SequentialRng::from_single(&blind);

    let (request, state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut rng).unwrap();

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector1::OPRF_SEED),
        h(vector1::SERVER_PRIVATE_KEY),
        h(vector1::SERVER_PUBLIC_KEY),
    );

    let response = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &request,
        &h(vector1::CREDENTIAL_ID),
    )
    .unwrap();

    let (record, export_key) = state
        .finish_with_nonce(
            &response,
            &h(vector1::SERVER_IDENTITY),
            &h(vector1::CLIENT_IDENTITY),
            &h(vector1::ENVELOPE_NONCE),
        )
        .unwrap();

    assert_eq!(
        hex::encode(&record.client_public_key),
        vector1::CLIENT_PUBLIC_KEY
    );
    assert_eq!(hex::encode(&record.masking_key), vector1::MASKING_KEY);
    assert_eq!(hex::encode(record.envelope.serialize()), vector1::ENVELOPE);
    assert_eq!(hex::encode(&export_key), vector1::EXPORT_KEY);
}

#[test]
fn test_registration_record() {
    let password = h(vector1::PASSWORD);
    let blind = h(vector1::BLIND_REGISTRATION);
    let mut rng = SequentialRng::from_single(&blind);

    let (request, state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut rng).unwrap();

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector1::OPRF_SEED),
        h(vector1::SERVER_PRIVATE_KEY),
        h(vector1::SERVER_PUBLIC_KEY),
    );

    let response = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &request,
        &h(vector1::CREDENTIAL_ID),
    )
    .unwrap();

    let (record, export_key) = state
        .finish_with_nonce(
            &response,
            &h(vector1::SERVER_IDENTITY),
            &h(vector1::CLIENT_IDENTITY),
            &h(vector1::ENVELOPE_NONCE),
        )
        .unwrap();

    assert_eq!(
        hex::encode(record.serialize()),
        vector1::REGISTRATION_UPLOAD
    );
    assert_eq!(hex::encode(&export_key), vector1::EXPORT_KEY);
    assert_eq!(
        hex::encode(&record.client_public_key),
        vector1::CLIENT_PUBLIC_KEY
    );
    assert_eq!(hex::encode(&record.masking_key), vector1::MASKING_KEY);
    assert_eq!(hex::encode(record.envelope.serialize()), vector1::ENVELOPE);
}

#[test]
fn test_ke1() {
    let password = h(vector1::PASSWORD);
    let blind = h(vector1::BLIND_LOGIN);
    let mut blind_rng = SequentialRng::from_single(&blind);

    let (ke1, _state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start_with_blind_and_nonce_and_seed(
            &password,
            &mut blind_rng,
            &h(vector1::CLIENT_NONCE),
            &h(vector1::CLIENT_KEYSHARE_SEED),
        )
        .unwrap();

    assert_eq!(hex::encode(ke1.serialize()), vector1::KE1_HEX);
}

/// The server stores the bytes that the client sent, which are those of the RFC. A
/// record stored by an earlier version is the same bytes, so this is also the test
/// that such a client can still log in.
#[test]
fn test_ke2() {
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector1::OPRF_SEED),
        h(vector1::SERVER_PRIVATE_KEY),
        h(vector1::SERVER_PUBLIC_KEY),
    );

    let upload = h(vector1::REGISTRATION_UPLOAD);
    let message = RegistrationRecord::deserialize::<OpaqueRistretto255Sha512>(&upload).unwrap();
    let stored = ServerRegistration::<OpaqueRistretto255Sha512>::finish(message)
        .unwrap()
        .serialize();
    assert_eq!(*stored, upload);
    let record = ClientRecord::restore(&stored).unwrap();

    let ke1 = KE1::deserialize::<OpaqueRistretto255Sha512>(&h(vector1::KE1_HEX)).unwrap();

    let (ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start_with_nonce_and_seed(
        &setup,
        &record,
        &ke1,
        &h(vector1::CREDENTIAL_ID),
        &h(vector1::CONTEXT),
        &h(vector1::SERVER_IDENTITY),
        &h(vector1::CLIENT_IDENTITY),
        &h(vector1::SERVER_NONCE),
        &h(vector1::SERVER_KEYSHARE_SEED),
        &h(vector1::MASKING_NONCE),
    )
    .unwrap();

    assert_eq!(hex::encode(ke2.serialize()), vector1::KE2_HEX);
}

#[test]
fn test_ke3_and_session_key() {
    let password = h(vector1::PASSWORD);
    let blind_reg = h(vector1::BLIND_REGISTRATION);
    let mut reg_rng = SequentialRng::from_single(&blind_reg);

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector1::OPRF_SEED),
        h(vector1::SERVER_PRIVATE_KEY),
        h(vector1::SERVER_PUBLIC_KEY),
    );

    let (req, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut reg_rng).unwrap();

    let reg_resp = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &req,
        &h(vector1::CREDENTIAL_ID),
    )
    .unwrap();

    let (record, _) = reg_state
        .finish_with_nonce(
            &reg_resp,
            &h(vector1::SERVER_IDENTITY),
            &h(vector1::CLIENT_IDENTITY),
            &h(vector1::ENVELOPE_NONCE),
        )
        .unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    // Client login start
    let blind_login = h(vector1::BLIND_LOGIN);
    let mut blind_rng = SequentialRng::from_single(&blind_login);

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start_with_blind_and_nonce_and_seed(
            &password,
            &mut blind_rng,
            &h(vector1::CLIENT_NONCE),
            &h(vector1::CLIENT_KEYSHARE_SEED),
        )
        .unwrap();

    // Server login start
    let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start_with_nonce_and_seed(
        &setup,
        &record,
        &ke1,
        &h(vector1::CREDENTIAL_ID),
        &h(vector1::CONTEXT),
        &h(vector1::SERVER_IDENTITY),
        &h(vector1::CLIENT_IDENTITY),
        &h(vector1::SERVER_NONCE),
        &h(vector1::SERVER_KEYSHARE_SEED),
        &h(vector1::MASKING_NONCE),
    )
    .unwrap();

    // Client login finish
    let (ke3, client_session_key, client_export_key) = client_state
        .finish(
            &ke2,
            &h(vector1::CONTEXT),
            &h(vector1::SERVER_IDENTITY),
            &h(vector1::CLIENT_IDENTITY),
        )
        .unwrap();

    assert_eq!(hex::encode(ke3.serialize()), vector1::KE3_HEX);
    assert_eq!(
        hex::encode(client_session_key.as_bytes()),
        vector1::SESSION_KEY
    );
    assert_eq!(hex::encode(&client_export_key), vector1::EXPORT_KEY);

    // Server login finish
    let server_session_key = server_state.finish(&ke3).unwrap();
    assert_eq!(
        hex::encode(server_session_key.as_bytes()),
        vector1::SESSION_KEY
    );
}

// ==========================================================================
// Tests using vector 2 (explicit identities)
// ==========================================================================

#[test]
fn test_vector2_registration_record() {
    let password = h(vector2::PASSWORD);
    let blind = h(vector2::BLIND_REGISTRATION);
    let mut rng = SequentialRng::from_single(&blind);

    let (request, state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut rng).unwrap();

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector2::OPRF_SEED),
        h(vector2::SERVER_PRIVATE_KEY),
        h(vector2::SERVER_PUBLIC_KEY),
    );

    let response = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &request,
        &h(vector2::CREDENTIAL_ID),
    )
    .unwrap();

    let (record, export_key) = state
        .finish_with_nonce(
            &response,
            &h(vector2::SERVER_IDENTITY),
            &h(vector2::CLIENT_IDENTITY),
            &h(vector2::ENVELOPE_NONCE),
        )
        .unwrap();

    assert_eq!(
        hex::encode(record.serialize()),
        vector2::REGISTRATION_UPLOAD
    );
    assert_eq!(hex::encode(&export_key), vector2::EXPORT_KEY);
}

#[test]
fn test_vector2_full_login() {
    // Registration
    let password = h(vector2::PASSWORD);
    let blind_reg = h(vector2::BLIND_REGISTRATION);
    let mut reg_rng = SequentialRng::from_single(&blind_reg);

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new_with_key(
        h(vector2::OPRF_SEED),
        h(vector2::SERVER_PRIVATE_KEY),
        h(vector2::SERVER_PUBLIC_KEY),
    );

    let (req, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(&password, &mut reg_rng).unwrap();

    let reg_resp = ServerRegistration::<OpaqueRistretto255Sha512>::start(
        &setup,
        &req,
        &h(vector2::CREDENTIAL_ID),
    )
    .unwrap();

    let (record, _) = reg_state
        .finish_with_nonce(
            &reg_resp,
            &h(vector2::SERVER_IDENTITY),
            &h(vector2::CLIENT_IDENTITY),
            &h(vector2::ENVELOPE_NONCE),
        )
        .unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    // Client login start
    let blind_login = h(vector2::BLIND_LOGIN);
    let mut blind_rng = SequentialRng::from_single(&blind_login);

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start_with_blind_and_nonce_and_seed(
            &password,
            &mut blind_rng,
            &h(vector2::CLIENT_NONCE),
            &h(vector2::CLIENT_KEYSHARE_SEED),
        )
        .unwrap();

    assert_eq!(hex::encode(ke1.serialize()), vector2::KE1_HEX);

    // Server login start
    let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start_with_nonce_and_seed(
        &setup,
        &record,
        &ke1,
        &h(vector2::CREDENTIAL_ID),
        &h(vector2::CONTEXT),
        &h(vector2::SERVER_IDENTITY),
        &h(vector2::CLIENT_IDENTITY),
        &h(vector2::SERVER_NONCE),
        &h(vector2::SERVER_KEYSHARE_SEED),
        &h(vector2::MASKING_NONCE),
    )
    .unwrap();

    assert_eq!(hex::encode(ke2.serialize()), vector2::KE2_HEX);

    // Client login finish
    let (ke3, client_session_key, client_export_key) = client_state
        .finish(
            &ke2,
            &h(vector2::CONTEXT),
            &h(vector2::SERVER_IDENTITY),
            &h(vector2::CLIENT_IDENTITY),
        )
        .unwrap();

    assert_eq!(hex::encode(ke3.serialize()), vector2::KE3_HEX);
    assert_eq!(
        hex::encode(client_session_key.as_bytes()),
        vector2::SESSION_KEY
    );
    assert_eq!(hex::encode(&client_export_key), vector2::EXPORT_KEY);

    // Server login finish
    let server_session_key = server_state.finish(&ke3).unwrap();
    assert_eq!(
        hex::encode(server_session_key.as_bytes()),
        vector2::SESSION_KEY
    );
}

// ==========================================================================
// Error / roundtrip tests
// ==========================================================================

#[test]
fn test_full_roundtrip_random() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"correct horse battery staple";

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();

    let (record, export_key_reg) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup,
        &record,
        &ke1,
        b"user123",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    let (ke3, client_session_key, export_key_login) = client_state
        .finish(&ke2, b"test-context", b"", b"")
        .unwrap();

    let server_session_key = server_state.finish(&ke3).unwrap();

    assert_eq!(client_session_key, server_session_key);
    assert_eq!(export_key_reg, export_key_login);
}

#[test]
fn test_wrong_password() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password-A", &mut rng).unwrap();

    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();

    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password-B", &mut rng).unwrap();

    let (ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user123", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    let result = client_state.finish(&ke2, b"ctx", b"", b"");
    assert!(matches!(result, Err(OpaqueError::EnvelopeRecoveryError)));
}

#[test]
fn test_tampered_server_mac() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();

    let (mut ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user123", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    ke2.server_mac[0] ^= 0xff;

    let result = client_state.finish(&ke2, b"ctx", b"", b"");
    assert!(matches!(
        result,
        Err(OpaqueError::ServerAuthenticationError)
    ));
}

#[test]
fn test_tampered_client_mac() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();

    let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user123", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    let (mut ke3, _, _) = client_state.finish(&ke2, b"ctx", b"", b"").unwrap();

    ke3.client_mac[0] ^= 0xff;

    let result = server_state.finish(&ke3);
    assert!(matches!(
        result,
        Err(OpaqueError::ClientAuthenticationError)
    ));
}

// ==========================================================================
// Fake credential response (user enumeration protection) tests
// ==========================================================================

#[test]
fn test_fake_credential_response() {
    use pakery_opaque::messages::CredentialResponse;

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"some password";

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (ke1, _client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let (fake_ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start_fake(
        &setup,
        &ke1,
        b"nonexistent_user",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    let expected_size = OpaqueRistretto255Sha512::NOE
        + OpaqueRistretto255Sha512::NN
        + CredentialResponse::size::<OpaqueRistretto255Sha512>()
        + OpaqueRistretto255Sha512::NN
        + OpaqueRistretto255Sha512::NPK
        + OpaqueRistretto255Sha512::NM;
    assert_eq!(fake_ke2.serialize().len(), expected_size);
}

#[test]
fn test_fake_credential_client_fails() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"some password";

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let (fake_ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start_fake(
        &setup,
        &ke1,
        b"nonexistent_user",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    let result = client_state.finish(&fake_ke2, b"test-context", b"", b"");
    assert!(matches!(result, Err(OpaqueError::EnvelopeRecoveryError)));
}

/// `KE2::deserialize` checks this length, but the fields are public.
#[test]
fn a_ke2_whose_masked_response_has_another_length_is_refused() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();
    for (cut, add) in [(1, 0), (0, 1), (usize::MAX, 0)] {
        let (ke1, client) =
            ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
        let (mut ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start_fake(
            &setup, &ke1, b"user", b"", b"", b"", &mut rng,
        )
        .unwrap();
        let len = ke2.masked_response.len();
        ke2.masked_response.truncate(len.saturating_sub(cut));
        ke2.masked_response.extend(vec![0; add]);
        assert!(matches!(
            client.finish(&ke2, b"", b"", b""),
            Err(OpaqueError::DeserializationError)
        ));
    }
}

// ==========================================================================
// Argon2id ciphersuite tests
// ==========================================================================

#[cfg(feature = "argon2")]
mod argon2_tests {
    use super::*;
    use pakery_crypto::{HkdfSha512, HmacSha512, Ristretto255Oprf, Sha512Hash};

    /// The ready-made suite, which the documentation names for production.
    type OpaqueRistretto255Sha512Argon2 = pakery_crypto::OpaqueRistretto255Argon2;

    /// The RFC has no vectors with Argon2id. So pin that each Argon2id suite is the
    /// suite its vectors run on, with another KSF, and which one. With the identity
    /// KSF in its place, every other test would pass.
    #[test]
    fn the_argon2id_suites_differ_from_the_tested_ones_only_in_the_ksf() {
        use core::any::TypeId;

        fn all_but_the_ksf<C: OpaqueCiphersuite>() -> ([TypeId; 5], [usize; 9]) {
            (
                [
                    TypeId::of::<C::Hash>(),
                    TypeId::of::<C::Kdf>(),
                    TypeId::of::<C::Mac>(),
                    TypeId::of::<C::Dh>(),
                    TypeId::of::<C::Oprf>(),
                ],
                [
                    C::NN,
                    C::NSEED,
                    C::NOE,
                    C::NOK,
                    C::NM,
                    C::NH,
                    C::NPK,
                    C::NSK,
                    C::NX,
                ],
            )
        }
        fn check<Argon2id: OpaqueCiphersuite, Tested: OpaqueCiphersuite>() {
            assert_eq!(all_but_the_ksf::<Argon2id>(), all_but_the_ksf::<Tested>());
            assert_eq!(
                TypeId::of::<Argon2id::Ksf>(),
                TypeId::of::<pakery_crypto::Argon2idKsf>()
            );
        }
        check::<
            pakery_crypto::OpaqueRistretto255Argon2,
            pakery_crypto::OpaqueRistretto255Unstretched,
        >();
        #[cfg(feature = "p256")]
        check::<pakery_crypto::OpaqueP256Argon2, pakery_crypto::OpaqueP256Unstretched>();
    }

    /// A ciphersuite whose KSF returns something other than `Nh` bytes must
    /// fail, not silently derive a different `randomized_pwd`.
    ///
    /// This replaces the `0.5.0` wiring test, which asserted that each
    /// shipped Argon2id suite was paired with the KSF alias of the matching
    /// length. Since `0.6.0` there is only one alias and `pakery-opaque`
    /// passes `NH` to `Ksf::stretch`, so that pairing no longer exists to be
    /// got wrong — and the test that pinned it would now assert that
    /// `stretch(_, NH)` returns `NH` bytes, which is a tautology.
    ///
    /// What is left to pin is the half the type system cannot reach: an
    /// implementation that ignores the length it was handed. That is the only
    /// remaining way to reproduce the pre-`0.5.0` P-256 defect, and it is the
    /// shape every hand-written KSF downstream can still take. The suite
    /// below is the shipped ristretto255 Argon2id suite with exactly one
    /// thing changed.
    #[test]
    fn wrong_length_ksf_is_rejected_rather_than_silently_used() {
        /// Minimal Argon2id cost: the property under test is the length, and
        /// it is cost-independent — so this keeps the case at ~0 ms in a
        /// binary that `cargo-mutants` reruns for every mutant.
        struct CheapCost;
        impl pakery_crypto::ksf::Argon2Params for CheapCost {
            const M_COST: u32 = 8;
            const T_COST: u32 = 1;
            const P_COST: u32 = 1;
        }

        /// A real Argon2id KSF that stretches to 32 bytes whatever it is
        /// asked for — which is what `OpaqueP256Argon2` effectively did
        /// before `0.5.0`, in reverse.
        struct WrongLengthKsf;

        impl pakery_core::crypto::Ksf for WrongLengthKsf {
            fn stretch(
                input: &[u8],
                _output_len: usize,
            ) -> Result<zeroize::Zeroizing<Vec<u8>>, pakery_core::PakeError> {
                let mut out =
                    pakery_crypto::ksf::Argon2idKsfWithParams::<CheapCost>::stretch(input, 32)?;
                assert_eq!(out.len(), 32, "the KSF under test must ignore output_len");
                Ok(core::mem::take(&mut out))
            }
        }

        struct WrongLengthSuite;

        impl OpaqueCiphersuite for WrongLengthSuite {
            type Hash = Sha512Hash;
            type Kdf = HkdfSha512;
            type Mac = HmacSha512;
            type Dh = Ristretto255Dh;
            type Oprf = Ristretto255Oprf;
            type Ksf = WrongLengthKsf;

            const NOE: usize = 32;
            const NOK: usize = 32;
            const NM: usize = 64;
            const NH: usize = 64;
            const NPK: usize = 32;
            const NSK: usize = 32;
            const NX: usize = 64;
        }

        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let setup = ServerSetup::<WrongLengthSuite>::new(&mut rng).unwrap();
        let (reg_request, reg_state) =
            ClientRegistration::<WrongLengthSuite>::start(b"password", &mut rng).unwrap();
        let reg_response =
            ServerRegistration::<WrongLengthSuite>::start(&setup, &reg_request, b"user123")
                .unwrap();

        let result = reg_state.finish(&reg_response, b"", b"", &mut rng);

        match result {
            Err(OpaqueError::InternalError(msg)) => assert!(
                msg.contains("T = Nh"),
                "rejected for the wrong reason: {msg}"
            ),
            Err(other) => panic!("rejected for the wrong reason: {other}"),
            Ok(_) => panic!(
                "a KSF stretching to 32 bytes against NH = 64 produced a registration record; \
                 RFC 9807 §7 specifies T = Nh and the mismatch must not be silent"
            ),
        }
    }

    /// Same-implementation round-trip. Blind by construction to any KSF
    /// parameter applied symmetrically — see the test above and
    /// `differential_opaque.rs` for what covers that.
    #[test]
    fn test_argon2_roundtrip() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let password = b"correct horse battery staple";

        let setup = ServerSetup::<OpaqueRistretto255Sha512Argon2>::new(&mut rng).unwrap();

        let (reg_request, reg_state) =
            ClientRegistration::<OpaqueRistretto255Sha512Argon2>::start(password, &mut rng)
                .unwrap();

        let reg_response = ServerRegistration::<OpaqueRistretto255Sha512Argon2>::start(
            &setup,
            &reg_request,
            b"user123",
        )
        .unwrap();

        let (record, export_key_reg) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
        let record = ServerRegistration::<OpaqueRistretto255Sha512Argon2>::finish(record).unwrap();

        let (ke1, client_state) =
            ClientLogin::<OpaqueRistretto255Sha512Argon2>::start(password, &mut rng).unwrap();

        let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512Argon2>::start(
            &setup,
            &record,
            &ke1,
            b"user123",
            b"test-context",
            b"",
            b"",
            &mut rng,
        )
        .unwrap();

        let (ke3, client_session_key, export_key_login) = client_state
            .finish(&ke2, b"test-context", b"", b"")
            .unwrap();

        let server_session_key = server_state.finish(&ke3).unwrap();

        assert_eq!(client_session_key, server_session_key);
        assert_eq!(export_key_reg, export_key_login);
    }

    #[test]
    fn test_argon2_wrong_password() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

        let setup = ServerSetup::<OpaqueRistretto255Sha512Argon2>::new(&mut rng).unwrap();

        let (reg_request, reg_state) =
            ClientRegistration::<OpaqueRistretto255Sha512Argon2>::start(b"password-A", &mut rng)
                .unwrap();

        let reg_response = ServerRegistration::<OpaqueRistretto255Sha512Argon2>::start(
            &setup,
            &reg_request,
            b"user123",
        )
        .unwrap();

        let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
        let record = ServerRegistration::<OpaqueRistretto255Sha512Argon2>::finish(record).unwrap();

        let (ke1, client_state) =
            ClientLogin::<OpaqueRistretto255Sha512Argon2>::start(b"password-B", &mut rng).unwrap();

        let (ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512Argon2>::start(
            &setup, &record, &ke1, b"user123", b"ctx", b"", b"", &mut rng,
        )
        .unwrap();

        let result = client_state.finish(&ke2, b"ctx", b"", b"");
        assert!(matches!(result, Err(OpaqueError::EnvelopeRecoveryError)));
    }
}

// ==========================================================================
// Fake KE2 size consistency (user enumeration resistance)
// ==========================================================================

#[test]
fn test_start_fake_ke2_size_matches_real() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"test password";

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    // Register
    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    // Client login start
    let (ke1, _client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    // Real KE2
    let (real_ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup,
        &record,
        &ke1,
        b"user123",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    // Fake KE2 (non-existent user)
    let (fake_ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start_fake(
        &setup,
        &ke1,
        b"nonexistent_user",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    let real_serialized = real_ke2.serialize();
    let fake_serialized = fake_ke2.serialize();

    // Total serialized size must match (critical for user enumeration resistance)
    assert_eq!(
        real_serialized.len(),
        fake_serialized.len(),
        "Fake KE2 must be same total size as real KE2"
    );

    // Individual field sizes must match
    assert_eq!(
        real_ke2.evaluated_message.len(),
        fake_ke2.evaluated_message.len(),
        "evaluated_message size mismatch"
    );
    assert_eq!(
        real_ke2.masking_nonce.len(),
        fake_ke2.masking_nonce.len(),
        "masking_nonce size mismatch"
    );
    assert_eq!(
        real_ke2.masked_response.len(),
        fake_ke2.masked_response.len(),
        "masked_response size mismatch"
    );
    assert_eq!(
        real_ke2.server_nonce.len(),
        fake_ke2.server_nonce.len(),
        "server_nonce size mismatch"
    );
    assert_eq!(
        real_ke2.server_keyshare.len(),
        fake_ke2.server_keyshare.len(),
        "server_keyshare size mismatch"
    );
    assert_eq!(
        real_ke2.server_mac.len(),
        fake_ke2.server_mac.len(),
        "server_mac size mismatch"
    );
}

// ==========================================================================
// Empty password edge case
// ==========================================================================

#[test]
fn test_empty_password_roundtrip() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"";

    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user123")
            .unwrap();

    let (record, export_key_reg) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut rng).unwrap();

    let (ke2, server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup,
        &record,
        &ke1,
        b"user123",
        b"test-context",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    let (ke3, client_session_key, export_key_login) = client_state
        .finish(&ke2, b"test-context", b"", b"")
        .unwrap();

    let server_session_key = server_state.finish(&ke3).unwrap();

    assert_eq!(
        client_session_key, server_session_key,
        "Empty password must produce matching session keys"
    );
    assert_eq!(
        export_key_reg, export_key_login,
        "Export keys must match with empty password"
    );
}

// ==========================================================================
// Deterministic replay (fixed randomness produces identical outputs)
// ==========================================================================

#[test]
fn test_deterministic_replay() {
    let password = b"replay-test-password";

    // Build a setup from fixed seed
    let setup_seed: Vec<Vec<u8>> = vec![
        vec![0x01; 32], // oprf_seed
        vec![0x02; 32], // server keypair seed
    ];
    let mut setup_rng = SequentialRng::new(setup_seed.clone());
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut setup_rng).unwrap();

    // Fixed registration randomness: blind_rng, finish_rng (nonce + seed)
    let reg_blind = vec![0x10; 32];
    let reg_nonce = vec![0x11; 32];
    let reg_seed = vec![0x12; 32];

    // Fixed login client randomness: blind_rng (feeds blind, nonce, seed sequentially)
    let login_client_chunks = vec![
        vec![0x20; 32], // blind
        vec![0x21; 32], // nonce
        vec![0x22; 32], // seed
    ];

    // Fixed login server randomness: nonce, seed, masking_nonce
    let login_server_nonce = vec![0x30; 32];
    let login_server_seed = vec![0x31; 32];
    let login_server_masking = vec![0x32; 32];

    // --- Run 1 ---
    let mut reg_rng1 = SequentialRng::from_single(&reg_blind);
    let (reg_request1, reg_state1) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(password, &mut reg_rng1).unwrap();

    let reg_response1 =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request1, b"user1")
            .unwrap();

    let mut finish_rng1 = SequentialRng::new(vec![reg_nonce.clone(), reg_seed.clone()]);
    let (record1, _) = reg_state1
        .finish(&reg_response1, b"", b"", &mut finish_rng1)
        .unwrap();
    let record1 = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record1).unwrap();

    let mut login_rng1 = SequentialRng::new(login_client_chunks.clone());
    let (ke1_1, client_state1) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut login_rng1).unwrap();

    let (ke2_1, server_state1) =
        ServerLogin::<OpaqueRistretto255Sha512>::start_with_nonce_and_seed(
            &setup,
            &record1,
            &ke1_1,
            b"user1",
            b"ctx",
            b"",
            b"",
            &login_server_nonce,
            &login_server_seed,
            &login_server_masking,
        )
        .unwrap();

    let (ke3_1, session_key1, _) = client_state1.finish(&ke2_1, b"ctx", b"", b"").unwrap();
    let server_key1 = server_state1.finish(&ke3_1).unwrap();

    // --- Run 2 (same randomness) ---
    let mut reg_rng2 = SequentialRng::from_single(&reg_blind);
    let (reg_request2, reg_state2) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(password, &mut reg_rng2).unwrap();

    let reg_response2 =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request2, b"user1")
            .unwrap();

    let mut finish_rng2 = SequentialRng::new(vec![reg_nonce.clone(), reg_seed.clone()]);
    let (record2, _) = reg_state2
        .finish(&reg_response2, b"", b"", &mut finish_rng2)
        .unwrap();
    let record2 = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record2).unwrap();

    let mut login_rng2 = SequentialRng::new(login_client_chunks.clone());
    let (ke1_2, client_state2) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(password, &mut login_rng2).unwrap();

    let (ke2_2, server_state2) =
        ServerLogin::<OpaqueRistretto255Sha512>::start_with_nonce_and_seed(
            &setup,
            &record2,
            &ke1_2,
            b"user1",
            b"ctx",
            b"",
            b"",
            &login_server_nonce,
            &login_server_seed,
            &login_server_masking,
        )
        .unwrap();

    let (ke3_2, session_key2, _) = client_state2.finish(&ke2_2, b"ctx", b"", b"").unwrap();
    let server_key2 = server_state2.finish(&ke3_2).unwrap();

    // Verify determinism
    assert_eq!(
        ke1_1.serialize(),
        ke1_2.serialize(),
        "KE1 must be deterministic"
    );
    assert_eq!(
        ke2_1.serialize(),
        ke2_2.serialize(),
        "KE2 must be deterministic"
    );
    assert_eq!(
        ke3_1.client_mac, ke3_2.client_mac,
        "KE3 must be deterministic"
    );
    assert_eq!(
        session_key1, session_key2,
        "Client session keys must be deterministic"
    );
    assert_eq!(
        server_key1, server_key2,
        "Server session keys must be deterministic"
    );
}

// ==========================================================================
// KE2 field tampering — corrupted components must cause authentication failure
// ==========================================================================

#[test]
fn test_tampered_ke2_evaluated_message() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let (mut ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    // Corrupt the OPRF evaluated message — this changes the password hash
    ke2.evaluated_message[0] ^= 0x01;

    let result = client_state.finish(&ke2, b"ctx", b"", b"");
    assert!(
        result.is_err(),
        "corrupted evaluated_message must cause authentication failure"
    );
}

#[test]
fn test_tampered_ke2_masked_response() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let (mut ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    // Corrupt the masked response — this corrupts the envelope/credentials
    ke2.masked_response[0] ^= 0x01;

    let result = client_state.finish(&ke2, b"ctx", b"", b"");
    assert!(
        result.is_err(),
        "corrupted masked_response must cause authentication failure"
    );
}

#[test]
fn test_tampered_ke2_server_keyshare() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let (mut ke2, _) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup, &record, &ke1, b"user", b"ctx", b"", b"", &mut rng,
    )
    .unwrap();

    // Corrupt server ephemeral public key — changes 3-DH shared secret
    ke2.server_keyshare[0] ^= 0x01;

    let result = client_state.finish(&ke2, b"ctx", b"", b"");
    assert!(
        result.is_err(),
        "corrupted server_keyshare must cause authentication failure"
    );
}

#[test]
fn test_context_mismatch_fails() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let setup = ServerSetup::<OpaqueRistretto255Sha512>::new(&mut rng).unwrap();

    let (reg_request, reg_state) =
        ClientRegistration::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let reg_response =
        ServerRegistration::<OpaqueRistretto255Sha512>::start(&setup, &reg_request, b"user")
            .unwrap();
    let (record, _) = reg_state.finish(&reg_response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<OpaqueRistretto255Sha512>::finish(record).unwrap();

    let (ke1, client_state) =
        ClientLogin::<OpaqueRistretto255Sha512>::start(b"password", &mut rng).unwrap();
    let (ke2, _server_state) = ServerLogin::<OpaqueRistretto255Sha512>::start(
        &setup,
        &record,
        &ke1,
        b"user",
        b"server-ctx",
        b"",
        b"",
        &mut rng,
    )
    .unwrap();

    // Client uses different context than server
    let result = client_state.finish(&ke2, b"client-ctx", b"", b"");
    assert!(
        matches!(result, Err(OpaqueError::ServerAuthenticationError)),
        "context mismatch must cause server authentication failure"
    );
}
