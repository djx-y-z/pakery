//! Negative-vector sweep for OPAQUE, SPAKE2, SPAKE2+ and the RFC 9497
//! VOPRF / POPRF (see SECURITY_TESTING.md, "Negative test vectors").
//!
//! RFC 9807 (OPAQUE), RFC 9382 (SPAKE2) and RFC 9383 (SPAKE2+) ship no
//! negative test vectors, so `vectors/negative_vectors.json` carries
//! home-grown known-bad inputs constructed from the group specifications:
//!
//! - ristretto255 invalid point encodings: RFC 9496 appendix A.2 (the
//!   complete list of encodings that MUST be rejected);
//! - P-256 invalid point encodings: SEC1 violations, including Y_i1 from
//!   draft-irtf-cfrg-cpace-21 appendix B.5.11 (testvectors.json at
//!   https://github.com/cfrg/draft-irtf-cfrg-cpace, commit
//!   8fb4056e1b9201927d9f651b9970d9d5660c7892);
//! - scalars: zero and non-canonical (>= group order) encodings.
//!
//! Every invalid encoding must be rejected by every entry point that
//! consumes attacker-controlled bytes:
//!
//! - `CpaceGroup::from_bytes` and `CpaceGroup::scalar_from_bytes` (both groups);
//! - `DhGroup::diffie_hellman` (bad peer public key, bad/zero secret
//!   scalar) and `DhGroup::validate_public_key`, which must refuse the same
//!   public keys;
//! - `Oprf::server_evaluate` (bad blinded element, bad/zero OPRF key) and
//!   `OprfClientState::finalize` (bad evaluated element);
//! - the VOPRF / POPRF types of both suites: the client's public key, the
//!   server's secret key, blinded elements (single and in a batch), evaluated
//!   elements (single and in a batch), and the proof's two scalars — where a
//!   non-canonical scalar is a deserialization error and a zero one a
//!   verification failure, RFC 9497 §4 allowing `[0, p - 1]`;
//! - SPAKE2 `finish` on both parties (bad peer share);
//! - SPAKE2+ `Verifier::start` (bad prover share, bad stored `L`) and
//!   `Prover::finish` (bad verifier share);
//! - both of these again with a valid share that makes a shared element the
//!   identity, which only a peer that knows the password scalar can do;
//! - OPAQUE registration and login step functions (bad blinded/evaluated
//!   elements and bad key shares inside otherwise-valid messages, plus a
//!   bad client public key in an upload and in a stored record).
//!
//! Identity ("neutral element") encodings are *valid* encodings, so
//! `from_bytes` may accept them — but every protocol entry point must
//! still abort on them (small-subgroup/identity defense).
//!
//! The exact error is checked, not only that there is one: a run that goes on
//! with a bad element ends in an error too, when the MACs differ.

use pakery_core::crypto::{CpaceGroup, DhGroup, Oprf, OprfClientState};
use pakery_core::PakeError;
use pakery_opaque::OpaqueError;
use serde::Deserialize;

#[derive(Deserialize)]
struct Entry {
    name: String,
    hex: String,
    reason: String,
}

#[derive(Deserialize)]
struct GroupVectors {
    identity_point: Entry,
    invalid_points: Vec<Entry>,
    non_canonical_scalars: Vec<Entry>,
    zero_scalar: Entry,
}

#[derive(Deserialize)]
struct VectorFile {
    ristretto255: GroupVectors,
    #[cfg(feature = "p256")]
    p256: GroupVectors,
}

fn vectors() -> VectorFile {
    serde_json::from_str(include_str!("../vectors/negative_vectors.json"))
        .expect("negative_vectors.json must parse")
}

fn h(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("valid hex")
}

/// All bad point encodings: the invalid ones plus the identity encoding.
/// Both classes must be rejected by protocol-level entry points.
fn bad_points(v: &GroupVectors) -> impl Iterator<Item = &Entry> {
    v.invalid_points
        .iter()
        .chain(core::iter::once(&v.identity_point))
}

/// The error for a bad element that the peer sent, by the contract of `CpaceGroup`,
/// `DhGroup` and `Oprf`, and of SPAKE2 and SPAKE2+. `len` is the length of an element: on
/// P-256 the identity has another, so there it does not decode at all.
fn assert_peer_error<T>(
    result: Result<T, PakeError>,
    e: &Entry,
    v: &GroupVectors,
    len: usize,
    what: &str,
) {
    let identity = e.hex == v.identity_point.hex && h(&e.hex).len() == len;
    match result.err() {
        Some(PakeError::IdentityPoint) if identity => {}
        Some(PakeError::InvalidPoint) if !identity => {}
        got => panic!("{what} must reject {}: {} (got {got:?})", e.name, e.reason),
    }
}

/// All bad scalar encodings: non-canonical ones plus zero.
fn bad_scalars(v: &GroupVectors) -> impl Iterator<Item = &Entry> {
    v.non_canonical_scalars
        .iter()
        .chain(core::iter::once(&v.zero_scalar))
}

// --- Group decoding ---

fn sweep_group_decode<G: CpaceGroup>(v: &GroupVectors) {
    for e in &v.invalid_points {
        let error = G::from_bytes(&h(&e.hex)).err();
        assert!(
            matches!(error, Some(PakeError::InvalidPoint)),
            "from_bytes must reject {}: {} (got {error:?})",
            e.name,
            e.reason
        );
    }
    for len in [0, 32, 63, 65, 128] {
        let bytes = vec![1; len];
        for error in [
            G::scalar_from_wide_bytes(&bytes).err(),
            G::from_uniform_bytes(&bytes).err(),
        ] {
            assert!(
                matches!(error, Some(PakeError::InvalidInput(_))),
                "{len} bytes instead of 64 (got {error:?})"
            );
        }
    }
    for e in bad_scalars(v) {
        let error = G::scalar_from_bytes(&h(&e.hex)).err();
        assert!(
            matches!(error, Some(PakeError::InvalidInput(_))),
            "scalar_from_bytes must reject {}: {} (got {error:?})",
            e.name,
            e.reason
        );
    }
    // The identity encoding may decode, but never to a non-identity point.
    if let Ok(p) = G::from_bytes(&h(&v.identity_point.hex)) {
        assert!(
            p.is_identity(),
            "{} must decode to the identity if it decodes at all",
            v.identity_point.name
        );
    }
}

// --- Diffie-Hellman ---

fn sweep_dh<D: DhGroup>(v: &GroupVectors) {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let (sk, pk) = D::generate_keypair(&mut rng).expect("keypair");

    // OPAQUE checks a key once, and relies on `diffie_hellman` accepting it at
    // every login afterwards.
    D::validate_public_key(&pk).expect("a good key");
    D::diffie_hellman(&sk, &pk).expect("a good key");
    let shorter = &pk[..pk.len() - 1];
    let longer = [&pk[..], &[0]].concat();
    for bad in [&[], shorter, &longer] {
        assert!(matches!(
            D::validate_public_key(bad),
            Err(PakeError::InvalidPoint)
        ));
        assert!(matches!(
            D::diffie_hellman(&sk, bad),
            Err(PakeError::InvalidPoint)
        ));
    }
    for e in bad_points(v) {
        let result = D::validate_public_key(&h(&e.hex));
        assert_peer_error(result, e, v, D::PK_LEN, "validate_public_key");
        let result = D::diffie_hellman(&sk, &h(&e.hex));
        assert_peer_error(result, e, v, D::PK_LEN, "diffie_hellman");
    }
    for e in bad_scalars(v) {
        // The peer's key is fine, so the error must not blame it. A product
        // with zero is the identity whatever the peer sent.
        assert!(
            matches!(
                D::diffie_hellman(&h(&e.hex), &pk),
                Err(PakeError::InvalidInput(_))
            ),
            "diffie_hellman must reject secret scalar {}: {}",
            e.name,
            e.reason
        );
    }
}

// --- OPRF ---

fn sweep_oprf<O: Oprf>(v: &GroupVectors) {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let oprf_key = O::derive_key(&[0x07; 32], b"negative-vector-sweep").expect("OPRF key");
    let (state, blinded) = O::client_blind(b"password", &mut rng).expect("blind");

    for e in bad_points(v) {
        let result = O::server_evaluate(&oprf_key, &h(&e.hex));
        assert_peer_error(result, e, v, O::ELEMENT_LEN, "server_evaluate");
        let result = state.finalize(b"password", &h(&e.hex));
        assert_peer_error(result, e, v, O::ELEMENT_LEN, "client finalize");
    }
    for e in bad_scalars(v) {
        assert!(
            matches!(
                O::server_evaluate(&h(&e.hex), &blinded),
                Err(PakeError::InvalidInput(_))
            ),
            "server_evaluate must reject OPRF key {}: {}",
            e.name,
            e.reason
        );
    }
}

// --- RFC 9497 VOPRF / POPRF ---

macro_rules! sweep_verifiable {
    ($name:ident, server: $server:ty, client: $client:ty, info: [$($info:expr)?] $(,)?) => {
        fn $name(v: &GroupVectors) {
            use pakery_crypto::VoprfError;
            let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
            let server = <$server>::derive(&[0x07; 32], b"negative-vector-sweep").expect("key");
            let client = <$client>::new(&server.public_key()).expect("public key");
            let (state, blinded) = client.blind(b"password", $($info,)? &mut rng).expect("blind");
            let (evaluated, proof) = server
                .blind_evaluate(&blinded, $($info,)? &mut rng)
                .expect("evaluate");
            // A batch of two, whose second evaluated element is replaced below;
            // the untouched batch finalizes, so a rejection is the bad element's.
            let batch_inputs = [b"password".as_slice(), b"second input".as_slice()];
            let mut batch_states = Vec::new();
            let mut batch_blinded = Vec::new();
            for input in batch_inputs {
                let (state, blinded) = client.blind(input, $($info,)? &mut rng).expect("blind");
                batch_states.push(state);
                batch_blinded.push(blinded);
            }
            let (batch_evaluated, batch_proof) = server
                .blind_evaluate_batch(&batch_blinded, $($info,)? &mut rng)
                .expect("evaluate batch");
            client
                .finalize_batch(
                    &batch_states,
                    &batch_inputs,
                    $($info,)?
                    &batch_evaluated,
                    &batch_proof,
                )
                .expect("the untouched batch finalizes");

            for e in bad_points(v) {
                let bad = h(&e.hex);
                let ctx = |what: &str| format!("{what} must reject {}: {}", e.name, e.reason);
                assert_eq!(<$client>::new(&bad).unwrap_err(), VoprfError::Deserialize, "{}", ctx("Client::new"));
                assert_eq!(
                    server.blind_evaluate(&bad, $($info,)? &mut rng).unwrap_err(),
                    VoprfError::Deserialize,
                    "{}",
                    ctx("blind_evaluate")
                );
                assert_eq!(
                    server
                        .blind_evaluate_batch(&[blinded.as_slice(), &bad], $($info,)? &mut rng)
                        .unwrap_err(),
                    VoprfError::Deserialize,
                    "{}",
                    ctx("blind_evaluate_batch")
                );
                assert_eq!(
                    client.finalize(&state, b"password", $($info,)? &bad, &proof).unwrap_err(),
                    VoprfError::Deserialize,
                    "{}",
                    ctx("finalize")
                );
                assert_eq!(
                    client
                        .finalize_batch(
                            &batch_states,
                            &batch_inputs,
                            $($info,)?
                            &[batch_evaluated[0].as_slice(), bad.as_slice()],
                            &batch_proof,
                        )
                        .unwrap_err(),
                    VoprfError::Deserialize,
                    "{}",
                    ctx("finalize_batch")
                );
            }
            for e in bad_scalars(v) {
                assert_eq!(
                    <$server>::from_secret_key(&h(&e.hex)).unwrap_err(),
                    VoprfError::Deserialize,
                    "from_secret_key must reject {}: {}",
                    e.name,
                    e.reason
                );
            }
            for e in &v.non_canonical_scalars {
                let bad = h(&e.hex);
                for half in [0..32, 32..64] {
                    let mut tampered = proof;
                    tampered[half].copy_from_slice(&bad);
                    assert_eq!(
                        client.finalize(&state, b"password", $($info,)? &evaluated, &tampered).unwrap_err(),
                        VoprfError::Deserialize,
                        "a proof scalar {} must not deserialize: {}",
                        e.name,
                        e.reason
                    );
                }
            }
            let zero = h(&v.zero_scalar.hex);
            for half in [0..32, 32..64] {
                let mut tampered = proof;
                tampered[half].copy_from_slice(&zero);
                assert_eq!(
                    client.finalize(&state, b"password", $($info,)? &evaluated, &tampered).unwrap_err(),
                    VoprfError::Verify,
                    "a zero proof scalar deserializes (RFC 9497 §4) and must fail verification"
                );
            }
        }
    };
}

sweep_verifiable!(
    sweep_ristretto255_voprf,
    server: pakery_crypto::Ristretto255VoprfServer,
    client: pakery_crypto::Ristretto255VoprfClient,
    info: [],
);
sweep_verifiable!(
    sweep_ristretto255_poprf,
    server: pakery_crypto::Ristretto255PoprfServer,
    client: pakery_crypto::Ristretto255PoprfClient,
    info: [b"negative-vector-sweep info"],
);
#[cfg(feature = "p256")]
sweep_verifiable!(
    sweep_p256_voprf,
    server: pakery_crypto::P256VoprfServer,
    client: pakery_crypto::P256VoprfClient,
    info: [],
);
#[cfg(feature = "p256")]
sweep_verifiable!(
    sweep_p256_poprf,
    server: pakery_crypto::P256PoprfServer,
    client: pakery_crypto::P256PoprfClient,
    info: [b"negative-vector-sweep info"],
);

// --- SPAKE2 (RFC 9382) ---

fn sweep_spake2<C: pakery_spake2::Spake2Ciphersuite>(v: &GroupVectors) {
    use pakery_spake2::{PartyA, PartyB, Spake2Error};

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let w = C::Group::scalar_from_wide_bytes(&[0x2a; 64]).expect("w scalar");
    let len = C::M_BYTES.len();

    for e in bad_points(v) {
        let bad = h(&e.hex);

        let (_, state_a) = PartyA::<C>::start(&w, b"alice", b"bob", b"aad", &mut rng).unwrap();
        let result = state_a.finish(&bad).map_err(PakeError::from);
        assert_peer_error(result, e, v, len, "SPAKE2 party A");

        let (_, state_b) = PartyB::<C>::start(&w, b"alice", b"bob", b"aad", &mut rng).unwrap();
        let result = state_b.finish(&bad).map_err(PakeError::from);
        assert_peer_error(result, e, v, len, "SPAKE2 party B");
    }

    // pB = w*N and pA = w*M: K is the identity, whatever the scalar of the
    // party that receives the share.
    let mask = |point| C::Group::from_bytes(point).unwrap().scalar_mul(&w);
    let (_, state_a) = PartyA::<C>::start(&w, b"alice", b"bob", b"aad", &mut rng).unwrap();
    let result = state_a.finish(&mask(C::N_BYTES).to_bytes());
    assert!(matches!(result.err(), Some(Spake2Error::IdentityPoint)));
    let (_, state_b) = PartyB::<C>::start(&w, b"alice", b"bob", b"aad", &mut rng).unwrap();
    let result = state_b.finish(&mask(C::M_BYTES).to_bytes());
    assert!(matches!(result.err(), Some(Spake2Error::IdentityPoint)));
}

// --- SPAKE2+ (RFC 9383) ---

fn sweep_spake2plus<C: pakery_spake2plus::Spake2PlusCiphersuite>(v: &GroupVectors) {
    use pakery_spake2plus::registration::compute_verifier;
    use pakery_spake2plus::{Prover, Spake2PlusError, Verifier};

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let w0 = C::Group::scalar_from_wide_bytes(&[0x2a; 64]).expect("w0 scalar");
    let w1 = C::Group::scalar_from_wide_bytes(&[0x2b; 64]).expect("w1 scalar");
    let l_bytes = compute_verifier::<C>(&w1);
    let context = b"negative-vector-sweep";
    let len = C::M_BYTES.len();
    let (share_p, _) =
        Prover::<C>::start(&w0, &w1, context, b"client", b"server", &mut rng).unwrap();

    for e in bad_points(v) {
        let bad = h(&e.hex);

        // The verifier reads the bad point as the `L` that it stored. That is its
        // own fault, so the error is not the one for a bad share.
        let error =
            Verifier::<C>::start(&share_p, &w0, &bad, context, b"client", b"server", &mut rng)
                .err();
        assert!(
            matches!(error, Some(Spake2PlusError::InvalidInput(_))),
            "SPAKE2+ verifier must reject L {}: {} (got {error:?})",
            e.name,
            e.reason
        );

        // Verifier receives the bad point as the prover's share. It blames the
        // prover, also if the `L` that it stored is bad too.
        for l in [&l_bytes, &bad] {
            let result =
                Verifier::<C>::start(&bad, &w0, l, context, b"client", b"server", &mut rng);
            assert_peer_error(
                result.map_err(PakeError::from),
                e,
                v,
                len,
                "SPAKE2+ verifier",
            );
        }

        // Prover receives the bad point as the verifier's share. It must be
        // rejected before any MAC comparison: with this dummy confirmV, that
        // comparison would give ConfirmationFailed.
        let (_, prover_state) =
            Prover::<C>::start(&w0, &w1, context, b"client", b"server", &mut rng).unwrap();
        let result = prover_state.finish(&bad, &vec![0u8; C::NH]);
        assert_peer_error(result.map_err(PakeError::from), e, v, len, "SPAKE2+ prover");
    }

    // Valid shares that make Z or V the identity. RFC 9383 Section 6 asks to abort
    // on the identity as a share, which the loop above has; these are this crate's
    // own rule.
    let mask = |point| C::Group::from_bytes(point).unwrap().scalar_mul(&w0);
    let zero = C::Group::scalar_from_wide_bytes(&[0; 64]).expect("zero scalar");
    let (share_v, _, _) = Verifier::<C>::start(
        &share_p, &w0, &l_bytes, context, b"client", b"server", &mut rng,
    )
    .unwrap();
    // shareV = w0*N gives Z = V = the identity, and w1 = 0 only V.
    for (w1, share_v) in [(&w1, mask(C::N_BYTES).to_bytes()), (&zero, share_v)] {
        let (_, prover_state) =
            Prover::<C>::start(&w0, w1, context, b"client", b"server", &mut rng).unwrap();
        let result = prover_state.finish(&share_v, &vec![0u8; C::NH]);
        assert!(matches!(result.err(), Some(Spake2PlusError::IdentityPoint)));
    }
    // shareP = w0*M gives only Z = the identity.
    let result = Verifier::<C>::start(
        &mask(C::M_BYTES).to_bytes(),
        &w0,
        &l_bytes,
        context,
        b"client",
        b"server",
        &mut rng,
    );
    assert!(matches!(result.err(), Some(Spake2PlusError::IdentityPoint)));
}

// --- OPAQUE (RFC 9807) ---

/// Everything that is wrong with a message is a deserialization error, and not an
/// error of this party.
fn assert_refused(error: Option<OpaqueError>, what: &str, e: &Entry) {
    assert!(
        matches!(error, Some(OpaqueError::DeserializationError)),
        "OPAQUE {what} {}: {} (got {error:?})",
        e.name,
        e.reason
    );
}

fn sweep_opaque<C: pakery_opaque::OpaqueCiphersuite>(v: &GroupVectors) {
    use pakery_opaque::{
        ClientLogin, ClientRecord, ClientRegistration, RegistrationRecord, ServerLogin,
        ServerRegistration, ServerSetup,
    };

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let password = b"password";
    let cred_id = b"credential-id";
    let context = b"negative-vector-sweep";
    let server_id = b"server";
    let client_id = b"client";

    // Honest registration to obtain a valid record for the login sweeps.
    let setup = ServerSetup::<C>::new(&mut rng).unwrap();
    let (request, reg_state) = ClientRegistration::<C>::start(password, &mut rng).unwrap();
    let response = ServerRegistration::<C>::start(&setup, &request, cred_id).unwrap();
    let (upload, _) = reg_state
        .finish(&response, server_id, client_id, &mut rng)
        .unwrap();
    let record = ServerRegistration::<C>::finish(upload.clone()).unwrap();

    // An upload with a field that is too short or too long.
    let fields: [fn(&mut RegistrationRecord) -> &mut Vec<u8>; 4] = [
        |r| &mut r.client_public_key,
        |r| &mut r.masking_key,
        |r| &mut r.envelope.nonce,
        |r| &mut r.envelope.auth_tag,
    ];
    for field in fields {
        let (mut short, mut long) = (upload.clone(), upload.clone());
        field(&mut short).pop();
        field(&mut long).push(0);
        for bad in [short, long] {
            assert!(matches!(
                ServerRegistration::<C>::finish(bad),
                Err(OpaqueError::DeserializationError)
            ));
        }
    }

    for e in bad_points(v) {
        let bad = h(&e.hex);

        // Registration request with a bad blinded element.
        let (mut req, _) = ClientRegistration::<C>::start(password, &mut rng).unwrap();
        req.blinded_message = bad.clone();
        assert_refused(
            ServerRegistration::<C>::start(&setup, &req, cred_id).err(),
            "server registration must reject blinded element",
            e,
        );

        // Registration response with a bad evaluated element.
        let (req, state) = ClientRegistration::<C>::start(password, &mut rng).unwrap();
        let mut resp = ServerRegistration::<C>::start(&setup, &req, cred_id).unwrap();
        resp.evaluated_message = bad.clone();
        assert_refused(
            state.finish(&resp, server_id, client_id, &mut rng).err(),
            "client registration must reject evaluated element",
            e,
        );

        // Registration response with a bad server public key.
        let (req, state) = ClientRegistration::<C>::start(password, &mut rng).unwrap();
        let mut resp = ServerRegistration::<C>::start(&setup, &req, cred_id).unwrap();
        resp.server_public_key = bad.clone();
        assert_refused(
            state.finish(&resp, server_id, client_id, &mut rng).err(),
            "client registration must reject server public key",
            e,
        );

        // KE1 with a bad blinded element.
        let (mut ke1, _) = ClientLogin::<C>::start(password, &mut rng).unwrap();
        ke1.blinded_message = bad.clone();
        assert_refused(
            ServerLogin::<C>::start(
                &setup, &record, &ke1, cred_id, context, server_id, client_id, &mut rng,
            )
            .err(),
            "server must reject KE1 blinded element",
            e,
        );

        // KE1 with a bad client key share.
        let (mut ke1, _) = ClientLogin::<C>::start(password, &mut rng).unwrap();
        ke1.client_keyshare = bad.clone();
        assert_refused(
            ServerLogin::<C>::start(
                &setup, &record, &ke1, cred_id, context, server_id, client_id, &mut rng,
            )
            .err(),
            "server must reject KE1 client key share",
            e,
        );

        // KE2 with a bad evaluated element.
        let (ke1, client_state) = ClientLogin::<C>::start(password, &mut rng).unwrap();
        let (mut ke2, _) = ServerLogin::<C>::start(
            &setup, &record, &ke1, cred_id, context, server_id, client_id, &mut rng,
        )
        .unwrap();
        ke2.evaluated_message = bad.clone();
        assert_refused(
            client_state
                .finish(&ke2, context, server_id, client_id)
                .err(),
            "client must reject KE2 evaluated element",
            e,
        );

        // KE2 with a bad server key share.
        let (ke1, client_state) = ClientLogin::<C>::start(password, &mut rng).unwrap();
        let (mut ke2, _) = ServerLogin::<C>::start(
            &setup, &record, &ke1, cred_id, context, server_id, client_id, &mut rng,
        )
        .unwrap();
        ke2.server_keyshare = bad.clone();
        assert_refused(
            client_state
                .finish(&ke2, context, server_id, client_id)
                .err(),
            "client must reject KE2 server key share",
            e,
        );

        // Upload with a bad client public key.
        let mut bad_upload = upload.clone();
        bad_upload.client_public_key = bad.clone();
        assert_refused(
            ServerRegistration::<C>::finish(bad_upload.clone()).err(),
            "server registration must reject client public key",
            e,
        );

        // The same key in a stored record, which `restore` does not check. The
        // key feeds the server's 3DH, so a non-canonical encoding must still be
        // rejected (the opaque_flow fuzzer hit this via the SEC1 compact tag: a
        // decompactable 0x05-tag copy of the stored key let a tampered record
        // complete a login with agreeing keys — issue #13). The record is the
        // server's own, so the error is not the one for a bad KE1.
        if bad.len() != C::NPK {
            continue;
        }
        let bad_record = ClientRecord::restore(&bad_upload.serialize()).unwrap();
        let (ke1, _) = ClientLogin::<C>::start(password, &mut rng).unwrap();
        let error = ServerLogin::<C>::start(
            &setup,
            &bad_record,
            &ke1,
            cred_id,
            context,
            server_id,
            client_id,
            &mut rng,
        )
        .err();
        assert!(
            matches!(error, Some(OpaqueError::InvalidInput(_))),
            "OPAQUE server must reject record client public key {}: {} (got {error:?})",
            e.name,
            e.reason
        );
    }
}

// --- Ristretto255 suite ---

#[test]
fn ristretto255_group_decode() {
    sweep_group_decode::<pakery_crypto::Ristretto255Group>(&vectors().ristretto255);
}

#[test]
fn ristretto255_dh() {
    sweep_dh::<pakery_crypto::Ristretto255Dh>(&vectors().ristretto255);
}

#[test]
fn ristretto255_oprf() {
    sweep_oprf::<pakery_crypto::Ristretto255Oprf>(&vectors().ristretto255);
}

#[test]
fn ristretto255_verifiable_oprf() {
    sweep_ristretto255_voprf(&vectors().ristretto255);
    sweep_ristretto255_poprf(&vectors().ristretto255);
}

#[test]
fn ristretto255_spake2() {
    sweep_spake2::<pakery_crypto::Spake2Ristretto255>(&vectors().ristretto255);
}

#[test]
fn ristretto255_spake2plus() {
    sweep_spake2plus::<pakery_crypto::Spake2PlusRistretto255>(&vectors().ristretto255);
}

#[test]
fn ristretto255_opaque() {
    sweep_opaque::<pakery_crypto::OpaqueRistretto255Unstretched>(&vectors().ristretto255);
}

// --- P-256 suite ---

#[cfg(feature = "p256")]
mod p256_suite {
    use super::*;

    #[test]
    fn p256_group_decode() {
        sweep_group_decode::<pakery_crypto::P256Group>(&vectors().p256);
    }

    #[test]
    fn p256_dh() {
        sweep_dh::<pakery_crypto::P256Dh>(&vectors().p256);
    }

    #[test]
    fn p256_oprf() {
        sweep_oprf::<pakery_crypto::P256Oprf>(&vectors().p256);
    }

    #[test]
    fn p256_verifiable_oprf() {
        sweep_p256_voprf(&vectors().p256);
        sweep_p256_poprf(&vectors().p256);
    }

    #[test]
    fn p256_spake2() {
        sweep_spake2::<pakery_crypto::Spake2P256>(&vectors().p256);
    }

    #[test]
    fn p256_spake2plus() {
        sweep_spake2plus::<pakery_crypto::Spake2PlusP256>(&vectors().p256);
    }

    #[test]
    fn p256_opaque() {
        sweep_opaque::<pakery_crypto::OpaqueP256Unstretched>(&vectors().p256);
    }
}
