//! SPAKE2 tests for Ristretto255 + SHA-512.
//!
//! RFC 9382 has no Ristretto255 test vectors (only P256-SHA256),
//! so we test round-trip consistency, constant verification and known answers.

use pakery_core::crypto::{CpaceGroup, Hash};
use pakery_core::SharedSecret;
use pakery_crypto::{Ristretto255Group, Sha512Hash, SPAKE2_M_COMPRESSED, SPAKE2_N_COMPRESSED};
use pakery_spake2::transcript::derive_key_schedule;
use pakery_spake2::{PartyA, PartyB, Spake2Error, Spake2Unconfirmed};

/// The ready-made suite and not a copy of it, so that a wrong constant in it shows here.
type Spake2Ristretto255Sha512 = pakery_crypto::Spake2Ristretto255;

type A = PartyA<Spake2Ristretto255Sha512>;
type B = PartyB<Spake2Ristretto255Sha512>;

/// Derive a password scalar from a password string.
fn password_to_scalar(password: &[u8]) -> <Ristretto255Group as CpaceGroup>::Scalar {
    let hash = Sha512Hash::digest(password);
    Ristretto255Group::scalar_from_wide_bytes(&hash).expect("64-byte hash")
}

/// Each side sends its confirmation MAC and checks the other's.
fn confirm_both(
    a: Spake2Unconfirmed,
    b: Spake2Unconfirmed,
) -> [Result<SharedSecret, Spake2Error>; 2] {
    let (mac_a, mac_b) = (a.confirmation_mac().to_vec(), b.confirmation_mac().to_vec());
    [a.confirm(&mac_b), b.confirm(&mac_a)]
}

/// The key that both sides get after an honest run.
fn agreed_key(a: Spake2Unconfirmed, b: Spake2Unconfirmed) -> SharedSecret {
    let [key_a, key_b] = confirm_both(a, b).map(|key| key.expect("the MACs must match"));
    assert_eq!(key_a, key_b);
    key_a
}

// --- M/N constant verification ---

#[test]
fn test_m_constant_derivation() {
    let hash = Sha512Hash::digest(b"M SPAKE2 ristretto255");
    let point = Ristretto255Group::from_uniform_bytes(&hash).unwrap();
    let compressed = point.to_bytes();
    assert_eq!(
        compressed, SPAKE2_M_COMPRESSED,
        "M constant must match derivation from hash-to-curve"
    );
}

#[test]
fn test_n_constant_derivation() {
    let hash = Sha512Hash::digest(b"N SPAKE2 ristretto255");
    let point = Ristretto255Group::from_uniform_bytes(&hash).unwrap();
    let compressed = point.to_bytes();
    assert_eq!(
        compressed, SPAKE2_N_COMPRESSED,
        "N constant must match derivation from hash-to-curve"
    );
}

// --- Full round-trip ---

#[test]
fn test_full_round_trip() {
    let w = password_to_scalar(b"password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"additional data";

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    // Party A starts
    let (pa_bytes, state_a) = A::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();

    // Party B starts
    let (pb_bytes, state_b) = B::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();

    // Party A finishes
    let output_a = state_a.finish(&pb_bytes).unwrap();

    // Party B finishes
    let output_b = state_b.finish(&pa_bytes).unwrap();

    agreed_key(output_a, output_b);
}

// --- Wrong password ---

#[test]
fn test_wrong_password_gives_no_key() {
    let w_correct = password_to_scalar(b"password");
    let w_wrong = password_to_scalar(b"wrong_password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"";

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    // Party A with correct password
    let (pa_bytes, state_a) = A::start(&w_correct, identity_a, identity_b, aad, &mut rng).unwrap();

    // Party B with wrong password
    let (pb_bytes, state_b) = B::start(&w_wrong, identity_a, identity_b, aad, &mut rng).unwrap();

    let output_a = state_a.finish(&pb_bytes).unwrap();
    let output_b = state_b.finish(&pa_bytes).unwrap();

    for key in confirm_both(output_a, output_b) {
        assert!(matches!(key, Err(Spake2Error::ConfirmationFailed)));
    }
}

// --- Fixed answers ---

/// RFC 9382 has no vectors for this suite, and both sides of the other tests take
/// their constants from the same place. These values were computed with the released
/// 0.6.3: another one here means that this version cannot talk to the ones before.
#[test]
fn the_answers_are_those_of_0_6_3() {
    let [w, x, y] =
        [&b"password"[..], b"fixed scalar x", b"fixed scalar y"].map(password_to_scalar);
    let (pa, a) = A::start_with_scalar(&w, &x, b"alice", b"bob", b"aad").unwrap();
    let (pb, b) = B::start_with_scalar(&w, &y, b"alice", b"bob", b"aad").unwrap();
    let (a, b) = (a.finish(&pb).unwrap(), b.finish(&pa).unwrap());
    assert_eq!(
        [a.confirmation_mac(), b.confirmation_mac()].map(hex::encode),
        [
            "944b431213ddd3f70da5bcbcd2a1ff1230911bbade2ef5621734a8de24189ddd7c8041086ebb5088f5cb62ea58f41398650f0f68ee0c5577199363e7c76eca1c",
            "f5c1afc68ffecdeecdecab3c39eac953825ba3dbd76df9ee521e778a98dff1c9723d70494c97696a39788e7ba419ca8fe3f2bc64f68b348dfdc332d96a9ced89",
        ]
    );
    assert_eq!(
        hex::encode(agreed_key(a, b).as_bytes()),
        "7c2491833252416bb345b6cbff9a0ebc0b05e72693ee97d0deff48cba5fcdae7"
    );
}

// --- Deterministic replay ---

#[test]
fn test_deterministic_replay() {
    let w = password_to_scalar(b"password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"test";

    // Use fixed scalars for determinism
    let x = password_to_scalar(b"fixed scalar x for party a");
    let y = password_to_scalar(b"fixed scalar y for party b");

    // First run
    let (pa1, state_a1) = A::start_with_scalar(&w, &x, identity_a, identity_b, aad).unwrap();
    let (pb1, state_b1) = B::start_with_scalar(&w, &y, identity_a, identity_b, aad).unwrap();
    let output_a1 = state_a1.finish(&pb1).unwrap();
    let output_b1 = state_b1.finish(&pa1).unwrap();

    // Second run (same scalars)
    let (pa2, state_a2) = A::start_with_scalar(&w, &x, identity_a, identity_b, aad).unwrap();
    let (pb2, state_b2) = B::start_with_scalar(&w, &y, identity_a, identity_b, aad).unwrap();
    let output_a2 = state_a2.finish(&pb2).unwrap();
    let output_b2 = state_b2.finish(&pa2).unwrap();

    // Same public shares
    assert_eq!(pa1, pa2, "pA must be deterministic");
    assert_eq!(pb1, pb2, "pB must be deterministic");

    // Same MACs
    assert_eq!(
        output_a1.confirmation_mac(),
        output_a2.confirmation_mac(),
        "Confirmation MACs must be deterministic"
    );
    assert_eq!(
        output_b1.confirmation_mac(),
        output_b2.confirmation_mac(),
        "Confirmation MACs must be deterministic"
    );

    // Same session keys
    assert_eq!(
        agreed_key(output_a1, output_b1),
        agreed_key(output_a2, output_b2),
        "Session keys must be deterministic"
    );
}

/// The AAD goes into the confirmation keys and nowhere else (RFC 9382 Section 4),
/// so two honest runs that differ only in it send other MACs for the same key.
#[test]
fn test_aad_changes_the_macs_and_not_the_key() {
    let w = password_to_scalar(b"password");
    let x = password_to_scalar(b"fixed scalar x for party a");
    let y = password_to_scalar(b"fixed scalar y for party b");
    let run = |aad: &[u8]| {
        let (pa, state_a) = A::start_with_scalar(&w, &x, b"alice", b"bob", aad).unwrap();
        let (pb, state_b) = B::start_with_scalar(&w, &y, b"alice", b"bob", aad).unwrap();
        (state_a.finish(&pb).unwrap(), state_b.finish(&pa).unwrap())
    };
    let ((a1, b1), (a2, b2)) = (run(b"one"), run(b"two"));
    assert_ne!(a1.confirmation_mac(), a2.confirmation_mac());
    assert_ne!(b1.confirmation_mac(), b2.confirmation_mac());
    assert_eq!(agreed_key(a1, b1), agreed_key(a2, b2));
}

// --- Invalid point rejection ---

#[test]
fn test_invalid_point_rejection() {
    let w = password_to_scalar(b"password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"";

    let x = password_to_scalar(b"fixed scalar x");
    let (_, state_a) = A::start_with_scalar(&w, &x, identity_a, identity_b, aad).unwrap();

    // Garbage bytes should be rejected
    let garbage = [0xffu8; 32];
    assert!(
        state_a.finish(&garbage).is_err(),
        "Garbage bytes must be rejected"
    );
}

// --- Identity point rejection ---

#[test]
fn test_identity_point_rejection() {
    // If a malicious peer sends a crafted point that leads to K = identity,
    // the protocol should reject it. We test by constructing a scenario where
    // the shared secret K would be identity.
    //
    // Party A computes K = x * (pB - w*N). If pB = w*N, then K = x * identity = identity.
    let w = password_to_scalar(b"password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"";

    let x = password_to_scalar(b"fixed scalar x");
    let (_, state_a) = A::start_with_scalar(&w, &x, identity_a, identity_b, aad).unwrap();

    // Construct pB = w*N (this would make K = identity)
    let n = Ristretto255Group::from_bytes(&SPAKE2_N_COMPRESSED).unwrap();
    let crafted_pb = n.scalar_mul(&w);
    let crafted_pb_bytes = crafted_pb.to_bytes();

    let result = state_a.finish(&crafted_pb_bytes);
    assert!(result.is_err(), "Identity point K must be rejected");
}

// --- Encoding tests ---

#[test]
fn test_le64_encoding_in_transcript() {
    use pakery_spake2::encoding::build_transcript;

    let tt = build_transcript(b"A", b"B", b"pA", b"pB", b"K", b"w");

    // Each field: 8-byte LE length + data
    // "A" → [1,0,0,0,0,0,0,0, 0x41]
    // "B" → [1,0,0,0,0,0,0,0, 0x42]
    // "pA" → [2,0,0,0,0,0,0,0, ...]
    // "pB" → [2,0,0,0,0,0,0,0, ...]
    // "K" → [1,0,0,0,0,0,0,0, ...]
    // "w" → [1,0,0,0,0,0,0,0, ...]
    let expected_len = 6 * 8 + 1 + 1 + 2 + 2 + 1 + 1;
    assert_eq!(tt.len(), expected_len, "transcript length");

    // Check first field encoding: len=1 as LE u64, then 'A'
    assert_eq!(&tt[0..8], &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(tt[8], b'A');
}

// --- Empty password ---

#[test]
fn test_empty_password_round_trip() {
    let w = password_to_scalar(b"");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"";

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    let (pa_bytes, state_a) = A::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();
    let (pb_bytes, state_b) = B::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();

    let output_a = state_a.finish(&pb_bytes).unwrap();
    let output_b = state_b.finish(&pa_bytes).unwrap();

    agreed_key(output_a, output_b);
}

// --- Identity point encoding as received share ---

#[test]
fn test_identity_encoding_as_received_share() {
    let w = password_to_scalar(b"password");
    let identity_a = b"alice";
    let identity_b = b"bob";
    let aad = b"";

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    // Send all-zeros (Ristretto identity encoding) as pB to Party A.
    // Defense-in-depth: identity is rejected before computation.
    let (_, state_a) = A::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();
    let identity_bytes = [0u8; 32];
    let result_a = state_a.finish(&identity_bytes);
    assert!(result_a.is_err(), "identity as pB must be rejected");

    // Send all-zeros as pA to Party B — same reasoning.
    let (_, state_b) = B::start(&w, identity_a, identity_b, aad, &mut rng).unwrap();
    let result_b = state_b.finish(&identity_bytes);
    assert!(result_b.is_err(), "identity as pA must be rejected");
}

// --- Empty identities ---

#[test]
fn test_empty_identities() {
    let w = password_to_scalar(b"password");
    let aad = b"";

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

    // Both identities empty (valid per RFC 9382)
    let (pa_bytes, state_a) = A::start(&w, b"", b"", aad, &mut rng).unwrap();
    let (pb_bytes, state_b) = B::start(&w, b"", b"", aad, &mut rng).unwrap();

    let output_a = state_a.finish(&pb_bytes).unwrap();
    let output_b = state_b.finish(&pa_bytes).unwrap();

    agreed_key(output_a, output_b);
}

// --- MAC confirmation tampering ---

/// The two sides' values from one key schedule. `confirm` consumes its value, so
/// every MAC below is tried on a new one.
fn pending(is_party_a: bool) -> Spake2Unconfirmed {
    derive_key_schedule::<Spake2Ristretto255Sha512>(b"transcript", b"aad", is_party_a).unwrap()
}

#[test]
fn test_tampered_confirmation_mac_rejected() {
    let mac_b = pending(false).confirmation_mac().to_vec();
    pending(true).confirm(&mac_b).unwrap();

    // Tamper with each byte position of the MAC
    for i in 0..mac_b.len() {
        let mut tampered = mac_b.clone();
        tampered[i] ^= 0x01;
        assert!(
            pending(true).confirm(&tampered).is_err(),
            "tampered MAC byte {i} must be rejected"
        );
    }

    // Truncated MAC
    assert!(
        pending(true).confirm(&mac_b[..mac_b.len() - 1]).is_err(),
        "truncated MAC must be rejected"
    );

    // Empty MAC
    assert!(
        pending(true).confirm(&[]).is_err(),
        "empty MAC must be rejected"
    );
}

#[test]
fn test_swapped_confirmation_macs_rejected() {
    // A party's own MAC sent back to it (instead of the peer's)
    for is_party_a in [true, false] {
        let own = pending(is_party_a).confirmation_mac().to_vec();
        assert!(
            pending(is_party_a).confirm(&own).is_err(),
            "own MAC must not verify as peer MAC (asymmetric keys)"
        );
    }
}
