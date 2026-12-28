//! A server that restarts must be able to go on with the setup it had
//! (`ServerSetup::restore`): the OPRF seed and the keypair are what every
//! stored registration record depends on.

use pakery_opaque::{
    ClientLogin, ClientRecord, ClientRegistration, OpaqueCiphersuite, OpaqueError, ServerLogin,
    ServerRegistration, ServerSetup,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn restored_setup_serves_old_records<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let setup = ServerSetup::<C>::new(&mut rng).unwrap();
    let (request, state) = ClientRegistration::<C>::start(b"password", &mut rng).unwrap();
    let response = ServerRegistration::<C>::start(&setup, &request, b"alice").unwrap();
    let (record, _) = state.finish(&response, b"", b"", &mut rng).unwrap();
    let record = ServerRegistration::<C>::finish(record).unwrap();

    // What a server keeps on disk, and then nothing else is left of `setup` and
    // `record`.
    let stored = (setup.oprf_seed().to_vec(), setup.private_key().to_vec());
    let stored_record = record.serialize();
    let public_key = setup.public_key().to_vec();
    drop((setup, record));

    let restored = ServerSetup::<C>::restore(&stored.0, &stored.1, &mut rng).unwrap();
    assert_eq!(restored.public_key(), public_key);
    let record = ClientRecord::restore(&stored_record).unwrap();

    let (ke1, client) = ClientLogin::<C>::start(b"password", &mut rng).unwrap();
    let (ke2, server) = ServerLogin::<C>::start(
        &restored, &record, &ke1, b"alice", b"context", b"", b"", &mut rng,
    )
    .unwrap();
    let (ke3, client_key, _) = client.finish(&ke2, b"context", b"", b"").unwrap();
    assert_eq!(client_key, server.finish(&ke3).unwrap());

    // An unknown client still gets an answer it cannot use.
    let (ke1, client) = ClientLogin::<C>::start(b"password", &mut rng).unwrap();
    let (fake, _) =
        ServerLogin::<C>::start_fake(&restored, &ke1, b"carol", b"context", b"", b"", &mut rng)
            .unwrap();
    assert!(matches!(
        client.finish(&fake, b"context", b"", b""),
        Err(OpaqueError::EnvelopeRecoveryError)
    ));
}

fn wrong_lengths(value: &[u8]) -> [Vec<u8>; 3] {
    [vec![], value[1..].to_vec(), [value, &[0]].concat()]
}

/// The messages tell `restore`'s own length checks from the group's.
fn restore_rejects_bad_input<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let setup = ServerSetup::<C>::new(&mut rng).unwrap();
    let (oprf_seed, key) = (setup.oprf_seed().to_vec(), setup.private_key().to_vec());

    for bad in wrong_lengths(&oprf_seed) {
        let got = ServerSetup::<C>::restore(&bad, &key, &mut rng);
        assert!(matches!(got, Err(OpaqueError::InvalidInput(m)) if m.starts_with("OPRF seed")));
    }
    for bad in wrong_lengths(&key) {
        let got = ServerSetup::<C>::restore(&oprf_seed, &bad, &mut rng);
        assert!(
            matches!(got, Err(OpaqueError::InvalidInput(m)) if m.starts_with("server private key"))
        );
    }
    let bad_keys = [
        vec![0; C::NSK],    // zero
        vec![0xff; C::NSK], // not reduced, in either byte order
    ];
    for bad in &bad_keys {
        let got = ServerSetup::<C>::restore(&oprf_seed, bad, &mut rng);
        assert!(matches!(got, Err(OpaqueError::InvalidInput(_))));
    }
}

#[test]
fn restored_setup_serves_old_records_ristretto255() {
    restored_setup_serves_old_records::<pakery_crypto::OpaqueRistretto255Unstretched>(1);
}

#[cfg(feature = "p256")]
#[test]
fn restored_setup_serves_old_records_p256() {
    restored_setup_serves_old_records::<pakery_crypto::OpaqueP256Unstretched>(2);
}

#[test]
fn restore_rejects_bad_input_ristretto255() {
    restore_rejects_bad_input::<pakery_crypto::OpaqueRistretto255Unstretched>(3);
}

#[cfg(feature = "p256")]
#[test]
fn restore_rejects_bad_input_p256() {
    restore_rejects_bad_input::<pakery_crypto::OpaqueP256Unstretched>(4);
}
