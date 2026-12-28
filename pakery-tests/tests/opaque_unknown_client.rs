//! OPAQUE logins for a client that never registered (RFC 9807 Sections 6.3.2.2
//! and 10.9).
//!
//! The server has to answer such a login as if the client existed. Two things
//! make that work, and each is checked on its own:
//!
//! - *what* it sends: the fake test vectors of RFC 9807 Appendix C.2, which
//!   run a login on a fake client record. C.2.2 is not here: it needs the
//!   curve25519 group, which pakery-crypto does not implement.
//! - *how much work* it does: `ServerLogin::start_fake` must cost what
//!   `ClientRecord::restore` and `ServerLogin::start` cost, or the response time
//!   gives the answer away.
//!   Timing it would make a flaky test, so the suites here are wrapped to log
//!   every primitive call and every RNG draw with its input lengths, and the
//!   two logs must be equal.

use core::marker::PhantomData;
use std::cell::RefCell;

use pakery_core::crypto::{DhGroup, Hash, Kdf, Ksf, Mac, Oprf};
use pakery_core::PakeError;
use pakery_opaque::{
    ClientLogin, ClientRecord, ClientRegistration, Envelope, OpaqueCiphersuite, OpaqueError,
    RegistrationRecord, ServerLogin, ServerRegistration, ServerSetup, KE1, KE3,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Infallible, SeedableRng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

// ==========================================================================
// RFC 9807 Appendix C.2
// ==========================================================================

struct FakeVector {
    context: &'static str,
    client_identity: &'static str,
    server_identity: &'static str,
    oprf_seed: &'static str,
    credential_identifier: &'static str,
    masking_nonce: &'static str,
    client_public_key: &'static str,
    server_private_key: &'static str,
    server_public_key: &'static str,
    server_nonce: &'static str,
    server_keyshare_seed: &'static str,
    masking_key: &'static str,
    ke1: &'static str,
    ke2: &'static str,
}

/// C.2.1, OPAQUE-3DH Fake Test Vector 1.
const RISTRETTO255: FakeVector = FakeVector {
    context: "4f50415155452d504f43",
    client_identity: "616c696365",
    server_identity: "626f62",
    oprf_seed: "743fc168d1f826ad43738933e5adb23da6fb95f95a1b069f0daa0522d0a78b617f701fc6aa46d3e7981e70de7765dfcd6b1e13e3369a582eb8dc456b10aa53b0",
    credential_identifier: "31323334",
    masking_nonce: "9c035896a043e70f897d87180c543e7a063b83c1bb728fbd189c619e27b6e5a6",
    client_public_key: "84f43f9492e19c22d8bdaa4447cc3d4db1cdb5427a9f852c4707921212c36251",
    server_private_key: "c788585ae8b5ba2942b693b849be0c0426384e41977c18d2e81fbe30fd7c9f06",
    server_public_key: "825f832667480f08b0c9069da5083ac4d0e9ee31b49c4e0310031fea04d52966",
    server_nonce: "1e10f6eeab2a7a420bf09da9b27a4639645622c46358de9cf7ae813055ae2d12",
    server_keyshare_seed: "360b0937f47d45f6123a4d8f0d0c0814b6120d840ebb8bc5b4f6b62df07f78c2",
    masking_key: "39ebd51f0e39a07a1c2d2431995b0399bca9996c5d10014d6ebab4453dc10ce5cef38ed3df6e56bfff40c2d8dd4671c2b4cf63c3d54860f31fe40220d690bb71",
    ke1: "b0a26dcaca2230b8f5e4b1bcab9c84b586140221bb8b2848486874b0be44890542d4e61ed3f8d64cdd3b9d153343eca15b9b0d5e388232793c6376bd2d9cfd0ab641d7f20a245a09f1d4dbb6e301661af7f352beb0791d055e48d3645232f77f",
    ke2: "928f79ad8df21963e91411b9f55165ba833dea918f441db967cdc09521d229259c035896a043e70f897d87180c543e7a063b83c1bb728fbd189c619e27b6e5a632b5ab1bff96636144faa4f9f9afaac75dd88ea99cf5175902ae3f3b2195693f165f11929ba510a5978e64dcdabecbd7ee1e4380ce270e58fea58e6462d92964a1aaef72698bca1c673baeb04cc2bf7de5f3c2f5553464552d3a0f7698a9ca7f9c5e70c6cb1f706b2f175ab9d04bbd13926e816b6811a50b4aafa9799d5ed7971e10f6eeab2a7a420bf09da9b27a4639645622c46358de9cf7ae813055ae2d1298251c5ba55f6b0b2d58d9ff0c88fe4176484be62a96db6e2a8c4d431bd1bf27fe6c1d0537603835217d42ebf7b2581982732e74892fd28211b31ed33863f0beaf75ba6f59474c0aaf9d78a60a9b2f4cd24d7ab54131b3c8efa192df6b72db4c",
};

/// C.2.3, OPAQUE-3DH Fake Test Vector 3.
#[cfg(feature = "p256")]
const P256: FakeVector = FakeVector {
    context: "4f50415155452d504f43",
    client_identity: "616c696365",
    server_identity: "626f62",
    oprf_seed: "bb1cd59e16ac09bc0cb6d528541695d7eba2239b1613a3db3ade77b36280f725",
    credential_identifier: "31323334",
    masking_nonce: "9c035896a043e70f897d87180c543e7a063b83c1bb728fbd189c619e27b6e5a6",
    client_public_key: "03b81708eae026a9370616c22e1e8542fe9dbebd36ce8a2661b708e9628f4a57fc",
    server_private_key: "34fbe7e830be1fe8d2187c97414e3826040cbe49b893b64229bab5e85a5888c7",
    server_public_key: "0221e034c0e202fe883dcfc96802a7624166fed4cfcab4ae30cf5f3290d01c88bf",
    server_nonce: "1e10f6eeab2a7a420bf09da9b27a4639645622c46358de9cf7ae813055ae2d12",
    server_keyshare_seed: "360b0937f47d45f6123a4d8f0d0c0814b6120d840ebb8bc5b4f6b62df07f78c2",
    masking_key: "caecc6ccb4cae27cb54d8f3a1af1bac52a3d53107ce08497cdd362b1992e4e5e",
    ke1: "0396875da2b4f7749bba411513aea02dc514a48d169d8a9531bd61d3af3fa9baae42d4e61ed3f8d64cdd3b9d153343eca15b9b0d5e388232793c6376bd2d9cfd0a02147a6583983cc9973b5082db5f5070890cb373d70f7ac1b41ed2305361009784",
    ke2: "0201198dcd13f9792eb75dcfa815f61b049abfe2e3e9456d4bbbceec5f442efd049c035896a043e70f897d87180c543e7a063b83c1bb728fbd189c619e27b6e5a6facda65ce0a97b9085e7af07f61fd3fdd046d257cbf2183ce8766090b8041a8bf28d79dd4c9031ddc75bb6ddb4c291e639937840e3d39fc0d5a3d6e7723c09f7945df485bcf9aefe3fe82d149e84049e259bb5b33d6a2ff3b25e4bfb7eff0962821e10f6eeab2a7a420bf09da9b27a4639645622c46358de9cf7ae813055ae2d12023f82bbb24e75b8683fd13b843cd566efae996cd0016cffdcc24ee2bc937d026f80144878749a69565b433c1040aff67e94f79345de888a877422b9bbe21ec329",
};

fn run_fake_vector<C: OpaqueCiphersuite>(v: &FakeVector) {
    let h = |s: &str| hex::decode(s).unwrap();
    let setup = ServerSetup::<C>::new_with_key(
        h(v.oprf_seed),
        h(v.server_private_key),
        h(v.server_public_key),
    );
    let record = ServerRegistration::<C>::finish(RegistrationRecord {
        client_public_key: h(v.client_public_key),
        masking_key: h(v.masking_key),
        envelope: Envelope {
            nonce: vec![0; C::NN],
            auth_tag: vec![0; C::NM],
        },
    })
    .unwrap();
    let ke1 = KE1::deserialize::<C>(&h(v.ke1)).unwrap();
    let (ke2, _state) = ServerLogin::<C>::start_with_nonce_and_seed(
        &setup,
        &record,
        &ke1,
        &h(v.credential_identifier),
        &h(v.context),
        &h(v.server_identity),
        &h(v.client_identity),
        &h(v.server_nonce),
        &h(v.server_keyshare_seed),
        &h(v.masking_nonce),
    )
    .unwrap();
    assert_eq!(hex::encode(ke2.serialize()), v.ke2);
}

#[test]
fn rfc_fake_vector_ristretto255() {
    run_fake_vector::<pakery_crypto::OpaqueRistretto255Unstretched>(&RISTRETTO255);
}

#[cfg(feature = "p256")]
#[test]
fn rfc_fake_vector_p256() {
    run_fake_vector::<pakery_crypto::OpaqueP256Unstretched>(&P256);
}

// ==========================================================================
// The same work for an unknown client as for a registered one
// ==========================================================================

type Call = (&'static str, Vec<usize>);

thread_local! {
    static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
}

fn log(call: &'static str, lengths: &[usize]) {
    CALLS.with_borrow_mut(|calls| calls.push((call, lengths.to_vec())));
}

/// The calls `f` makes, on this thread.
fn calls_of<T>(f: impl FnOnce() -> T) -> (T, Vec<Call>) {
    CALLS.take();
    let out = f();
    (out, CALLS.take())
}

/// A primitive, or a suite, that logs its calls.
struct Logged<T>(PhantomData<T>);

#[derive(Clone)]
struct LoggedHash<H>(H);

impl<H: Hash> Hash for LoggedHash<H> {
    const OUTPUT_SIZE: usize = H::OUTPUT_SIZE;
    const BLOCK_SIZE: usize = H::BLOCK_SIZE;

    fn new() -> Self {
        log("Hash::new", &[]);
        Self(H::new())
    }
    fn update(&mut self, data: &[u8]) {
        log("Hash::update", &[data.len()]);
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        log("Hash::finalize", &[]);
        self.0.finalize()
    }
}

impl<K: Kdf> Kdf for Logged<K> {
    const EXTRACT_SIZE: usize = K::EXTRACT_SIZE;

    fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
        log("Kdf::extract", &[salt.len(), ikm.len()]);
        K::extract(salt, ikm)
    }
    fn expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        log("Kdf::expand", &[prk.len(), info.len(), len]);
        K::expand(prk, info, len)
    }
}

impl<M: Mac> Mac for Logged<M> {
    const OUTPUT_SIZE: usize = M::OUTPUT_SIZE;

    fn mac(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, PakeError> {
        log("Mac::mac", &[key.len(), msg.len()]);
        M::mac(key, msg)
    }
}

impl<D: DhGroup> DhGroup for Logged<D> {
    const SK_LEN: usize = D::SK_LEN;
    const PK_LEN: usize = D::PK_LEN;

    fn validate_public_key(pk: &[u8]) -> Result<(), PakeError> {
        log("DhGroup::validate_public_key", &[pk.len()]);
        D::validate_public_key(pk)
    }
    fn diffie_hellman(sk: &[u8], pk: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        log("DhGroup::diffie_hellman", &[sk.len(), pk.len()]);
        D::diffie_hellman(sk, pk)
    }
    fn derive_keypair(seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        log("DhGroup::derive_keypair", &[seed.len()]);
        D::derive_keypair(seed)
    }
    fn generate_keypair(
        rng: &mut impl CryptoRng,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        log("DhGroup::generate_keypair", &[]);
        D::generate_keypair(rng)
    }
    fn public_key_from_private(sk: &[u8]) -> Result<Vec<u8>, PakeError> {
        log("DhGroup::public_key_from_private", &[sk.len()]);
        D::public_key_from_private(sk)
    }
}

impl<O: Oprf> Oprf for Logged<O> {
    type ClientState = O::ClientState;

    const KEY_LEN: usize = O::KEY_LEN;
    const ELEMENT_LEN: usize = O::ELEMENT_LEN;
    const OUTPUT_LEN: usize = O::OUTPUT_LEN;

    fn client_blind(
        password: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(Self::ClientState, Vec<u8>), PakeError> {
        log("Oprf::client_blind", &[password.len()]);
        O::client_blind(password, rng)
    }
    fn server_evaluate(oprf_key: &[u8], blinded: &[u8]) -> Result<Vec<u8>, PakeError> {
        log("Oprf::server_evaluate", &[oprf_key.len(), blinded.len()]);
        O::server_evaluate(oprf_key, blinded)
    }
    fn derive_key(seed: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        log("Oprf::derive_key", &[seed.len(), info.len()]);
        O::derive_key(seed, info)
    }
}

impl<K: Ksf> Ksf for Logged<K> {
    fn stretch(input: &[u8], output_len: usize) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        log("Ksf::stretch", &[input.len(), output_len]);
        K::stretch(input, output_len)
    }
}

impl<C: OpaqueCiphersuite> OpaqueCiphersuite for Logged<C> {
    type Hash = LoggedHash<C::Hash>;
    type Kdf = Logged<C::Kdf>;
    type Mac = Logged<C::Mac>;
    type Dh = Logged<C::Dh>;
    type Oprf = Logged<C::Oprf>;
    type Ksf = Logged<C::Ksf>;

    const NN: usize = C::NN;
    const NSEED: usize = C::NSEED;
    const NOE: usize = C::NOE;
    const NOK: usize = C::NOK;
    const NM: usize = C::NM;
    const NH: usize = C::NH;
    const NPK: usize = C::NPK;
    const NSK: usize = C::NSK;
    const NX: usize = C::NX;
}

struct LoggedRng(ChaCha20Rng);

impl TryRng for LoggedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        log("Rng::next_u32", &[]);
        self.0.try_next_u32()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        log("Rng::next_u64", &[]);
        self.0.try_next_u64()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        log("Rng::fill_bytes", &[dest.len()]);
        self.0.try_fill_bytes(dest)
    }
}

impl TryCryptoRng for LoggedRng {}

fn assert_same_work<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = LoggedRng(ChaCha20Rng::seed_from_u64(seed));
    let setup = ServerSetup::<Logged<C>>::new(&mut rng).unwrap();
    let (request, state) = ClientRegistration::<Logged<C>>::start(b"password", &mut rng).unwrap();
    let response = ServerRegistration::<Logged<C>>::start(&setup, &request, b"alice").unwrap();
    let (record, _) = state.finish(&response, b"", b"", &mut rng).unwrap();
    let stored = ServerRegistration::<Logged<C>>::finish(record)
        .unwrap()
        .serialize();
    let (ke1, _) = ClientLogin::<Logged<C>>::start(b"password", &mut rng).unwrap();

    // With the default identities the client's public key, the fake one here,
    // goes into the transcript; with explicit ones it does not.
    for (server_identity, client_identity) in [(&b""[..], &b""[..]), (b"server", b"client")] {
        let (registered, registered_calls) = calls_of(|| {
            // The record comes from the store, and that is part of the work.
            let record = ClientRecord::restore(&stored).unwrap();
            ServerLogin::<Logged<C>>::start(
                &setup,
                &record,
                &ke1,
                b"alice",
                b"context",
                server_identity,
                client_identity,
                &mut rng,
            )
        });
        let (unknown, unknown_calls) = calls_of(|| {
            ServerLogin::<Logged<C>>::start_fake(
                &setup,
                &ke1,
                b"carol",
                b"context",
                server_identity,
                client_identity,
                &mut rng,
            )
        });
        registered.unwrap();
        unknown.unwrap();

        // The log is not empty because nothing was wrapped.
        for call in ["Oprf::server_evaluate", "Kdf::expand", "Rng::fill_bytes"] {
            assert!(registered_calls.iter().any(|(name, _)| *name == call));
        }
        assert_eq!(unknown_calls, registered_calls);
    }
}

#[test]
fn start_fake_does_the_work_of_start_ristretto255() {
    assert_same_work::<pakery_crypto::OpaqueRistretto255Unstretched>(1);
}

#[cfg(feature = "p256")]
#[test]
fn start_fake_does_the_work_of_start_p256() {
    assert_same_work::<pakery_crypto::OpaqueP256Unstretched>(2);
}

// ==========================================================================
// What follows the answer to an unknown client
// ==========================================================================

/// A login for an unknown client, on the server's own fake record and on one that
/// is stored among the real ones, ends as one with a wrong password: the client
/// cannot open the envelope, and the server refuses whatever KE3 it gets.
fn fake_login_ends_as_a_wrong_password<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let setup = ServerSetup::<C>::new(&mut rng).unwrap();
    let stored = ClientRecord::<C>::fake(&mut rng).unwrap().serialize();
    let record = ClientRecord::restore(&stored).unwrap();
    let (ke1, client) = ClientLogin::<C>::start(b"password", &mut rng).unwrap();
    let (ke1b, clientb) = ClientLogin::<C>::start(b"password", &mut rng).unwrap();

    let own = ServerLogin::<C>::start_fake(&setup, &ke1, b"carol", b"", b"", b"", &mut rng);
    let kept = ServerLogin::<C>::start(&setup, &record, &ke1b, b"carol", b"", b"", b"", &mut rng);
    for (client, answer) in [(client, own), (clientb, kept)] {
        let (ke2, server) = answer.unwrap();
        assert!(matches!(
            client.finish(&ke2, b"", b"", b""),
            Err(OpaqueError::EnvelopeRecoveryError)
        ));
        let ke3 = KE3 {
            client_mac: ke2.server_mac.clone(),
        };
        assert!(matches!(
            server.finish(&ke3),
            Err(OpaqueError::ClientAuthenticationError)
        ));
    }
}

/// The record RFC 9807 Section 6.3.2.2 describes: a random public key, a random
/// masking key and an envelope of zeros.
fn fake_record_is_the_one_of_the_rfc<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let [a, b] = [(); 2].map(|()| {
        let bytes = ClientRecord::<C>::fake(&mut rng).unwrap().serialize();
        RegistrationRecord::deserialize::<C>(&bytes).unwrap()
    });
    assert_ne!(a.client_public_key, b.client_public_key);
    assert_ne!(a.masking_key, b.masking_key);
    for record in [a, b] {
        assert_eq!(*record.envelope.serialize(), vec![0; C::NN + C::NM]);
        assert_ne!(record.masking_key, vec![0; C::NH]);
        ServerRegistration::<C>::finish(record).expect("a valid public key");
    }
}

/// One KE1 sent twice under one name brings the same evaluated element, and under
/// another name another one, as it does for registered clients. That is why
/// `credential_id` has to come from the name, and why unknown clients must not
/// share one.
fn evaluated_element_depends_on_the_name<C: OpaqueCiphersuite>(seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let setup = ServerSetup::<C>::new(&mut rng).unwrap();
    let record = ClientRecord::<C>::fake(&mut rng).unwrap();
    let (ke1, _) = ClientLogin::<C>::start(b"password", &mut rng).unwrap();
    let mut ask = |name: &[u8]| {
        let own = ServerLogin::<C>::start_fake(&setup, &ke1, name, b"", b"", b"", &mut rng);
        let kept = ServerLogin::<C>::start(&setup, &record, &ke1, name, b"", b"", b"", &mut rng);
        let [own, kept] = [own, kept].map(|answer| answer.unwrap().0.evaluated_message);
        assert_eq!(own, kept);
        own
    };
    assert_eq!(ask(b"carol"), ask(b"carol"));
    assert_ne!(ask(b"carol"), ask(b"dave"));
}

#[test]
fn unknown_client_ristretto255() {
    fake_login_ends_as_a_wrong_password::<pakery_crypto::OpaqueRistretto255Unstretched>(3);
    fake_record_is_the_one_of_the_rfc::<pakery_crypto::OpaqueRistretto255Unstretched>(4);
    evaluated_element_depends_on_the_name::<pakery_crypto::OpaqueRistretto255Unstretched>(7);
}

#[cfg(feature = "p256")]
#[test]
fn unknown_client_p256() {
    fake_login_ends_as_a_wrong_password::<pakery_crypto::OpaqueP256Unstretched>(5);
    fake_record_is_the_one_of_the_rfc::<pakery_crypto::OpaqueP256Unstretched>(6);
    evaluated_element_depends_on_the_name::<pakery_crypto::OpaqueP256Unstretched>(8);
}
