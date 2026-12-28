//! A protocol step must wipe every group element that depends on a secret: the
//! shared points, CPace's generator, the products with the password scalar or an
//! ephemeral one, and the key shares themselves, whose coordinates in memory
//! show how they were computed.
//!
//! The protocol crates have to do it, since a user's own group need not wipe
//! itself on drop. So the suites here run on a group that does not, and that
//! notes every element dropped without having been wiped.

use core::marker::PhantomData;
use std::cell::{Cell, RefCell};

use pakery_core::crypto::{CpaceGroup, Hash};
use pakery_core::PakeError;
use pakery_cpace::{CpaceCiphersuite, CpaceInitiator, CpaceMode, CpaceResponder};
use pakery_crypto::Sha512Hash;
use pakery_spake2::{PartyA, PartyB, Spake2Ciphersuite};
use pakery_spake2plus::{compute_verifier, Prover, Spake2PlusCiphersuite, Verifier};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng};
use zeroize::{Zeroize, Zeroizing};

thread_local! {
    /// Elements dropped unwiped: the operation that made them, and their encoding.
    static UNWIPED: RefCell<Vec<(&'static str, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// How many elements were made by anything but decoding.
    static COMPUTED: Cell<usize> = const { Cell::new(0) };
}

struct Tracked<G: CpaceGroup> {
    element: G,
    made_by: &'static str,
    wiped: bool,
}

impl<G: CpaceGroup> Tracked<G> {
    fn new(element: G, made_by: &'static str) -> Self {
        if made_by != "from_bytes" {
            COMPUTED.set(COMPUTED.get() + 1);
        }
        Self {
            element,
            made_by,
            wiped: false,
        }
    }
}

impl<G: CpaceGroup> Zeroize for Tracked<G> {
    fn zeroize(&mut self) {
        self.element.zeroize();
        self.wiped = true;
    }
}

impl<G: CpaceGroup> Drop for Tracked<G> {
    fn drop(&mut self) {
        if !self.wiped {
            UNWIPED.with_borrow_mut(|u| u.push((self.made_by, self.element.to_bytes())));
        }
    }
}

impl<G: CpaceGroup> Clone for Tracked<G> {
    fn clone(&self) -> Self {
        Self::new(self.element.clone(), "clone")
    }
}

impl<G: CpaceGroup> PartialEq for Tracked<G> {
    fn eq(&self, other: &Self) -> bool {
        self.element == other.element
    }
}

impl<G: CpaceGroup> CpaceGroup for Tracked<G> {
    type Scalar = G::Scalar;

    fn scalar_mul(&self, scalar: &Self::Scalar) -> Self {
        Self::new(self.element.scalar_mul(scalar), "scalar_mul")
    }
    fn is_identity(&self) -> bool {
        self.element.is_identity()
    }
    fn to_bytes(&self) -> Vec<u8> {
        self.element.to_bytes()
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        Ok(Self::new(G::from_bytes(bytes)?, "from_bytes"))
    }
    fn from_uniform_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        Ok(Self::new(
            G::from_uniform_bytes(bytes)?,
            "from_uniform_bytes",
        ))
    }
    fn random_scalar(rng: &mut impl CryptoRng) -> Self::Scalar {
        G::random_scalar(rng)
    }
    fn add(&self, other: &Self) -> Self {
        Self::new(self.element.add(&other.element), "add")
    }
    fn negate(&self) -> Self {
        Self::new(self.element.negate(), "negate")
    }
    fn basepoint_mul(scalar: &Self::Scalar) -> Self {
        Self::new(G::basepoint_mul(scalar), "basepoint_mul")
    }
    fn scalar_from_wide_bytes(bytes: &[u8]) -> Result<Self::Scalar, PakeError> {
        G::scalar_from_wide_bytes(bytes)
    }
    fn scalar_to_bytes(scalar: &Self::Scalar) -> Zeroizing<Vec<u8>> {
        G::scalar_to_bytes(scalar)
    }
    fn scalar_from_bytes(bytes: &[u8]) -> Result<Self::Scalar, PakeError> {
        G::scalar_from_bytes(bytes)
    }
}

/// The suite `C` on the tracked group.
struct OnTracked<C>(PhantomData<C>);

impl<C: CpaceCiphersuite> CpaceCiphersuite for OnTracked<C> {
    type Group = Tracked<C::Group>;
    type Hash = C::Hash;
    const DSI: &'static [u8] = C::DSI;
    const HASH_BLOCK_SIZE: usize = C::HASH_BLOCK_SIZE;
    const FIELD_SIZE_BYTES: usize = C::FIELD_SIZE_BYTES;
}

impl<C: Spake2Ciphersuite> Spake2Ciphersuite for OnTracked<C> {
    type Group = Tracked<C::Group>;
    type Hash = C::Hash;
    type Kdf = C::Kdf;
    type Mac = C::Mac;
    const NH: usize = C::NH;
    const M_BYTES: &'static [u8] = C::M_BYTES;
    const N_BYTES: &'static [u8] = C::N_BYTES;
}

impl<C: Spake2PlusCiphersuite> Spake2PlusCiphersuite for OnTracked<C> {
    type Group = Tracked<C::Group>;
    type Hash = C::Hash;
    type Kdf = C::Kdf;
    type Mac = C::Mac;
    const NH: usize = C::NH;
    const M_BYTES: &'static [u8] = C::M_BYTES;
    const N_BYTES: &'static [u8] = C::N_BYTES;
}

/// Run one step. It must wipe every element it computes; those it decodes may
/// stay only if they are in `public`.
fn wiping<T>(public: &[&[u8]], step: impl FnOnce() -> T) -> T {
    UNWIPED.take();
    COMPUTED.set(0);
    let out = step();
    let left = UNWIPED.take();
    for (made_by, encoding) in &left {
        assert!(
            *made_by == "from_bytes" && public.contains(&&encoding[..]),
            "an element made by `{made_by}` was dropped without being wiped"
        );
    }
    // The log is not empty because nothing went through the group.
    assert!(COMPUTED.get() > 0);
    out
}

/// The group's own encoding of a constant, which may be stored in another one.
fn encoded<G: CpaceGroup>(bytes: &[u8]) -> Vec<u8> {
    G::from_bytes(bytes).unwrap().to_bytes()
}

fn scalar<G: CpaceGroup>(label: &[u8]) -> G::Scalar {
    G::scalar_from_wide_bytes(&Sha512Hash::digest(label)).unwrap()
}

fn cpace<C: CpaceCiphersuite>(mode: CpaceMode) {
    type I<C> = CpaceInitiator<OnTracked<C>>;
    type R<C> = CpaceResponder<OnTracked<C>>;
    let mut rng = ChaCha20Rng::seed_from_u64(1);

    let (ya, state) = wiping(&[], || {
        I::<C>::start(b"password", b"ci", b"sid", b"ad a", &mut rng).unwrap()
    });
    let (yb, b) = wiping(&[&ya], || {
        R::<C>::respond(
            &ya,
            b"password",
            b"ci",
            b"sid",
            b"ad a",
            b"ad b",
            mode,
            &mut rng,
        )
        .unwrap()
    });
    let a = wiping(&[&yb], || state.finish(&yb, b"ad b", mode).unwrap());
    assert_eq!(a.isk, b.isk);
}

fn spake2<C: Spake2Ciphersuite>() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let w = scalar::<C::Group>(b"w");
    let m = encoded::<C::Group>(C::M_BYTES);
    let n = encoded::<C::Group>(C::N_BYTES);

    let (pa, state_a) = wiping(&[&m], || {
        PartyA::<OnTracked<C>>::start(&w, b"A", b"B", b"", &mut rng).unwrap()
    });
    let (pb, state_b) = wiping(&[&n], || {
        PartyB::<OnTracked<C>>::start(&w, b"A", b"B", b"", &mut rng).unwrap()
    });
    let a = wiping(&[&n, &pb], || state_a.finish(&pb).unwrap());
    let b = wiping(&[&m, &pa], || state_b.finish(&pa).unwrap());
    a.confirm(b.confirmation_mac()).unwrap();
}

fn spake2plus<C: Spake2PlusCiphersuite>() {
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let (w0, w1) = (scalar::<C::Group>(b"w0"), scalar::<C::Group>(b"w1"));
    let m = encoded::<C::Group>(C::M_BYTES);
    let n = encoded::<C::Group>(C::N_BYTES);

    let l = wiping(&[], || compute_verifier::<OnTracked<C>>(&w1));
    let (share_p, prover) = wiping(&[&m], || {
        Prover::<OnTracked<C>>::start(&w0, &w1, b"ctx", b"P", b"V", &mut rng).unwrap()
    });
    // `L` is decoded too, but it is half of the stored record, so it is not in
    // the list.
    let (share_v, confirm_v, verifier) = wiping(&[&m, &n, &share_p], || {
        Verifier::<OnTracked<C>>::start(&share_p, &w0, &l, b"ctx", b"P", b"V", &mut rng).unwrap()
    });
    let out = wiping(&[&m, &n, &share_v], || {
        prover.finish(&share_v, &confirm_v).unwrap()
    });
    verifier.finish(&out.confirm_p).unwrap();
}

#[test]
fn cpace_wipes_its_elements_ristretto255() {
    cpace::<pakery_crypto::CpaceRistretto255>(CpaceMode::InitiatorResponder);
    cpace::<pakery_crypto::CpaceRistretto255>(CpaceMode::Symmetric);
}

#[cfg(feature = "p256")]
#[test]
fn cpace_wipes_its_elements_p256() {
    cpace::<pakery_crypto::CpaceP256>(CpaceMode::InitiatorResponder);
    cpace::<pakery_crypto::CpaceP256>(CpaceMode::Symmetric);
}

#[test]
fn spake2_wipes_its_elements_ristretto255() {
    spake2::<pakery_crypto::Spake2Ristretto255>();
}

#[cfg(feature = "p256")]
#[test]
fn spake2_wipes_its_elements_p256() {
    spake2::<pakery_crypto::Spake2P256>();
}

#[test]
fn spake2plus_wipes_its_elements_ristretto255() {
    spake2plus::<pakery_crypto::Spake2PlusRistretto255>();
}

#[cfg(feature = "p256")]
#[test]
fn spake2plus_wipes_its_elements_p256() {
    spake2plus::<pakery_crypto::Spake2PlusP256>();
}
