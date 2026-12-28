//! SPAKE2 Party B (responder) state machine.

use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use pakery_core::crypto::CpaceGroup;

use crate::ciphersuite::Spake2Ciphersuite;
use crate::encoding::build_transcript;
use crate::error::Spake2Error;
use crate::transcript::{derive_key_schedule, Spake2Unconfirmed};

/// State held by Party B between sending pB and receiving pA.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PartyBState<C: Spake2Ciphersuite> {
    y: <C::Group as CpaceGroup>::Scalar,
    w: <C::Group as CpaceGroup>::Scalar,
    pb_bytes: Vec<u8>,
    identity_a: Vec<u8>,
    identity_b: Vec<u8>,
    aad: Vec<u8>,
    #[zeroize(skip)]
    _marker: core::marker::PhantomData<C>,
}

/// SPAKE2 Party B: generates the response and processes Party A's message.
pub struct PartyB<C: Spake2Ciphersuite>(core::marker::PhantomData<C>);

impl<C: Spake2Ciphersuite> PartyB<C> {
    /// Start the SPAKE2 protocol as Party B.
    ///
    /// `w` is the password scalar (same as Party A's).
    ///
    /// Returns `(pB_bytes, state)` where `pB_bytes` is sent to Party A.
    pub fn start(
        w: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(Vec<u8>, PartyBState<C>), Spake2Error> {
        // Only the state keeps the scalars: this copy is wiped here.
        let y = Zeroizing::new(C::Group::random_scalar(rng));
        Self::start_inner(w, &y, identity_a, identity_b, aad)
    }

    /// Start with a deterministic scalar (for testing).
    ///
    /// # Security
    ///
    /// Using a non-random scalar completely breaks security.
    /// This method is gated behind the `test-utils` feature and must
    /// only be used for RFC test vector validation.
    #[cfg(feature = "test-utils")]
    pub fn start_with_scalar(
        w: &<C::Group as CpaceGroup>::Scalar,
        y: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, PartyBState<C>), Spake2Error> {
        Self::start_inner(w, y, identity_a, identity_b, aad)
    }

    fn start_inner(
        w: &<C::Group as CpaceGroup>::Scalar,
        y: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, PartyBState<C>), Spake2Error> {
        // Decode N from ciphersuite constants
        let n = C::Group::from_bytes(C::N_BYTES)?;

        // pB = y*G + w*N. pB is sent, so either term is enough to guess the
        // password offline.
        let y_g = Zeroizing::new(C::Group::basepoint_mul(y));
        let w_n = Zeroizing::new(n.scalar_mul(w));
        let pb = Zeroizing::new(y_g.add(&w_n));

        let pb_bytes = pb.to_bytes();
        // ctgrind: pB is the wire key share — public by protocol design.
        pakery_core::ct::declassify(&pb_bytes);

        let state = PartyBState {
            y: y.clone(),
            w: w.clone(),
            pb_bytes: pb_bytes.clone(),
            identity_a: identity_a.to_vec(),
            identity_b: identity_b.to_vec(),
            aad: aad.to_vec(),
            _marker: core::marker::PhantomData,
        };

        Ok((pb_bytes, state))
    }
}

impl<C: Spake2Ciphersuite> PartyBState<C> {
    /// Process Party A's share.
    ///
    /// This succeeds even if the passwords differ. The result holds this party's
    /// confirmation MAC, to be sent, and the session key, which it gives out only
    /// for Party A's MAC: see [`Spake2Unconfirmed`].
    pub fn finish(self, pa_bytes: &[u8]) -> Result<Spake2Unconfirmed, Spake2Error> {
        // Decode pA and reject identity (defense-in-depth)
        let pa = C::Group::from_bytes(pa_bytes)?;
        if pa.is_identity() {
            return Err(Spake2Error::IdentityPoint);
        }

        // Decode M
        let m = C::Group::from_bytes(C::M_BYTES)?;

        // K = y * (pA - w*M)
        let w_m = Zeroizing::new(m.scalar_mul(&self.w));
        let minus_wm = Zeroizing::new(w_m.negate());
        let pa_minus_wm = Zeroizing::new(pa.add(&minus_wm));
        let k = Zeroizing::new(pa_minus_wm.scalar_mul(&self.y));

        // Check K != identity
        if k.is_identity() {
            return Err(Spake2Error::IdentityPoint);
        }

        let k_bytes = Zeroizing::new(k.to_bytes());
        let w_bytes = Zeroizing::new(C::Group::scalar_to_bytes(&self.w));
        // ctgrind: the raw group element K and the password scalar w are
        // secret transcript inputs. K is already tainted through the ephemeral
        // scalar, and w is too where it was derived from a marked password, as
        // in the CT harness; both are marked again to keep the policy explicit.
        pakery_core::ct::mark_secret(&k_bytes);
        pakery_core::ct::mark_secret(&w_bytes);

        // Build transcript
        let tt = build_transcript(
            &self.identity_a,
            &self.identity_b,
            pa_bytes,
            &self.pb_bytes,
            &k_bytes,
            &w_bytes,
        );

        // Derive key schedule (Party B)
        derive_key_schedule::<C>(&tt, &self.aad, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::MockSuite;
    use alloc::vec;

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut state = PartyBState::<MockSuite> {
            y: [0xAA; 32],
            w: [0xBB; 32],
            pb_bytes: vec![0xCC; 32],
            identity_a: vec![0xDD; 8],
            identity_b: vec![0xEE; 8],
            aad: vec![0xFF; 8],
            _marker: core::marker::PhantomData,
        };
        state.zeroize();
        assert_eq!(state.y, [0u8; 32]);
        assert_eq!(state.w, [0u8; 32]);
        assert!(state.pb_bytes.is_empty());
        assert!(state.identity_a.is_empty());
        assert!(state.identity_b.is_empty());
        assert!(state.aad.is_empty());
    }
}
