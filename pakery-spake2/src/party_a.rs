//! SPAKE2 Party A (initiator) state machine.

use alloc::vec::Vec;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use pakery_core::crypto::CpaceGroup;

use crate::ciphersuite::Spake2Ciphersuite;
use crate::encoding::build_transcript;
use crate::error::Spake2Error;
use crate::transcript::{derive_key_schedule, Spake2Unconfirmed};

/// State held by Party A between sending pA and receiving pB.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PartyAState<C: Spake2Ciphersuite> {
    x: <C::Group as CpaceGroup>::Scalar,
    w: <C::Group as CpaceGroup>::Scalar,
    pa_bytes: Vec<u8>,
    identity_a: Vec<u8>,
    identity_b: Vec<u8>,
    aad: Vec<u8>,
    #[zeroize(skip)]
    _marker: core::marker::PhantomData<C>,
}

/// SPAKE2 Party A: generates the first message and processes the response.
pub struct PartyA<C: Spake2Ciphersuite>(core::marker::PhantomData<C>);

impl<C: Spake2Ciphersuite> PartyA<C> {
    /// Start the SPAKE2 protocol as Party A.
    ///
    /// `w` is the password scalar: the password hashed to a wide byte string with a memory-hard
    /// function (RFC 9382 Section 3.2), then reduced mod the group order.
    ///
    /// Returns `(pA_bytes, state)` where `pA_bytes` is sent to Party B.
    pub fn start(
        w: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(Vec<u8>, PartyAState<C>), Spake2Error> {
        // Only the state keeps the scalars: this copy is wiped here.
        let x = Zeroizing::new(C::Group::random_scalar(rng));
        Self::start_inner(w, &x, identity_a, identity_b, aad)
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
        x: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, PartyAState<C>), Spake2Error> {
        Self::start_inner(w, x, identity_a, identity_b, aad)
    }

    fn start_inner(
        w: &<C::Group as CpaceGroup>::Scalar,
        x: &<C::Group as CpaceGroup>::Scalar,
        identity_a: &[u8],
        identity_b: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, PartyAState<C>), Spake2Error> {
        // Decode M from ciphersuite constants
        let m = C::Group::from_bytes(C::M_BYTES)?;

        // pA = x*G + w*M. pA is sent, so either term is enough to guess the
        // password offline.
        let x_g = Zeroizing::new(C::Group::basepoint_mul(x));
        let w_m = Zeroizing::new(m.scalar_mul(w));
        let pa = Zeroizing::new(x_g.add(&w_m));

        let pa_bytes = pa.to_bytes();
        // ctgrind: pA is the wire key share — public by protocol design.
        pakery_core::ct::declassify(&pa_bytes);

        let state = PartyAState {
            x: x.clone(),
            w: w.clone(),
            pa_bytes: pa_bytes.clone(),
            identity_a: identity_a.to_vec(),
            identity_b: identity_b.to_vec(),
            aad: aad.to_vec(),
            _marker: core::marker::PhantomData,
        };

        Ok((pa_bytes, state))
    }
}

impl<C: Spake2Ciphersuite> PartyAState<C> {
    /// Process Party B's share.
    ///
    /// This succeeds even if the passwords differ. The result holds this party's
    /// confirmation MAC, to be sent, and the session key, which it gives out only
    /// for Party B's MAC: see [`Spake2Unconfirmed`].
    pub fn finish(self, pb_bytes: &[u8]) -> Result<Spake2Unconfirmed, Spake2Error> {
        // Decode pB and reject identity (defense-in-depth)
        let pb = C::Group::from_bytes(pb_bytes)?;
        if pb.is_identity() {
            return Err(Spake2Error::IdentityPoint);
        }

        // Decode N
        let n = C::Group::from_bytes(C::N_BYTES)?;

        // K = x * (pB - w*N)
        let w_n = Zeroizing::new(n.scalar_mul(&self.w));
        let minus_wn = Zeroizing::new(w_n.negate());
        let pb_minus_wn = Zeroizing::new(pb.add(&minus_wn));
        let k = Zeroizing::new(pb_minus_wn.scalar_mul(&self.x));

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
            &self.pa_bytes,
            pb_bytes,
            &k_bytes,
            &w_bytes,
        );

        // Derive key schedule (Party A)
        derive_key_schedule::<C>(&tt, &self.aad, true)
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
        let mut state = PartyAState::<MockSuite> {
            x: [0xAA; 32],
            w: [0xBB; 32],
            pa_bytes: vec![0xCC; 32],
            identity_a: vec![0xDD; 8],
            identity_b: vec![0xEE; 8],
            aad: vec![0xFF; 8],
            _marker: core::marker::PhantomData,
        };
        state.zeroize();
        assert_eq!(state.x, [0u8; 32]);
        assert_eq!(state.w, [0u8; 32]);
        assert!(state.pa_bytes.is_empty());
        assert!(state.identity_a.is_empty());
        assert!(state.identity_b.is_empty());
        assert!(state.aad.is_empty());
    }
}
