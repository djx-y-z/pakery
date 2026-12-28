//! Key schedule and output per RFC 9382 §4.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use pakery_core::crypto::{Hash, Kdf, Mac};
use pakery_core::SharedSecret;

use crate::ciphersuite::Spake2Ciphersuite;
use crate::error::Spake2Error;

/// What a party holds between the exchange of shares and the check of the
/// peer's confirmation MAC.
///
/// The protocol is not complete before that MAC is verified (RFC 9382 Section
/// 3.1): until then the peer may not know the password. So the session key stays
/// in here, and only [`confirm`](Self::confirm) gives it out.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2Unconfirmed {
    /// Ke, the first half of the hash.
    #[zeroize(skip)]
    session_key: SharedSecret,
    /// This party's confirmation MAC.
    confirmation_mac: Vec<u8>,
    /// The MAC that the peer has to send.
    expected_peer_mac: Vec<u8>,
}

impl Spake2Unconfirmed {
    /// This party's confirmation MAC, to be sent to the peer.
    ///
    /// A sends its MAC first. B sends its own only after [`confirm`](Self::confirm)
    /// has accepted A's (RFC 9382 Section 3.1), so B copies it before that call.
    #[must_use]
    pub fn confirmation_mac(&self) -> &[u8] {
        &self.confirmation_mac
    }

    /// Check the peer's confirmation MAC in constant time, and return the
    /// session key if it is the right one.
    ///
    /// # Errors
    ///
    /// [`Spake2Error::ConfirmationFailed`] if it is not: the two sides differ in
    /// the password, an identity, the AAD or the shares they saw. The session key
    /// is wiped then, and the only way on is a new run of the protocol.
    pub fn confirm(mut self, peer_mac: &[u8]) -> Result<SharedSecret, Spake2Error> {
        // A wiped value holds an empty MAC, which an empty message would match.
        //
        // ctgrind: the verification outcome is a public accept/reject
        // decision; the comparison itself stays constant-time.
        if self.expected_peer_mac.is_empty()
            || !pakery_core::ct::declassify_choice(self.expected_peer_mac.ct_eq(peer_mac))
        {
            return Err(Spake2Error::ConfirmationFailed);
        }
        Ok(core::mem::replace(
            &mut self.session_key,
            SharedSecret::new(Vec::new()),
        ))
    }
}

/// Derive the key schedule from transcript TT.
///
/// Per RFC 9382 §4:
/// 1. `Ke || Ka = Hash(TT)` (first NH/2 = Ke, second NH/2 = Ka)
/// 2. `PRK = KDF.extract(salt=[], ikm=Ka)`
/// 3. `KcA || KcB = KDF.expand(PRK, "ConfirmationKeys" || AAD, NH)`
/// 4. `cA = MAC(KcA, TT)`, `cB = MAC(KcB, TT)`
pub fn derive_key_schedule<C: Spake2Ciphersuite>(
    tt: &[u8],
    aad: &[u8],
    is_party_a: bool,
) -> Result<Spake2Unconfirmed, Spake2Error> {
    // Step 1: Hash(TT) → Ke || Ka, the two halves of the whole digest
    const {
        assert!(
            <C::Hash as Hash>::OUTPUT_SIZE == C::NH,
            "Spake2Ciphersuite::NH must equal Hash::OUTPUT_SIZE"
        )
    };
    const {
        assert!(
            C::NH >= 32,
            "Spake2Ciphersuite::NH must be at least 32 (RFC 9382 Section 3.2)"
        )
    };
    let hash_tt = Zeroizing::new(C::Hash::digest(tt));
    let half = C::NH / 2;
    let ke = &hash_tt[..half];
    let ka = &hash_tt[half..C::NH];

    // Step 2: PRK = KDF.extract(salt=[], ikm=Ka)
    let prk = C::Kdf::extract(&[], ka);

    // Step 3: KcA || KcB = KDF.expand(PRK, "ConfirmationKeys" || AAD, NH)
    let mut info = Vec::from(b"ConfirmationKeys" as &[u8]);
    info.extend_from_slice(aad);
    let kc = C::Kdf::expand(&prk, &info, C::NH)
        .map_err(|_| Spake2Error::InternalError("KDF expand failed"))?;
    let kc_a = &kc[..half];
    let kc_b = &kc[half..C::NH];

    // Step 4: cA = MAC(KcA, TT), cB = MAC(KcB, TT)
    let mac_a =
        C::Mac::mac(kc_a, tt).map_err(|_| Spake2Error::InternalError("MAC computation failed"))?;
    let mac_b =
        C::Mac::mac(kc_b, tt).map_err(|_| Spake2Error::InternalError("MAC computation failed"))?;

    let session_key = SharedSecret::new(ke.to_vec());

    if is_party_a {
        // ctgrind: our confirmation MAC goes on the wire — public once sent.
        // The expected peer MAC stays secret until compared.
        pakery_core::ct::declassify(&mac_a);
        Ok(Spake2Unconfirmed {
            session_key,
            confirmation_mac: mac_a,
            expected_peer_mac: mac_b,
        })
    } else {
        // ctgrind: our confirmation MAC goes on the wire — public once sent.
        // The expected peer MAC stays secret until compared.
        pakery_core::ct::declassify(&mac_b);
        Ok(Spake2Unconfirmed {
            session_key,
            confirmation_mac: mac_b,
            expected_peer_mac: mac_a,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn unconfirmed() -> Spake2Unconfirmed {
        Spake2Unconfirmed {
            session_key: SharedSecret::new(vec![0xAA; 32]),
            confirmation_mac: vec![0xBB; 64],
            expected_peer_mac: vec![0xCC; 64],
        }
    }

    #[test]
    fn the_expected_mac_gives_the_session_key() {
        let pending = unconfirmed();
        assert_eq!(pending.confirmation_mac(), [0xBB; 64]);
        assert_eq!(pending.confirm(&[0xCC; 64]).unwrap().as_bytes(), [0xAA; 32]);
    }

    /// One flipped bit anywhere, any other length, or this party's own MAC sent
    /// back: no key.
    #[test]
    fn any_other_mac_is_refused() {
        let mut wrong = vec![vec![0xBB; 64]];
        for bit in 0..64 * 8 {
            let mut mac = vec![0xCC; 64];
            mac[bit / 8] ^= 1 << (bit % 8);
            wrong.push(mac);
        }
        wrong.extend((0..64).chain([65, 128]).map(|len| vec![0xCC; len]));
        for mac in wrong {
            assert!(matches!(
                unconfirmed().confirm(&mac),
                Err(Spake2Error::ConfirmationFailed)
            ));
        }
    }

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    /// `session_key` is `#[zeroize(skip)]` by design: `SharedSecret` zeroizes
    /// itself on its own drop, so it must survive the struct-level call.
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut pending = unconfirmed();
        pending.zeroize();
        assert!(pending.confirmation_mac.is_empty());
        assert!(pending.expected_peer_mac.is_empty());
        // Skipped field is untouched (self-zeroizing on its own drop).
        assert_eq!(pending.session_key.as_bytes(), &[0xAA; 32]);
    }

    /// A value wiped before its time must not take an empty message for the
    /// peer's MAC.
    #[test]
    fn a_wiped_value_refuses_an_empty_mac() {
        let mut pending = unconfirmed();
        pending.zeroize();
        assert!(matches!(
            pending.confirm(&[]),
            Err(Spake2Error::ConfirmationFailed)
        ));
    }
}
