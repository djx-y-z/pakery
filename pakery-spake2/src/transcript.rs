//! Key schedule and output per RFC 9382 §4.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use pakery_core::crypto::{Hash, Kdf, Mac};
use pakery_core::SharedSecret;

use crate::ciphersuite::Spake2Ciphersuite;
use crate::error::Spake2Error;

/// What a party holds after the exchange of shares: the session key and the
/// confirmation MACs.
///
/// The protocol is not complete before
/// [`verify_peer_confirmation`](Self::verify_peer_confirmation) succeeds (RFC
/// 9382 Section 3.1). The session key must not be used until then: the peer may
/// not know the password.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2Output {
    /// The session key (Ke, first half of the hash). Not to be used before the
    /// peer is confirmed.
    #[zeroize(skip)]
    pub session_key: SharedSecret,
    /// This party's confirmation MAC to send to the peer.
    pub confirmation_mac: Vec<u8>,
    /// The expected MAC from the peer.
    expected_peer_mac: Vec<u8>,
}

impl Spake2Output {
    /// Verify the peer's confirmation MAC in constant time.
    ///
    /// If this fails, drop the output: its session key is shared with nobody
    /// who can be trusted.
    pub fn verify_peer_confirmation(&self, peer_mac: &[u8]) -> Result<(), Spake2Error> {
        // A wiped output holds an empty MAC, which an empty message would
        // match.
        //
        // ctgrind: the verification outcome is a public accept/reject
        // decision; the comparison itself stays constant-time.
        if self.expected_peer_mac.is_empty()
            || !pakery_core::ct::declassify_choice(self.expected_peer_mac.ct_eq(peer_mac))
        {
            return Err(Spake2Error::ConfirmationFailed);
        }
        Ok(())
    }

    /// Consume the output and yield the session key.
    ///
    /// Because [`Spake2Output`] derives `ZeroizeOnDrop`, it cannot be
    /// pattern-destructured by the caller. This consumer extracts the
    /// session key cleanly without the boilerplate `mem::replace` shim
    /// users would otherwise have to write themselves.
    ///
    /// Both `pub` fields remain accessible; clone the one you want to
    /// keep before calling the consumer that takes the other:
    ///
    /// ```ignore
    /// output.verify_peer_confirmation(peer_mac)?;
    /// let confirmation_mac = output.confirmation_mac.clone();
    /// let session_key = output.into_session_key();
    /// ```
    #[must_use]
    pub fn into_session_key(mut self) -> SharedSecret {
        core::mem::replace(&mut self.session_key, SharedSecret::new(Vec::new()))
    }

    /// Consume the output and yield this party's confirmation MAC.
    ///
    /// Mirror of [`Self::into_session_key`].
    #[must_use]
    pub fn into_confirmation_mac(mut self) -> Vec<u8> {
        core::mem::take(&mut self.confirmation_mac)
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
) -> Result<Spake2Output, Spake2Error> {
    // Step 1: Hash(TT) → Ke || Ka
    const { assert!(<C::Hash as pakery_core::crypto::Hash>::OUTPUT_SIZE >= C::NH) };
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
        Ok(Spake2Output {
            session_key,
            confirmation_mac: mac_a,
            expected_peer_mac: mac_b,
        })
    } else {
        // ctgrind: our confirmation MAC goes on the wire — public once sent.
        // The expected peer MAC stays secret until compared.
        pakery_core::ct::declassify(&mac_b);
        Ok(Spake2Output {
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

    /// Calling `.zeroize()` on a live value must clear every secret field
    /// (roadmap item 7: catches a future field added without zeroization).
    /// `session_key` is `#[zeroize(skip)]` by design: `SharedSecret` zeroizes
    /// itself on its own drop, so it must survive the struct-level call.
    #[test]
    fn zeroize_clears_all_secret_fields() {
        let mut output = Spake2Output {
            session_key: SharedSecret::new(vec![0xAA; 32]),
            confirmation_mac: vec![0xBB; 64],
            expected_peer_mac: vec![0xCC; 64],
        };
        output.zeroize();
        assert!(output.confirmation_mac.is_empty());
        assert!(output.expected_peer_mac.is_empty());
        // Skipped field is untouched (self-zeroizing on its own drop).
        assert_eq!(output.session_key.as_bytes(), &[0xAA; 32]);
    }

    /// An output wiped before its time must not take an empty message for the
    /// peer's MAC.
    #[test]
    fn a_wiped_output_refuses_an_empty_mac() {
        let mut output = Spake2Output {
            session_key: SharedSecret::new(vec![0xAA; 32]),
            confirmation_mac: vec![0xBB; 64],
            expected_peer_mac: vec![0xCC; 64],
        };
        output.zeroize();
        assert!(matches!(
            output.verify_peer_confirmation(&[]),
            Err(Spake2Error::ConfirmationFailed)
        ));
    }
}
