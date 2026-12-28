//! Generator calculation per draft-irtf-cfrg-cpace-21.
//!
//! ```text
//! generator_string(DSI, PRS, CI, sid, s_in_bytes):
//!     len_zpad = max(0, s_in_bytes - 1 - len(prepend_len(PRS)) - len(prepend_len(DSI)))
//!     return lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)
//!
//! calculate_generator(PRS, CI, sid):
//!     gen_str = generator_string(DSI, PRS, CI, sid, H.s_in_bytes)
//!     gen_str_hash = H.hash(gen_str, 2 * field_size_bytes)
//!     return element_derivation(gen_str_hash)
//! ```

use alloc::vec;
use alloc::vec::Vec;
use pakery_core::crypto::{CpaceGroup, Hash};
use pakery_core::encoding::{lv_cat, prepend_len};
use zeroize::Zeroizing;

use crate::ciphersuite::CpaceCiphersuite;

/// Build the generator string per the CPace specification.
///
/// Returns the concatenation `lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)`.
/// It contains the password, so it is wiped on drop.
pub fn generator_string<C: CpaceCiphersuite>(
    password: &[u8],
    ci: &[u8],
    sid: &[u8],
) -> Zeroizing<Vec<u8>> {
    let s_in_bytes = C::Hash::BLOCK_SIZE;
    let prepend_len_dsi_len = prepend_len(C::DSI).len();
    let prepend_len_prs_len = Zeroizing::new(prepend_len(password)).len();

    let len_zpad = s_in_bytes
        .saturating_sub(1)
        .saturating_sub(prepend_len_prs_len)
        .saturating_sub(prepend_len_dsi_len);

    let zpad = vec![0u8; len_zpad];
    Zeroizing::new(lv_cat(&[C::DSI, password, &zpad, ci, sid]))
}

/// Calculate the CPace generator from password, channel identifier, and session ID.
///
/// Hashes the generator string and maps the result to a group element. Whoever
/// has the element can guess the password offline, so it is wiped on drop.
///
/// Returns [`pakery_core::PakeError::IdentityPoint`] if the derived generator is the
/// identity element (defense-in-depth; spec-compliant `from_uniform_bytes`
/// implementations should never produce the identity).
pub fn calculate_generator<C: CpaceCiphersuite>(
    password: &[u8],
    ci: &[u8],
    sid: &[u8],
) -> Result<Zeroizing<C::Group>, pakery_core::PakeError> {
    const { assert!(<C::Hash as pakery_core::crypto::Hash>::OUTPUT_SIZE >= 2 * C::FIELD_SIZE_BYTES) };
    // Both hold the password or a value that allows guessing it offline.
    let gen_str = generator_string::<C>(password, ci, sid);
    let hash_output = Zeroizing::new(C::Hash::digest(&gen_str));
    // The draft hashes to exactly this length (Section 8.3), so a longer
    // digest is cut to it.
    let uniform =
        hash_output
            .get(..2 * C::FIELD_SIZE_BYTES)
            .ok_or(pakery_core::PakeError::InvalidInput(
                "hash is shorter than its OUTPUT_SIZE",
            ))?;
    let g = Zeroizing::new(C::Group::from_uniform_bytes(uniform)?);
    if g.is_identity() {
        return Err(pakery_core::PakeError::IdentityPoint);
    }
    Ok(g)
}
