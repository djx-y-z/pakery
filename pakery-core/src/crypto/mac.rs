//! Message authentication code trait.

use crate::error::PakeError;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A message authentication code.
pub trait Mac {
    /// The tag length in bytes produced by [`mac`](Self::mac).
    ///
    /// RFC 9807 defines OPAQUE's `Nm` as the output size of the MAC, so an
    /// `OpaqueCiphersuite` whose `NM` disagrees with this value is rejected
    /// at compile time rather than silently producing a wire format no
    /// conformant peer can parse.
    const OUTPUT_SIZE: usize;

    /// Compute a MAC tag.
    fn mac(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, PakeError>;

    /// Verify a MAC tag in constant time.
    fn verify(key: &[u8], msg: &[u8], tag: &[u8]) -> Result<(), PakeError> {
        // Wiped, unlike a tag that is sent: after a mismatch this is the valid
        // tag for `msg`, which the peer did not have.
        let computed = Zeroizing::new(Self::mac(key, msg)?);
        // ctgrind: the verification outcome is a public accept/reject
        // decision; the comparison itself stays constant-time.
        if crate::ct::declassify_choice(computed.ct_eq(tag)) {
            Ok(())
        } else {
            Err(PakeError::ProtocolError("MAC verification failed"))
        }
    }
}
