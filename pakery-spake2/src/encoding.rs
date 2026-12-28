//! RFC 9382 transcript encoding.
//!
//! SPAKE2 uses 8-byte little-endian length prefixes (not LEB128).

use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Encode a length as 8-byte little-endian.
fn encode_le_u64(len: usize) -> [u8; 8] {
    (len as u64).to_le_bytes()
}

/// Append LE64(len) || data to buf.
fn append_lv(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&encode_le_u64(data.len()));
    buf.extend_from_slice(data);
}

/// Build the SPAKE2 transcript TT per RFC 9382 §3.3.
///
/// ```text
/// TT = len(A)  || A
///   || len(B)  || B
///   || len(S)  || S
///   || len(T)  || T
///   || len(K)  || K
///   || len(w)  || w
/// ```
///
/// Where S = pA, T = pB for the directed case.
pub fn build_transcript(
    identity_a: &[u8],
    identity_b: &[u8],
    pa: &[u8],
    pb: &[u8],
    k: &[u8],
    w: &[u8],
) -> Zeroizing<Vec<u8>> {
    let fields = [identity_a, identity_b, pa, pb, k, w];
    // K and w are secret, so the buffer is allocated once, at its final size:
    // one that grows is freed unwiped, with K already in it.
    let len: usize = fields.iter().map(|field| 8 + field.len()).sum();
    let mut tt = Zeroizing::new(Vec::with_capacity(len));
    for field in fields {
        append_lv(&mut tt, field);
    }
    debug_assert_eq!(tt.len(), len, "the transcript buffer was mis-sized");
    tt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_le_u64() {
        assert_eq!(encode_le_u64(0), [0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(encode_le_u64(1), [1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(encode_le_u64(256), [0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_append_lv() {
        let mut buf = Vec::new();
        append_lv(&mut buf, b"test");
        assert_eq!(buf.len(), 8 + 4);
        assert_eq!(&buf[..8], &[4, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&buf[8..], b"test");
    }

    #[test]
    fn test_build_transcript_empty_identities() {
        let tt = build_transcript(b"", b"", b"pa", b"pb", b"k", b"w");
        // 6 fields: each has 8-byte length prefix
        // empty + empty + 2 + 2 + 1 + 1 = 6 bytes of data + 6*8 = 48 prefix
        assert_eq!(tt.len(), 54); // 48 bytes prefix (6*8) + 0+0+2+2+1+1 data
    }
}
