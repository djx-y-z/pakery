//! P-256 (NIST P-256 / secp256r1) implementation of the CpaceGroup trait.

use alloc::vec::Vec;
use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, Tag};
use p256::hash2curve::GroupDigest;
use p256::{AffinePoint, FieldBytes, NistP256, ProjectivePoint, Scalar, Sec1Point};
use pakery_core::crypto::group::CpaceGroup;
use pakery_core::PakeError;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::oprf_p256::{self, mul};

/// DST for hash-to-curve in `from_uniform_bytes`.
const HASH_TO_CURVE_DST: &[u8] = b"PAKE-P256-HashToCurve-v1";

/// P-256 group element for CPace and SPAKE2 protocols. Wiped on drop.
#[derive(Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct P256Group {
    point: ProjectivePoint,
}

impl CpaceGroup for P256Group {
    type Scalar = Scalar;

    fn scalar_mul(&self, scalar: &Scalar) -> Self {
        Self {
            point: mul(&self.point, scalar),
        }
    }

    fn is_identity(&self) -> bool {
        use subtle::ConstantTimeEq;
        // ctgrind: the identity-rejection outcome is a public protocol abort.
        pakery_core::ct::declassify_choice(self.point.ct_eq(&ProjectivePoint::IDENTITY))
    }

    fn to_bytes(&self) -> Vec<u8> {
        // SEC1 uncompressed encoding: `0x04 || x || y` (65 bytes), or the
        // one-byte SEC1 identity encoding `0x00` for the identity -- the
        // bytes sec1's own `to_sec1_point(false)` produces, without its
        // dispatch on the tag byte. Constant time for a secret point (the
        // shared `K` of CPace and SPAKE2, SPAKE2+'s `Z` and `V`): the affine
        // conversion inverts `z` with a constant-time inversion, and the
        // coordinates are read without a branch.
        use subtle::ConstantTimeEq;
        // ctgrind: only whether the point is the identity is declassified.
        // The length of the encoding shows it to any caller anyway, and every
        // caller in this workspace treats it as public: it rules the identity
        // out first for a secret point (CPace's and SPAKE2's `K`, SPAKE2+'s
        // `Z` and `V`), and otherwise encodes a point it sends (the key
        // shares, SPAKE2+'s `L`) or a public constant (SPAKE2+'s `M` and `N`).
        if pakery_core::ct::declassify_choice(self.point.ct_eq(&ProjectivePoint::IDENTITY)) {
            return alloc::vec![0x00];
        }
        let mut affine = self.point.to_affine();
        // Room for all 65 bytes up front: the pushes below never reallocate,
        // so no copy of the coordinates is left unwiped in a freed buffer.
        // The affine copy and the coordinate bytes are wiped; the returned
        // `Vec` is the caller's.
        let mut out = Vec::with_capacity(65);
        out.push(0x04);
        let mut x = affine.x();
        out.extend_from_slice(&x);
        x.zeroize();
        let mut y = affine.y();
        out.extend_from_slice(&y);
        y.zeroize();
        affine.zeroize();
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        // Accept compressed (33 bytes) and uncompressed (65 bytes) SEC1 only.
        // Identity (0x00) and compact (0x05) SEC1 tags are rejected.
        //
        // These two are NOT equally load-bearing, so do not "simplify" this
        // guard away. Rejecting the identity is defense-in-depth: every
        // caller re-checks `is_identity()` anyway. Rejecting compact is the
        // SOLE barrier -- `sec1` 0.8 parses `0x05 || x` happily
        // (`is_compressed()` is false for `Tag::Compact`), and
        // `AffinePoint::from_sec1_point` decompacts it straight back to the
        // same point as `0x02/0x03 || x`. Drop this check and every P-256
        // group element gains a second, malleable encoding (issue #13).
        let encoded = Sec1Point::from_bytes(bytes).map_err(|_| PakeError::InvalidPoint)?;
        if !encoded.is_compressed() && encoded.tag() != Tag::Uncompressed {
            return Err(PakeError::InvalidPoint);
        }
        let affine = AffinePoint::from_sec1_point(&encoded);
        if affine.is_none().into() {
            return Err(PakeError::InvalidPoint);
        }
        Ok(Self {
            point: affine.expect("validated by is_none check above").into(),
        })
    }

    fn from_uniform_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        if bytes.len() != 64 {
            return Err(PakeError::InvalidInput(
                "from_uniform_bytes requires 64 bytes",
            ));
        }
        let point = NistP256::hash_from_bytes(&[bytes], &[HASH_TO_CURVE_DST])
            .map_err(|_| PakeError::ProtocolError("hash-to-curve failed"))?;
        Ok(Self { point })
    }

    fn random_scalar(rng: &mut impl CryptoRng) -> Scalar {
        // Generate a uniformly-random scalar by 32-byte rejection sampling:
        // draw 32 bytes, accept iff they are a canonical scalar (zero
        // included: the trait asks only for a random scalar). The base-mode
        // OPRF's blind draws the same 32 bytes per candidate (and redraws
        // zero too), and the RFC 9497 / RFC 9807 vector tests replay a
        // deterministic scalar through it; no vector replays through this
        // function (the P-256 CPace, SPAKE2 and SPAKE2+ vectors pass their
        // scalars in directly), so `random_scalar_redraws_on_out_of_range`
        // below pins its byte consumption instead.
        //
        // ctgrind: candidates are not marked — accepting or rejecting one is a
        // public retry decision taken before the value means anything, and
        // memcheck would flag it inside p256's CtOption. The accepted value is
        // the secret: it is marked, and the scalar re-derived from the marked
        // bytes, so the taint carries into every operation on it (CPace's
        // `K`, the SPAKE2 and SPAKE2+ ephemerals, the SPAKE2+ verifier's
        // `V`), as in the RFC 9497 suites' `random_scalar`.
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *bytes);
            // Copied in place rather than through a by-value array, and the
            // candidate wiped once it is decided on, so the only copies left
            // unwiped are `from_repr`'s own argument and the `CtOption` it
            // returns.
            let mut fb = FieldBytes::default();
            fb.copy_from_slice(&*bytes);
            let mut result = Option::<Scalar>::from(Scalar::from_repr(fb));
            fb.zeroize();
            let accepted = result.is_some();
            result.zeroize();
            if accepted {
                pakery_core::ct::mark_secret(&*bytes);
                let mut fb = FieldBytes::default();
                fb.copy_from_slice(&*bytes);
                let scalar = Scalar::from_repr(fb).unwrap_or(Scalar::ZERO);
                fb.zeroize();
                return scalar;
            }
        }
    }

    fn add(&self, other: &Self) -> Self {
        Self {
            point: self.point + other.point,
        }
    }

    fn negate(&self) -> Self {
        Self { point: -self.point }
    }

    fn basepoint_mul(scalar: &Scalar) -> Self {
        Self {
            point: mul(&ProjectivePoint::GENERATOR, scalar),
        }
    }

    fn scalar_from_wide_bytes(bytes: &[u8]) -> Result<Scalar, PakeError> {
        if bytes.len() != 64 {
            return Err(PakeError::InvalidInput(
                "scalar_from_wide_bytes requires 64 bytes",
            ));
        }

        // Interpret 64 bytes as big-endian 512-bit integer, reduce mod group order n.
        // Split into high (first 32 bytes) and low (last 32 bytes).
        // result = reduce(high) * R + reduce(low), where R = 2^256 mod n.
        //
        // The bytes are secret (SPAKE2's `w` is derived from the password), so
        // each half is copied straight into a buffer that is wiped after its
        // reduction, and the reduced halves are wiped once combined, as in
        // `reduce_48_to_scalar`.
        let mut high_fb = FieldBytes::default();
        high_fb.copy_from_slice(&bytes[..32]);
        let mut high = <Scalar as Reduce<FieldBytes>>::reduce(&high_fb);
        high_fb.zeroize();

        let mut low_fb = FieldBytes::default();
        low_fb.copy_from_slice(&bytes[32..]);
        let mut low = <Scalar as Reduce<FieldBytes>>::reduce(&low_fb);
        low_fb.zeroize();

        let mut shifted = high * r_constant();
        let scalar = shifted + low;
        high.zeroize();
        low.zeroize();
        shifted.zeroize();
        Ok(scalar)
    }

    fn scalar_to_bytes(scalar: &Scalar) -> Zeroizing<Vec<u8>> {
        // The scalars encoded here can be secret (SPAKE2's `w`, SPAKE2+'s
        // `w0`), so the `FieldBytes` is wiped too.
        let mut repr = scalar.to_repr();
        let out = Zeroizing::new(repr.to_vec());
        repr.zeroize();
        out
    }

    fn scalar_from_bytes(bytes: &[u8]) -> Result<Scalar, PakeError> {
        // ctgrind: the scalar stays secret; only the decisions to refuse it are
        // declassified.
        let scalar = oprf_p256::scalar_from_bytes(bytes)?;
        if pakery_core::ct::declassify_choice(scalar.is_zero()) {
            return Err(PakeError::InvalidInput("scalar is zero"));
        }
        Ok(scalar)
    }
}

/// Pre-computed constant R = 2^256 mod n for P-256.
///
/// n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
/// R = 0x00000000FFFFFFFF00000000000000004319055258E8617B0C46353D039CDAAF
fn r_constant() -> Scalar {
    Scalar::from_repr(FieldBytes::from([
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x43, 0x19, 0x05, 0x52, 0x58, 0xE8, 0x61, 0x7B, 0x0C, 0x46, 0x35, 0x3D, 0x03, 0x9C,
        0xDA, 0xAF,
    ]))
    .expect("R constant is a valid P-256 scalar")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use pakery_core::crypto::CpaceGroup;

    /// Wiping an element leaves the identity, and one that is just dropped is
    /// wiped too.
    #[test]
    fn group_elements_are_wiped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>() {}
        wiped_on_drop::<P256Group>();
        let mut element = P256Group {
            point: ProjectivePoint::GENERATOR,
        };
        element.zeroize();
        assert!(element.is_identity());
        // An element can equal the identity and still keep a coordinate.
        assert_eq!(
            alloc::format!("{:?}", element.point),
            alloc::format!("{:?}", ProjectivePoint::IDENTITY)
        );
    }

    /// `random_scalar` draws exactly 32 bytes per candidate, redraws on one
    /// that is not a canonical scalar, and returns the first that is.
    #[test]
    fn random_scalar_redraws_on_out_of_range() {
        /// Replays `.0` and panics if a draw would run past its end.
        struct ScriptedRng<'a>(&'a [u8]);
        impl rand_core::TryRng for ScriptedRng<'_> {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                let mut b = [0u8; 4];
                self.try_fill_bytes(&mut b)?;
                Ok(u32::from_le_bytes(b))
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                let mut b = [0u8; 8];
                self.try_fill_bytes(&mut b)?;
                Ok(u64::from_le_bytes(b))
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                let (head, rest) = self.0.split_at(dst.len());
                dst.copy_from_slice(head);
                self.0 = rest;
                Ok(())
            }
        }
        impl rand_core::TryCryptoRng for ScriptedRng<'_> {}

        // `0xff..ff` is not below the group order, so it is redrawn; the next
        // 32 bytes are, and are returned as they stand, nothing left over.
        let accepted = [0x11u8; 32];
        let script = [[0xffu8; 32].as_slice(), &accepted].concat();
        let mut rng = ScriptedRng(&script);
        let scalar = <P256Group as CpaceGroup>::random_scalar(&mut rng);
        assert!(rng.0.is_empty());
        assert_eq!(
            scalar,
            Scalar::from_repr(FieldBytes::from(accepted)).unwrap()
        );
    }

    /// The constant-time `to_bytes` agrees with sec1's own uncompressed
    /// encoding, which it replaces: on the generator and its negation, on
    /// `k * G` for `k = 1..=64`, on hash-to-curve outputs, and on the
    /// identity, canonical and computed, which sec1 encodes as `0x00`.
    #[test]
    fn to_bytes_matches_sec1() {
        let sec1 = |p: &ProjectivePoint| p.to_affine().to_sec1_point(false).as_bytes().to_vec();
        let mut points = alloc::vec![ProjectivePoint::GENERATOR, -ProjectivePoint::GENERATOR];
        let mut k = ProjectivePoint::IDENTITY;
        for i in 0u8..64 {
            k += ProjectivePoint::GENERATOR;
            points.push(k);
            points.push(
                <P256Group as CpaceGroup>::from_uniform_bytes(&[i; 64])
                    .unwrap()
                    .point,
            );
        }
        for point in points {
            let encoded = P256Group { point }.to_bytes();
            assert_eq!(encoded.len(), 65);
            assert_eq!(encoded, sec1(&point));
        }
        let identity = P256Group {
            point: ProjectivePoint::IDENTITY,
        }
        .to_bytes();
        assert_eq!(identity, sec1(&ProjectivePoint::IDENTITY));
        assert_eq!(identity, [0x00]);
        // A computed identity need not have the canonical coordinates
        // `(0:1:0)`; only `z` decides, so `G + (-G)` encodes the same.
        let computed = P256Group {
            point: ProjectivePoint::GENERATOR + -ProjectivePoint::GENERATOR,
        }
        .to_bytes();
        assert_eq!(computed, [0x00]);
    }

    /// `from_bytes` accepts compressed and uncompressed SEC1 but must reject
    /// the identity (`0x00`) and compact (`0x05`) tags — compact is a second,
    /// malleable encoding of a compressed point (cf. issue #13, where the
    /// sibling OPAQUE parser accepted a decompactable tag flip).
    #[test]
    fn from_bytes_rejects_identity_and_compact_sec1() {
        let uncompressed = P256Group {
            point: ProjectivePoint::GENERATOR,
        }
        .to_bytes();
        assert_eq!(uncompressed.len(), 65);
        assert!(P256Group::from_bytes(&uncompressed).is_ok());

        let compressed = ProjectivePoint::GENERATOR
            .to_affine()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        assert_eq!(compressed.len(), 33);
        assert!(P256Group::from_bytes(&compressed).is_ok());

        let mut compact = compressed;
        compact[0] = 0x05;
        assert!(P256Group::from_bytes(&compact).is_err());

        assert!(P256Group::from_bytes(&[0x00]).is_err());
    }

    /// `scalar_to_bytes` must produce the canonical 32-byte big-endian SEC1
    /// encoding (roadmap item 8: CPace itself never serializes scalars, so
    /// only a direct contract test constrains this trait method).
    #[test]
    fn scalar_to_bytes_roundtrips_canonical_encoding() {
        let mut wide = [0u8; 64];
        wide[63] = 5; // 5 < group order: reduction is the identity
        let scalar = <P256Group as CpaceGroup>::scalar_from_wide_bytes(&wide).unwrap();
        let bytes = <P256Group as CpaceGroup>::scalar_to_bytes(&scalar);
        let mut expected = [0u8; 32];
        expected[31] = 5;
        assert_eq!(*bytes, expected);
        assert_eq!(P256Group::scalar_from_bytes(&bytes).unwrap(), scalar);
    }

    /// `scalar_from_bytes` accepts the scalars from 1 to n - 1 and nothing else.
    #[test]
    fn scalar_from_bytes_accepts_only_canonical_scalars() {
        // 256 has a zero as its last byte, and is not zero.
        for scalar in [Scalar::ONE, Scalar::from(256u32), -Scalar::ONE] {
            let bytes = P256Group::scalar_to_bytes(&scalar);
            assert_eq!(P256Group::scalar_from_bytes(&bytes).unwrap(), scalar);
        }
        let largest = P256Group::scalar_to_bytes(&-Scalar::ONE);
        let above = |by| {
            let mut bytes = largest.clone();
            bytes[31] += by;
            bytes
        };
        // The order, and one more, which a reduction would turn into 1.
        for bad in [&above(1)[..], &above(2), &[0xFF; 32], &[0; 32]] {
            assert!(matches!(
                P256Group::scalar_from_bytes(bad),
                Err(PakeError::InvalidInput(_))
            ));
        }
        for len in [0, 31, 33, 64] {
            assert!(matches!(
                P256Group::scalar_from_bytes(&alloc::vec![1; len]),
                Err(PakeError::InvalidInput(_))
            ));
        }
    }

    /// Known-answer test for `from_uniform_bytes` (RFC 9380 hash-to-curve
    /// with this crate's own `PAKE-P256-HashToCurve-v1` DST).
    ///
    /// This function is otherwise **unconstrained** by the suite: the P-256
    /// CPace tests are round-trip only (our suite deliberately deviates from
    /// the draft — own DSI, SHA-512 — so no official vector applies), and
    /// initiator and responder derive the generator the same way, so any
    /// drift moves both sides together and stays invisible. Without this KAT,
    /// perturbing `HASH_TO_CURVE_DST` or returning a different point leaves
    /// the whole suite green.
    ///
    /// Provenance: both vectors were computed with the **pre-bump** stack
    /// (`p256` 0.13.2 + `sha2` 0.10), independently of the code path they
    /// constrain, and are reproduced bit-exactly by `p256` 0.14 + `sha2` 0.11.
    #[test]
    fn from_uniform_bytes_matches_pinned_vectors() {
        // Input A: 0x00..=0x3F.
        let sequential: [u8; 64] = core::array::from_fn(|i| i as u8);
        const EXPECTED_SEQUENTIAL: [u8; 65] = [
            0x04, 0x73, 0xA2, 0x3B, 0x93, 0x2D, 0x51, 0x59, 0x7A, 0x07, 0xC4, 0xC0, 0xD9, 0xD5,
            0xE2, 0xD4, 0x7C, 0x54, 0xDB, 0x6A, 0x03, 0x27, 0x85, 0x15, 0x86, 0xB3, 0x36, 0x41,
            0x5E, 0x9E, 0xBF, 0x0A, 0x39, 0x22, 0xE0, 0xDA, 0xF7, 0xFE, 0x14, 0xA8, 0x46, 0x6C,
            0x3E, 0x5F, 0xA9, 0xF6, 0xF7, 0x99, 0x79, 0xB7, 0x30, 0xA0, 0xC5, 0x11, 0xFA, 0x9E,
            0x02, 0x2A, 0x66, 0x20, 0x41, 0xF8, 0x87, 0xF6, 0x9C,
        ];
        let point = <P256Group as CpaceGroup>::from_uniform_bytes(&sequential).unwrap();
        assert_eq!(point.to_bytes(), EXPECTED_SEQUENTIAL);

        // Input B: all 0xFF — a different field element.
        const EXPECTED_ALL_FF: [u8; 65] = [
            0x04, 0x81, 0xCE, 0x8C, 0x86, 0xFA, 0x3D, 0xF4, 0x25, 0xB3, 0x3A, 0xB4, 0x7E, 0x0D,
            0x8F, 0x7F, 0xD2, 0x31, 0x6F, 0xFB, 0x0E, 0xBC, 0x8B, 0x0F, 0x0D, 0x3E, 0x12, 0x04,
            0x70, 0xC6, 0xDC, 0xEB, 0x61, 0x4C, 0x14, 0x50, 0xA8, 0xDB, 0x47, 0x8F, 0xF3, 0x6D,
            0x1B, 0x99, 0x70, 0x22, 0xD6, 0x22, 0xFB, 0x67, 0x29, 0xC9, 0x00, 0xDE, 0x54, 0x46,
            0xC0, 0x23, 0x3B, 0x1B, 0x55, 0x8C, 0x95, 0xC2, 0x89,
        ];
        let point = <P256Group as CpaceGroup>::from_uniform_bytes(&[0xFFu8; 64]).unwrap();
        assert_eq!(point.to_bytes(), EXPECTED_ALL_FF);

        // Length contract.
        assert!(<P256Group as CpaceGroup>::from_uniform_bytes(&[0u8; 63]).is_err());
        assert!(<P256Group as CpaceGroup>::from_uniform_bytes(&[0u8; 65]).is_err());
    }

    /// Known-answer test for the wide reduction with a non-zero high half
    /// (roadmap item 8: with high = 0, `high * R + low` is insensitive to
    /// the operators and to R — mutants on both survived). Expected value is
    /// (0xABAB...AB, 512 bits) mod n, computed independently.
    #[test]
    fn scalar_from_wide_bytes_reduces_high_half() {
        let wide = [0xABu8; 64];
        let scalar = <P256Group as CpaceGroup>::scalar_from_wide_bytes(&wide).unwrap();
        let bytes = <P256Group as CpaceGroup>::scalar_to_bytes(&scalar);
        let expected = [
            0x48, 0x00, 0x69, 0xDC, 0x58, 0x3A, 0x66, 0xEE, 0x6C, 0x52, 0xE0, 0xED, 0x1D, 0x1E,
            0x35, 0x14, 0xB6, 0x15, 0x4E, 0x79, 0xE8, 0x1E, 0xEF, 0x5F, 0x27, 0x9C, 0x08, 0x90,
            0xE0, 0x10, 0xAC, 0x82,
        ];
        assert_eq!(*bytes, expected);
    }
}
