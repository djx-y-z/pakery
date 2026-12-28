//! Ristretto255 implementations of CpaceGroup and DhGroup traits.

use alloc::vec::Vec;
use core::ops::Deref;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::traits::Identity;
use curve25519_dalek::{RistrettoPoint, Scalar};
use pakery_core::crypto::dh::DhGroup;
use pakery_core::crypto::group::CpaceGroup;
use pakery_core::PakeError;
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A point that this crate wipes. An optimization barrier follows the wipe, so
/// the compiler has to keep all of it, whatever the build profile.
#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) struct Point(pub(crate) RistrettoPoint);

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.0.zeroize();
        zeroize::optimization_barrier(self);
    }
}

impl Deref for Point {
    type Target = RistrettoPoint;

    fn deref(&self) -> &RistrettoPoint {
        &self.0
    }
}

impl ConstantTimeEq for Point {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Ristretto255 group element for CPace. Wiped on drop.
#[derive(Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct Ristretto255Group {
    point: Point,
}

impl CpaceGroup for Ristretto255Group {
    type Scalar = Scalar;

    fn scalar_mul(&self, scalar: &Scalar) -> Self {
        Self {
            point: mul(&self.point, scalar),
        }
    }

    fn is_identity(&self) -> bool {
        // ctgrind: the identity-rejection outcome is a public protocol abort.
        pakery_core::ct::declassify_choice(self.point.ct_eq(&Point(RistrettoPoint::identity())))
    }

    fn to_bytes(&self) -> Vec<u8> {
        // The points encoded here can be secret (CPace's and SPAKE2's `K`,
        // SPAKE2+'s `Z` and `V`): the compressed form is wiped, and its bytes
        // are read by reference. The returned `Vec` is the caller's.
        let compressed = Zeroizing::new(self.point.compress());
        compressed.as_bytes().to_vec()
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        Ok(Self {
            point: point_from_bytes(bytes)?,
        })
    }

    fn from_uniform_bytes(bytes: &[u8]) -> Result<Self, PakeError> {
        let arr: &[u8; 64] = bytes
            .try_into()
            .map_err(|_| PakeError::InvalidInput("from_uniform_bytes requires 64 bytes"))?;
        Ok(Self {
            point: Point(RistrettoPoint::from_uniform_bytes(arr)),
        })
    }

    fn random_scalar(rng: &mut impl CryptoRng) -> Scalar {
        // Sample 64 wide bytes and reduce mod the group order. Avoids
        // `Scalar::random` from curve25519-dalek 5, which is not even
        // compiled here: it is `#[cfg(feature = "rand_core")]`, and that
        // feature is off since we dropped dalek's `group`.
        let mut wide = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *wide);
        // ctgrind: freshly sampled scalar material is secret; the wide
        // reduction below is branch-free, so taint flows into the scalar
        // and through dalek's constant-time group ops.
        pakery_core::ct::mark_secret(&*wide);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    fn add(&self, other: &Self) -> Self {
        Self {
            point: Point(self.point.0 + other.point.0),
        }
    }

    fn negate(&self) -> Self {
        Self {
            point: Point(-self.point.0),
        }
    }

    fn basepoint_mul(scalar: &Scalar) -> Self {
        Self {
            point: mul(&RISTRETTO_BASEPOINT_POINT, scalar),
        }
    }

    fn scalar_from_wide_bytes(bytes: &[u8]) -> Result<Scalar, PakeError> {
        // A reference, not a copy: the bytes are secret (SPAKE2's `w` is
        // derived from the password), and dalek reads them by reference.
        let arr: &[u8; 64] = bytes
            .try_into()
            .map_err(|_| PakeError::InvalidInput("scalar_from_wide_bytes requires 64 bytes"))?;
        Ok(Scalar::from_bytes_mod_order_wide(arr))
    }

    fn scalar_to_bytes(scalar: &Scalar) -> Zeroizing<Vec<u8>> {
        // Read by reference rather than through a by-value array: the
        // scalars encoded here can be secret (SPAKE2's `w`, SPAKE2+'s `w0`).
        Zeroizing::new(scalar.as_bytes().to_vec())
    }

    fn scalar_from_bytes(bytes: &[u8]) -> Result<Scalar, PakeError> {
        // A reference, not a copy. ctgrind: the scalar stays secret; only the
        // decisions to refuse it are declassified.
        let bytes: &[u8; 32] = bytes
            .try_into()
            .map_err(|_| PakeError::InvalidInput("invalid scalar length"))?;
        let scalar =
            scalar_from_canonical_secret(bytes).ok_or(PakeError::InvalidInput("invalid scalar"))?;
        if pakery_core::ct::declassify_choice(scalar.ct_eq(&Scalar::ZERO)) {
            return Err(PakeError::InvalidInput("scalar is zero"));
        }
        Ok(scalar)
    }
}

/// Deserialize a compressed ristretto255 point. The identity is a valid one.
pub(crate) fn point_from_bytes(bytes: &[u8]) -> Result<Point, PakeError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| PakeError::InvalidPoint)?;
    CompressedRistretto(arr)
        .decompress()
        .map(Point)
        .ok_or(PakeError::InvalidPoint)
}

/// `k * p`, constant time.
///
/// Both operands are often secret, so they come in by reference. The operators
/// also take them by value, and the copies such a call makes land where no code
/// can wipe them.
pub(crate) fn mul(p: &RistrettoPoint, k: &Scalar) -> Point {
    Point(p * k)
}

/// Parse a canonical ristretto255 scalar from secret bytes, keeping it secret.
///
/// dalek's `from_canonical_bytes` is branch-free, and only the accept/reject
/// decision is declassified, a public outcome for an honestly generated key.
/// So, as with P-256's `scalar_from_bytes`, the scalar stays secret for the
/// ctgrind harness instead of being parsed from a laundered copy. The bytes
/// come in by reference; `from_canonical_bytes` takes its own copy by value,
/// which cannot be wiped, and neither can the `CtOption` it returns. `None`
/// for a non-canonical encoding.
pub(crate) fn scalar_from_canonical_secret(bytes: &[u8; 32]) -> Option<Scalar> {
    let scalar = Scalar::from_canonical_bytes(*bytes);
    if !pakery_core::ct::declassify_choice(scalar.is_some()) {
        return None;
    }
    Some(scalar.unwrap_or(Scalar::ZERO))
}

/// The encoding of `sk * G`. The coordinates of the point are wiped: unlike the
/// encoding, they show how it was computed from the key.
fn public_key(sk: &Scalar) -> Vec<u8> {
    let point = Zeroizing::new(mul(&RISTRETTO_BASEPOINT_POINT, sk));
    let pk = point.compress().to_bytes().to_vec();
    // ctgrind: the public key is public by definition.
    pakery_core::ct::declassify(&pk);
    pk
}

/// Ristretto255 Diffie-Hellman group (byte-level operations).
///
/// **Note:** [`derive_keypair`](DhGroup::derive_keypair) uses the
/// `"OPAQUE-DeriveDiffieHellmanKeyPair"` info label, making this
/// implementation OPAQUE-specific. Using it outside OPAQUE will produce
/// keys scoped to the OPAQUE domain separator.
pub struct Ristretto255Dh;

impl DhGroup for Ristretto255Dh {
    // Ristretto255: 32-byte canonical scalar, 32-byte compressed point.
    const SK_LEN: usize = 32;
    const PK_LEN: usize = 32;

    fn validate_public_key(pk: &[u8]) -> Result<(), PakeError> {
        if bool::from(point_from_bytes(pk)?.ct_eq(&Point(RistrettoPoint::identity()))) {
            return Err(PakeError::IdentityPoint);
        }
        Ok(())
    }

    fn diffie_hellman(sk: &[u8], pk: &[u8]) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        // A reference, not a copy. ctgrind: the secret key stays secret
        // through the parse (only the accept/reject decision is
        // declassified), so the DH result is secret as well.
        let sk: &[u8; 32] = sk
            .try_into()
            .map_err(|_| PakeError::InvalidInput("invalid secret key length"))?;
        let scalar = Zeroizing::new(
            scalar_from_canonical_secret(sk).ok_or(PakeError::InvalidInput("invalid scalar"))?,
        );
        if pakery_core::ct::declassify_choice(scalar.ct_eq(&Scalar::ZERO)) {
            return Err(PakeError::InvalidInput("secret key is zero"));
        }
        let pk_point = point_from_bytes(pk)?;

        // The key and the shared point are wiped on every path out.
        let result = Zeroizing::new(mul(&pk_point, &scalar));
        // ctgrind: the identity-rejection outcome is a public protocol abort.
        if pakery_core::ct::declassify_choice(result.ct_eq(&Point(RistrettoPoint::identity()))) {
            return Err(PakeError::IdentityPoint);
        }
        let compressed = Zeroizing::new(result.compress());
        let out = compressed.as_bytes().to_vec();
        // ctgrind: the DH output is secret key material — already tainted
        // through the scalar; marked again to keep the policy explicit.
        pakery_core::ct::mark_secret(&out);
        Ok(Zeroizing::new(out))
    }

    fn derive_keypair(seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        use crate::oprf_ristretto::Ristretto255Oprf;
        use pakery_core::crypto::oprf::Oprf;

        // ctgrind: the seed is secret key material whoever drew it, and
        // OPAQUE passes its ephemeral key shares' RNG bytes straight in.
        // Marked here, the key and every product with it run tainted.
        pakery_core::ct::mark_secret(seed);
        let sk_bytes = Ristretto255Oprf::derive_key(seed, b"OPAQUE-DeriveDiffieHellmanKeyPair")?;
        let sk: &[u8; 32] = sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| PakeError::ProtocolError("invalid key size"))?;
        let scalar = Zeroizing::new(scalar_from_canonical_secret(sk).ok_or(
            PakeError::ProtocolError("invalid scalar from DeriveKeyPair"),
        )?);

        let pk = public_key(&scalar);
        Ok((sk_bytes, pk))
    }

    fn generate_keypair(
        rng: &mut impl CryptoRng,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PakeError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        // ctgrind: the keypair seed is fresh secret material.
        pakery_core::ct::mark_secret(&seed);
        let result = Self::derive_keypair(&seed);
        seed.zeroize();
        result
    }

    fn public_key_from_private(sk: &[u8]) -> Result<Vec<u8>, PakeError> {
        // A reference, not a copy. ctgrind: the key stays secret through the
        // parse; only the accept/reject decision is declassified.
        let sk: &[u8; 32] = sk
            .try_into()
            .map_err(|_| PakeError::InvalidInput("invalid secret key length"))?;
        let scalar = Zeroizing::new(
            scalar_from_canonical_secret(sk).ok_or(PakeError::InvalidInput("invalid scalar"))?,
        );
        if pakery_core::ct::declassify_choice(scalar.ct_eq(&Scalar::ZERO)) {
            return Err(PakeError::InvalidInput("secret key is zero"));
        }
        Ok(public_key(&scalar))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakery_core::crypto::CpaceGroup;

    /// Wiping an element leaves the identity, and one that is just dropped is
    /// wiped too.
    #[test]
    fn group_elements_are_wiped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>() {}
        wiped_on_drop::<Ristretto255Group>();
        let mut element = Ristretto255Group {
            point: Point(RISTRETTO_BASEPOINT_POINT),
        };
        element.zeroize();
        assert!(element.is_identity());
        // An element can equal the identity and still keep a coordinate.
        let identity = RistrettoPoint::identity();
        assert_eq!(
            alloc::format!("{:?}", element.point.0),
            alloc::format!("{identity:?}")
        );
    }

    /// `scalar_to_bytes` must produce the canonical 32-byte little-endian
    /// encoding (roadmap item 8: CPace itself never serializes scalars, so
    /// only a direct contract test constrains this trait method).
    #[test]
    fn scalar_to_bytes_roundtrips_canonical_encoding() {
        let mut wide = [0u8; 64];
        wide[0] = 5; // 5 < group order: reduction is the identity
        let scalar = <Ristretto255Group as CpaceGroup>::scalar_from_wide_bytes(&wide).unwrap();
        let bytes = <Ristretto255Group as CpaceGroup>::scalar_to_bytes(&scalar);
        let mut expected = [0u8; 32];
        expected[0] = 5;
        assert_eq!(*bytes, expected);
        assert_eq!(
            Ristretto255Group::scalar_from_bytes(&bytes).unwrap(),
            scalar
        );
    }

    /// `scalar_from_bytes` accepts the scalars from 1 to l - 1 and nothing else.
    #[test]
    fn scalar_from_bytes_accepts_only_canonical_scalars() {
        // 256 has a zero as its first byte, and is not zero.
        for scalar in [Scalar::ONE, Scalar::from(256u32), -Scalar::ONE] {
            let bytes = Ristretto255Group::scalar_to_bytes(&scalar);
            assert_eq!(
                Ristretto255Group::scalar_from_bytes(&bytes).unwrap(),
                scalar
            );
        }
        let largest = Ristretto255Group::scalar_to_bytes(&-Scalar::ONE);
        let above = |by| {
            let mut bytes = largest.clone();
            bytes[0] += by;
            bytes
        };
        // The order, and one more, which a reduction would turn into 1.
        for bad in [&above(1)[..], &above(2), &[0xFF; 32], &[0; 32]] {
            assert!(matches!(
                Ristretto255Group::scalar_from_bytes(bad),
                Err(PakeError::InvalidInput(_))
            ));
        }
        for len in [0, 31, 33, 64] {
            assert!(matches!(
                Ristretto255Group::scalar_from_bytes(&alloc::vec![1; len]),
                Err(PakeError::InvalidInput(_))
            ));
        }
    }

    /// `public_key_from_private` must reproduce the public key of
    /// `derive_keypair` (roadmap item 8: the P-256 twin has this test in
    /// pakery-tests, the ristretto255 side was unconstrained).
    #[test]
    fn public_key_from_private_matches_derive_keypair() {
        use pakery_core::crypto::DhGroup;
        let (sk, pk) = Ristretto255Dh::derive_keypair(&[7u8; 32]).unwrap();
        let pk2 = Ristretto255Dh::public_key_from_private(&sk).unwrap();
        assert_eq!(pk, pk2);
        assert_eq!(pk.len(), 32);
        assert!(Ristretto255Dh::public_key_from_private(&[0u8; 31]).is_err());
        // A zero key: its public key would be the identity.
        assert!(Ristretto255Dh::public_key_from_private(&[0u8; 32]).is_err());
    }
}
