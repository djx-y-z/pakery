//! Integration tests for the pakery crates. The tests are in `tests/`.
//!
//! The library holds what no test binary can check: that a suite which declares
//! a wrong length does not build. Each such example stands next to one that does
//! build and that differs from it only in the numbers.

use pakery_core::crypto::{CpaceGroup, Hash};
use pakery_crypto::{
    HkdfSha512, HmacSha512, Ristretto255Group, Sha512Hash, SPAKE2_M_COMPRESSED, SPAKE2_N_COMPRESSED,
};
use pakery_spake2::Spake2Ciphersuite;
use pakery_spake2plus::{Prover, Spake2PlusCiphersuite, Verifier};

/// SHA-512, cut to its first `LEN` bytes.
#[derive(Clone)]
struct CutHash<const LEN: usize>(Sha512Hash);

impl<const LEN: usize> Hash for CutHash<LEN> {
    const OUTPUT_SIZE: usize = LEN;
    fn new() -> Self {
        Self(Sha512Hash::new())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        self.0.finalize()[..LEN].to_vec()
    }
}

/// A suite whose hash returns `LEN` bytes, and which declares `NH`.
struct Suite<const LEN: usize, const NH: usize>;

impl<const LEN: usize, const NH: usize> Spake2Ciphersuite for Suite<LEN, NH> {
    type Group = Ristretto255Group;
    type Hash = CutHash<LEN>;
    type Kdf = HkdfSha512;
    type Mac = HmacSha512;
    const NH: usize = NH;
    const M_BYTES: &'static [u8] = &SPAKE2_M_COMPRESSED;
    const N_BYTES: &'static [u8] = &SPAKE2_N_COMPRESSED;
}

impl<const LEN: usize, const NH: usize> Spake2PlusCiphersuite for Suite<LEN, NH> {
    type Group = Ristretto255Group;
    type Hash = CutHash<LEN>;
    type Kdf = HkdfSha512;
    type Mac = HmacSha512;
    const NH: usize = NH;
    const M_BYTES: &'static [u8] = &SPAKE2_M_COMPRESSED;
    const N_BYTES: &'static [u8] = &SPAKE2_N_COMPRESSED;
}

/// Run SPAKE2's key schedule with a suite whose hash returns `LEN` bytes, and
/// which declares `NH`.
///
/// ```
/// pakery_tests::spake2_key_schedule::<32, 32>();
/// ```
///
/// The session key is half of the digest, not of its first bytes:
///
/// ```compile_fail,E0080
/// pakery_tests::spake2_key_schedule::<64, 32>();
/// ```
///
/// The hash returns at least 256 bits:
///
/// ```compile_fail,E0080
/// pakery_tests::spake2_key_schedule::<31, 31>();
/// ```
pub fn spake2_key_schedule<const LEN: usize, const NH: usize>() {
    pakery_spake2::transcript::derive_key_schedule::<Suite<LEN, NH>>(b"TT", b"", true).unwrap();
}

/// Run SPAKE2+ with a suite whose hash returns `LEN` bytes, and which declares
/// `NH`.
///
/// ```
/// pakery_tests::spake2plus_run::<32, 32>();
/// ```
///
/// K_main is the whole digest, not its first bytes:
///
/// ```compile_fail,E0080
/// pakery_tests::spake2plus_run::<64, 32>();
/// ```
pub fn spake2plus_run<const LEN: usize, const NH: usize>() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let [w0, w1] = [
        Ristretto255Group::random_scalar(&mut rng),
        Ristretto255Group::random_scalar(&mut rng),
    ];
    let l = Ristretto255Group::basepoint_mul(&w1).to_bytes();

    let (share_p, prover) =
        Prover::<Suite<LEN, NH>>::start(&w0, &w1, b"", b"", b"", &mut rng).unwrap();
    let (share_v, confirm_v, verifier) =
        Verifier::<Suite<LEN, NH>>::start(&share_p, &w0, &l, b"", b"", b"", &mut rng).unwrap();
    let output = prover.finish(&share_v, &confirm_v).unwrap();
    verifier.finish(&output.confirm_p).unwrap();
}
