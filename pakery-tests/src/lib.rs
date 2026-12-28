//! Integration tests for the pakery crates. The tests are in `tests/`.
//!
//! The library holds what no test binary can check: that a suite which declares
//! a wrong length does not build, and neither does code that would break if the
//! output of a run gained a field. Each such example stands next to one that does
//! build and that differs from it only in the numbers, or in a `..`.

use pakery_core::crypto::{CpaceGroup, Hash};
use pakery_crypto::{
    HkdfSha512, HmacSha512, Ristretto255Dh, Ristretto255Group, Ristretto255Oprf, Sha512Hash,
    SPAKE2_M_COMPRESSED, SPAKE2_N_COMPRESSED,
};
use pakery_opaque::{ClientLogin, OpaqueCiphersuite};
use pakery_spake2::Spake2Ciphersuite;
use pakery_spake2plus::{Prover, Spake2PlusCiphersuite, Verifier};

/// SHA-512, cut to its first `LEN` bytes.
#[derive(Clone)]
struct CutHash<const LEN: usize>(Sha512Hash);

impl<const LEN: usize> Hash for CutHash<LEN> {
    const OUTPUT_SIZE: usize = LEN;
    const BLOCK_SIZE: usize = Sha512Hash::BLOCK_SIZE;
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

/// An OPAQUE suite for ristretto255 and SHA-512 whose hash returns `LEN` bytes,
/// and in which length number `WRONG` is one too long.
struct OpaqueSuite<const LEN: usize, const WRONG: usize>;

const fn length(right: usize, number: usize, wrong: usize) -> usize {
    if number == wrong {
        right + 1
    } else {
        right
    }
}

impl<const LEN: usize, const WRONG: usize> OpaqueCiphersuite for OpaqueSuite<LEN, WRONG> {
    type Hash = CutHash<LEN>;
    type Kdf = HkdfSha512;
    type Mac = HmacSha512;
    type Dh = Ristretto255Dh;
    type Oprf = Ristretto255Oprf;
    type Ksf = pakery_core::crypto::IdentityKsf;
    const NN: usize = length(32, 1, WRONG);
    const NSEED: usize = length(32, 2, WRONG);
    const NOE: usize = length(32, 3, WRONG);
    const NOK: usize = length(32, 4, WRONG);
    const NM: usize = length(64, 5, WRONG);
    const NH: usize = length(64, 6, WRONG);
    const NPK: usize = length(32, 7, WRONG);
    const NSK: usize = length(32, 8, WRONG);
    const NX: usize = length(64, 9, WRONG);
}

/// Start an OPAQUE login with a suite whose hash returns `LEN` bytes, and in
/// which length number `WRONG` is one too long.
///
/// ```
/// pakery_tests::opaque_login_start::<64, 0>();
/// ```
///
/// `NN` and `NSEED` are 32:
///
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 1>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 2>();
/// ```
///
/// `NOE` and `NOK` are the OPRF's, `NM` the MAC's:
///
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 3>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 4>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 5>();
/// ```
///
/// `NH` is the OPRF's (the hash agrees with it here) and the hash's (the OPRF
/// agrees with it here):
///
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<65, 6>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<32, 0>();
/// ```
///
/// `NPK` and `NSK` are the group's, `NX` the KDF's:
///
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 7>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 8>();
/// ```
/// ```compile_fail,E0080
/// pakery_tests::opaque_login_start::<64, 9>();
/// ```
pub fn opaque_login_start<const LEN: usize, const WRONG: usize>() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    ClientLogin::<OpaqueSuite<LEN, WRONG>>::start(b"password", &mut rng).unwrap();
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

/// The output of a run can gain a field in any release, so code that takes one
/// apart has to end with `..`.
///
/// ```
/// fn cpace(o: &pakery_cpace::CpaceOutput) {
///     let pakery_cpace::CpaceOutput { isk: _, session_id: _, .. } = o;
/// }
/// fn prover(o: &pakery_spake2plus::ProverOutput) {
///     let pakery_spake2plus::ProverOutput { session_key: _, confirm_p: _, .. } = o;
/// }
/// fn verifier(o: &pakery_spake2plus::Spake2PlusOutput) {
///     let pakery_spake2plus::Spake2PlusOutput { session_key: _, .. } = o;
/// }
/// ```
///
/// Without it none of the three builds:
///
/// ```compile_fail,E0638
/// fn cpace(o: &pakery_cpace::CpaceOutput) {
///     let pakery_cpace::CpaceOutput { isk: _, session_id: _ } = o;
/// }
/// ```
/// ```compile_fail,E0638
/// fn prover(o: &pakery_spake2plus::ProverOutput) {
///     let pakery_spake2plus::ProverOutput { session_key: _, confirm_p: _ } = o;
/// }
/// ```
/// ```compile_fail,E0638
/// fn verifier(o: &pakery_spake2plus::Spake2PlusOutput) {
///     let pakery_spake2plus::Spake2PlusOutput { session_key: _ } = o;
/// }
/// ```
pub mod outputs {}
