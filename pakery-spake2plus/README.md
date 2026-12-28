# pakery-spake2plus

[![crates.io](https://img.shields.io/crates/v/pakery-spake2plus.svg)](https://crates.io/crates/pakery-spake2plus)
[![docs.rs](https://docs.rs/pakery-spake2plus/badge.svg)](https://docs.rs/pakery-spake2plus)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

SPAKE2+ augmented PAKE protocol implementation ([RFC 9383](https://www.rfc-editor.org/rfc/rfc9383)).

Part of the [`pakery`](https://github.com/djx-y-z/pakery) workspace.

SPAKE2+ is an augmented (asymmetric) PAKE: the server stores a verifier derived from the password rather than the password itself. It provides mutual explicit key confirmation with provable security.

## Usage

```toml
[dependencies]
pakery-spake2plus = "0.7"
pakery-core = "0.7"
pakery-crypto = { version = "0.7", features = ["ristretto255", "argon2"] }
# pakery's RNG bound is `rand_core::CryptoRng`, but rand_core 0.10 ships no
# generator of its own: when it dropped its Cargo features it dropped the
# OS-backed `OsRng` with them, and that generator now lives in getrandom as
# `SysRng`. The example therefore names both.
getrandom = { version = "0.4", features = ["sys_rng"] }
rand_core = "0.10"
```

## Example

```rust
use pakery_spake2plus::{Spake2PlusCiphersuite, Prover, Verifier, compute_verifier};
use pakery_crypto::{Argon2idKsf, Ristretto255Group, Sha512Hash, HkdfSha512, HmacSha512};
use pakery_crypto::{SPAKE2_M_COMPRESSED, SPAKE2_N_COMPRESSED};
use pakery_core::crypto::{CpaceGroup, Ksf};

struct MySpake2PlusSuite;

impl Spake2PlusCiphersuite for MySpake2PlusSuite {
    type Group = Ristretto255Group;
    type Hash = Sha512Hash;
    type Kdf = HkdfSha512;
    type Mac = HmacSha512;
    const NH: usize = 64;
    const M_BYTES: &'static [u8] = &SPAKE2_M_COMPRESSED;
    const N_BYTES: &'static [u8] = &SPAKE2_N_COMPRESSED;
}

// `SysRng` is fallible (`TryCryptoRng`); `UnwrapErr` adapts it to the
// infallible `CryptoRng` bound used by pakery's API (panics on RNG
// failure, which never happens on a real OS).
let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

// The client does this when it registers and again at every login. It derives the
// password scalars as RFC 9383 Section 3.2 recommends: with a password hash over
// the password and both identities, each with its length
let lv = |s: &[u8]| [&(s.len() as u64).to_le_bytes()[..], s].concat();
let input = [lv(b"password"), lv(b"client"), lv(b"server")].concat();
let hash = Argon2idKsf::stretch(&input, 128).unwrap();
let w0 = Ristretto255Group::scalar_from_wide_bytes(&hash[..64]).unwrap();
let w1 = Ristretto255Group::scalar_from_wide_bytes(&hash[64..]).unwrap();

// At registration the server gets `w0` and L = w1 * G, and stores them. It must
// not keep `w1` or `hash`: whoever stole one of those as well could log in without
// guessing the password
let stored_w0 = Ristretto255Group::scalar_to_bytes(&w0);
let stored_l = compute_verifier::<MySpake2PlusSuite>(&w1);

// Prover (client) starts
let (share_p, prover_state) = Prover::<MySpake2PlusSuite>::start(
    &w0, &w1, b"context", b"client", b"server", &mut rng,
).unwrap();

// Verifier (server) reads its record, starts and produces confirmation
let server_w0 = Ristretto255Group::scalar_from_bytes(&stored_w0).unwrap();
let (share_v, confirm_v, verifier_state) = Verifier::<MySpake2PlusSuite>::start(
    &share_p, &server_w0, &stored_l, b"context", b"client", b"server", &mut rng,
).unwrap();

// Prover finishes and verifies server's confirmation
let prover_out = prover_state.finish(&share_v, &confirm_v).unwrap();

// Verifier finishes and verifies prover's confirmation
let verifier_out = verifier_state.finish(&prover_out.confirm_p).unwrap();

// Session keys match
assert_eq!(
    prover_out.session_key.as_bytes(),
    verifier_out.session_key.as_bytes(),
);
```

What an application has to do itself is listed under
[What is left to the application](https://docs.rs/pakery-spake2plus/latest/pakery_spake2plus/#what-is-left-to-the-application).

## Features

| Feature | Description |
|---------|-------------|
| `std` (default) | Enable `std` support |
| `test-utils` | Expose deterministic constructors for testing |

## Security

- `#![forbid(unsafe_code)]`
- Constant-time comparisons via [`subtle`](https://crates.io/crates/subtle)
- Secret values zeroized on drop via [`zeroize`](https://crates.io/crates/zeroize)
- Validated against the RFC 9383 Appendix C test vectors, which cover the
  `P256-SHA256-HKDF-SHA256-HMAC-SHA256` ciphersuite

> **ristretto255 is not an RFC 9383 suite.** Like RFC 9382, RFC 9383 defines M
> and N only for P-256, P-384, P-521, edwards25519 and edwards448. The
> ristretto255 constants shipped in `pakery_crypto` are **this crate's own**:
> no RFC test vectors apply to `Spake2PlusRistretto255` and it has no
> conformant peer. Use the P-256 suite where cross-implementation
> interoperability matters.

## MSRV

The minimum supported Rust version is **1.88**.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
