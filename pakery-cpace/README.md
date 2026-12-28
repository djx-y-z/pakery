# pakery-cpace

[![crates.io](https://img.shields.io/crates/v/pakery-cpace.svg)](https://crates.io/crates/pakery-cpace)
[![docs.rs](https://docs.rs/pakery-cpace/badge.svg)](https://docs.rs/pakery-cpace)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

CPace balanced PAKE protocol implementation ([draft-irtf-cfrg-cpace-21](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/21/)).

Part of the [`pakery`](https://github.com/djx-y-z/pakery) workspace.

CPace is a balanced (symmetric) PAKE: both parties share the same password and derive a shared session key. It is simple, efficient, and provably secure in the UC model.

Both sides need the password, or a value made from it that is as good as it. To
log users in to a server, take
[`pakery-opaque`](https://crates.io/crates/pakery-opaque) or
[`pakery-spake2plus`](https://crates.io/crates/pakery-spake2plus) instead: with
them the server does not store the password or anything that is as good as it.

## Usage

```toml
[dependencies]
pakery-cpace = "0.6"
pakery-crypto = { version = "0.6", features = ["ristretto255"] }
# pakery's RNG bound is `rand_core::CryptoRng`, but rand_core 0.10 ships no
# generator of its own: when it dropped its Cargo features it dropped the
# OS-backed `OsRng` with them, and that generator now lives in getrandom as
# `SysRng`. The example therefore names both.
getrandom = { version = "0.4", features = ["sys_rng"] }
rand_core = "0.10"
```

## Example

```rust
use pakery_cpace::{CpaceCiphersuite, CpaceInitiator, CpaceResponder, CpaceMode};
use pakery_crypto::{Ristretto255Group, Sha512Hash};

struct MyCpaceSuite;

impl CpaceCiphersuite for MyCpaceSuite {
    type Group = Ristretto255Group;
    type Hash = Sha512Hash;
    const DSI: &'static [u8] = b"CPaceRistretto255";
    const HASH_BLOCK_SIZE: usize = 128;
    const FIELD_SIZE_BYTES: usize = 32;
}

// `SysRng` is fallible (`TryCryptoRng`); `UnwrapErr` adapts it to the
// infallible `CryptoRng` bound used by pakery's API (panics on RNG
// failure, which never happens on a real OS).
let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

// Initiator starts the exchange
let (ya, state) = CpaceInitiator::<MyCpaceSuite>::start(
    b"password", b"channel", b"session", b"ad_a", &mut rng,
).unwrap();

// Responder processes initiator's share and responds
let (yb, resp_out) = CpaceResponder::<MyCpaceSuite>::respond(
    &ya, b"password", b"channel", b"session",
    b"ad_a", b"ad_b", CpaceMode::InitiatorResponder, &mut rng,
).unwrap();

// Initiator finishes
let init_out = state.finish(&yb, b"ad_b", CpaceMode::InitiatorResponder).unwrap();

// Both sides derive the same intermediate session key
assert_eq!(init_out.isk.as_bytes(), resp_out.isk.as_bytes());
```

`respond` and `finish` also succeed when the passwords differ: the keys are then
different, and neither side is told. How to notice that, and what else an
application has to do, is listed under
[What is left to the application](https://docs.rs/pakery-cpace/latest/pakery_cpace/#what-is-left-to-the-application).

## Features

| Feature | Description |
|---------|-------------|
| `std` (default) | Enable `std` support |

## Security

- `#![forbid(unsafe_code)]`
- Constant-time comparisons via [`subtle`](https://crates.io/crates/subtle)
- Secret values zeroized on drop via [`zeroize`](https://crates.io/crates/zeroize)
- Validated against the draft-irtf-cfrg-cpace-21 test vectors for the
  ristretto255 suite (Appendix B.3)

> **The P-256 suite is not the draft's P-256 suite.** `pakery_crypto::CpaceP256`
> differs from the draft's `CPACE-P256_XMD:SHA-256_SSWU_NU_-SHA256` in its hash
> (SHA-512), its DSI (`CPaceP256`), its mapping to the curve, and in what it takes
> from `K`: the whole point, not only the x-coordinate. So it has no conformant
> peer, and the draft's positive vectors do not apply to it. Its point-validation
> vectors do apply and are exercised. Use the ristretto255 suite where
> cross-implementation interoperability matters.

## MSRV

The minimum supported Rust version is **1.88**.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
