# pakery

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/djx-y-z/pakery/actions/workflows/ci.yml/badge.svg)](https://github.com/djx-y-z/pakery/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/djx-y-z/0e3981dfd44c61cc097a84daafd0eb2d/raw/coverage.json)](https://github.com/djx-y-z/pakery/actions/workflows/ci.yml)

Modular, `no_std`-compatible Password-Authenticated Key Exchange (PAKE) implementations in Rust.

All protocol crates are generic over cryptographic primitives via traits defined in `pakery-core`, with concrete implementations provided by `pakery-crypto`. This lets you swap cipher suites without changing protocol logic.

## Protocols

| Crate | Protocol | Type | Spec | crates.io |
|-------|----------|------|------|-----------|
| [`pakery-cpace`](pakery-cpace/) | CPace | Balanced | [draft-irtf-cfrg-cpace-21](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/21/) | [![crates.io](https://img.shields.io/crates/v/pakery-cpace.svg)](https://crates.io/crates/pakery-cpace) |
| [`pakery-opaque`](pakery-opaque/) | OPAQUE | Augmented | [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807) | [![crates.io](https://img.shields.io/crates/v/pakery-opaque.svg)](https://crates.io/crates/pakery-opaque) |
| [`pakery-spake2`](pakery-spake2/) | SPAKE2 | Balanced | [RFC 9382](https://www.rfc-editor.org/rfc/rfc9382) | [![crates.io](https://img.shields.io/crates/v/pakery-spake2.svg)](https://crates.io/crates/pakery-spake2) |
| [`pakery-spake2plus`](pakery-spake2plus/) | SPAKE2+ | Augmented | [RFC 9383](https://www.rfc-editor.org/rfc/rfc9383) | [![crates.io](https://img.shields.io/crates/v/pakery-spake2plus.svg)](https://crates.io/crates/pakery-spake2plus) |

**Which one?** To log users in to a server with a password, take an augmented
protocol: OPAQUE or SPAKE2+. The server stores a record for each user, and
whoever steals the records still has to guess a password before they can log in
with it. In a balanced protocol both sides need the password itself, or a value
that is as good as the password, and a server would have to store that. CPace and
SPAKE2 are for two parties that share a secret anyway, such as two devices and a
code that a person reads from one and types into the other.

## Supporting crates

| Crate | Description | crates.io |
|-------|-------------|-----------|
| [`pakery-core`](pakery-core/) | Shared traits and types | [![crates.io](https://img.shields.io/crates/v/pakery-core.svg)](https://crates.io/crates/pakery-core) |
| [`pakery-crypto`](pakery-crypto/) | Concrete crypto implementations | [![crates.io](https://img.shields.io/crates/v/pakery-crypto.svg)](https://crates.io/crates/pakery-crypto) |

## Architecture

```
┌────────────────────────────────────────────────────────┐
│                    Protocol Crates                     │
│  pakery-cpace  pakery-opaque  pakery-spake2  spake2+   │
└───────────────────────┬────────────────────────────────┘
                        │ depends on traits
┌───────────────────────▼────────────────────────────────┐
│                      pakery-core                       │
│  Hash · Kdf · Mac · CpaceGroup · DhGroup · Oprf · Ksf  │
└───────────────────────▲────────────────────────────────┘
                        │ implements traits
┌───────────────────────┴────────────────────────────────┐
│                     pakery-crypto                      │
│  Ristretto255 · P-256 · SHA-2 · HKDF · HMAC · Argon2id │
└────────────────────────────────────────────────────────┘
```

## Supported cipher suites

| Feature | Group | Hash | KDF | MAC | OPRF (RFC 9497) |
|---------|-------|------|-----|-----|------|
| `ristretto255` | Ristretto255 | SHA-512 | HKDF-SHA-512 | HMAC-SHA-512 | ristretto255-SHA512: OPRF, VOPRF, POPRF |
| `p256` | P-256 | SHA-256 / SHA-512 | HKDF-SHA-256 | HMAC-SHA-256 | P256-SHA256: OPRF, VOPRF, POPRF |

OPAQUE uses the base OPRF mode. The verifiable VOPRF and POPRF modes are standalone types in `pakery-crypto`'s `verifiable_oprf` module, not part of any PAKE.

Optional: the `argon2` feature enables Argon2id, as the key-stretching function of OPAQUE and to hash the password for SPAKE2 and SPAKE2+.

## Quick example

CPace between two parties that share a password, using Ristretto255:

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
// infallible `CryptoRng` bound used by pakery's API (panics on RNG failure,
// which never happens on a real OS).
let mut rng = rand_core::UnwrapErr(getrandom::SysRng);

// Initiator starts the exchange
let (ya, state) = CpaceInitiator::<MyCpaceSuite>::start(
    b"password", b"channel", b"session", b"ad_a", &mut rng,
).unwrap();

// Responder processes and responds
let (yb, resp_out) = CpaceResponder::<MyCpaceSuite>::respond(
    &ya, b"password", b"channel", b"session",
    b"ad_a", b"ad_b", CpaceMode::InitiatorResponder, &mut rng,
).unwrap();

// Initiator finishes
let init_out = state.finish(&yb, b"ad_b", CpaceMode::InitiatorResponder).unwrap();

// Both sides derive the same session key
assert_eq!(init_out.isk.as_bytes(), resp_out.isk.as_bytes());
```

`respond` and `finish` also succeed when the passwords differ: the keys are then
different, and neither side is told. What an application has to do about that is
listed under
[What is left to the application](https://docs.rs/pakery-cpace/latest/pakery_cpace/#what-is-left-to-the-application)
in `pakery-cpace`'s documentation; the other protocol crates have the same
section.

## Features

Features common to *every* protocol crate:

| Feature | Description |
|---------|-------------|
| `std` (default) | Enable `std` support |

Individual crates declare more — `pakery-crypto` gates its primitives and
pre-built ciphersuites behind features, and the OPAQUE / SPAKE2 / SPAKE2+
crates offer `test-utils`. See each crate's README.

## Security

- All crates use `#![forbid(unsafe_code)]`
- Constant-time comparisons via the [`subtle`](https://crates.io/crates/subtle) crate
- Constant time needs an optimized build without `debug-assertions` and
  `overflow-checks`, which is what Cargo's `release` profile gives by default. The
  crates below pakery assume it, and pakery's own check runs with both switched off
- Secret values zeroized on drop via [`zeroize`](https://crates.io/crates/zeroize)
- What the compiler leaves on the stack is not wiped. An application can do that
  after each step with
  [`zeroize::zeroize_stack`](https://docs.rs/zeroize/latest/zeroize/fn.zeroize_stack.html),
  in the way its documentation shows. The deepest step of the suites in
  `pakery-crypto`, an OPAQUE login with Argon2id, used 9.3 KiB of stack in an
  optimized aarch64 build. Other compilers and targets differ, so wipe more
- Validated against RFC test vectors where available

To report a vulnerability, see [SECURITY.md](SECURITY.md). How pakery is tested
is described in [SECURITY_TESTING.md](SECURITY_TESTING.md).

**Disclaimer:** This library has not been independently audited. Use at your own risk in production systems.

## MSRV

The minimum supported Rust version is **1.88**.

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
