## [0.7.0] - 2026-12-28

Breaking release. A SPAKE2 session key can no longer be used without checking the peer's confirmation MAC: such code does not compile. An OPAQUE server gets a step that checks a client's record before it is stored, and a login takes the type that this step returns. The two OPAQUE suites that do not stretch the password have names that say so. The protocol crates wipe the group elements they hold, the errors of OPAQUE and SPAKE2+ show whether the peer sent a bad message or this side made the mistake, and a new kind of error no longer needs a breaking release.

**No wire format changes, and no client has to register again.** With the suites in `pakery-crypto`, every message, key and stored OPAQUE record has the same bytes as in `0.6.3`: the RFC vectors pass unchanged, and given the same random numbers both versions produce the same output in every protocol and suite. The exceptions are suites of your own: a CPace suite whose `HASH_BLOCK_SIZE` is not the block size of its hash, an OPAQUE suite whose `NOK` is not 32, a SPAKE2 or SPAKE2+ suite whose `NH` is shorter than its hash, and a SPAKE2 suite with a hash of less than 32 bytes. The guide and the entries below say what changes for them.

None of the changes fixes a known attack. Under the workspace's lockstep versioning all six crates are republished at `0.7.0`.

### Moving from 0.6

Move all the pakery crates you use to `0.7` together, because they share the traits of `pakery-core`.

Code that uses CPace or SPAKE2+ with the suites in `pakery-crypto` needs no change, unless it does one of these:

- It matches every variant of an error enum.
- It builds a `CpaceOutput`, a `ProverOutput` or a `Spake2PlusOutput` itself, or takes one apart with a pattern that has no `..`.
- It calls a function that now returns its result in `Zeroizing`: `calculate_generator`, `generator_string` or `scalar_to_bytes`.
- It recognizes a damaged `L` in a SPAKE2+ server's storage by the error `InvalidPoint` or `IdentityPoint`. It is `InvalidInput` now.

A SPAKE2+ server can now read its stored `w0` back with `scalar_from_bytes`. The bytes are those of `0.6`, and code that reads them with `scalar_from_wide_bytes` still works.

**SPAKE2.** `finish` returns a value that shows only the MAC to send. Its `confirm` checks the peer's MAC and gives out the session key:

```rust
// 0.6
let output = state.finish(&peer_share)?;
send(&output.confirmation_mac);
output.verify_peer_confirmation(&peer_mac)?;
let key = output.into_session_key();

// 0.7
let pending = state.finish(&peer_share)?;
send(pending.confirmation_mac());
let key = pending.confirm(&peer_mac)?;
```

This is party A. Party B copies its MAC out of `pending`, and sends it only after `confirm` has accepted A's MAC (RFC 9382 Section 3.1).

An application that did not exchange the MACs has to start doing it. Without them neither side knows whether the passwords were the same. Change both sides together, even if only the order of the MACs changes: otherwise each side may wait for the other's MAC.

**OPAQUE suites of your own: look at `NOK` before you move the server.** If it is not 32, `0.7` derives other OPRF keys, and no record that `0.6` made with the suite opens any more. The program builds and the records load, but the right password fails like a wrong one, or every login gives an error if your `Oprf::derive_key` takes only 32 bytes. If `NOK` is larger than 32 and the suite's `Kdf` is HKDF, you can keep the old records: let `derive_key` use only the first 32 bytes of the seed, the ones that `0.6` gave it. Otherwise every client has to register again, and it cannot log in to `0.7` first to show who it is. So let each client log in while the server still runs `0.6`. There it decrypts what its export key protects, and the server gives it a token that allows the new registration. If you have moved already, go back to `0.6`: the old records open there, but not those made since.

**OPAQUE, the names of two suites.** `OpaqueRistretto255` is `OpaqueRistretto255Unstretched` now, and `OpaqueP256` is `OpaqueP256Unstretched`. Only the names have changed. Use the new name in the client's program and in the server's. The compiler may suggest an `Argon2` suite instead, or a suite of another protocol. Do not take it. In the client, the right password would fail like a wrong one. In the server, every login would still work, and nothing would stretch the password: only the client does that, and the server cannot see how. To move to a suite that stretches the password, every client has to register again. The documentation of `pakery-opaque` says how to go about it, and what to do about the export key.

**OPAQUE, when a client registers.** The client's `serialize` returns the record in `Zeroizing<Vec<u8>>`, which can be sent as before; `to_vec` makes a plain `Vec<u8>`. The server checks the record it receives and stores the result:

```rust
// 0.6
let record = RegistrationRecord::deserialize::<Suite>(&message)?;
store(&record.serialize());

// 0.7
let message = RegistrationRecord::deserialize::<Suite>(&message)?;
let record = ServerRegistration::<Suite>::finish(message)?;
store(&record.serialize());
```

The compiler does not ask for this step. A server without it still builds, and stores records that nobody has checked.

**OPAQUE, when a client logs in.** The server reads the record back with `ClientRecord::restore`:

```rust
// 0.6
let record = RegistrationRecord::deserialize::<Suite>(&stored)?;
let (ke2, state) = ServerLogin::<Suite>::start(&setup, &record, /* as before */)?;

// 0.7
let record = ClientRecord::<Suite>::restore(&stored)?;
let (ke2, state) = ServerLogin::<Suite>::start(&setup, &record, /* as before */)?;
```

`restore` returns `InvalidInput` if the stored record has the wrong length: it is damaged, or belongs to a suite with other lengths. `start` returns it if the record's public key is not a valid one, and also if `context` or an identity is longer than 65,535 bytes, so check those lengths first. Log the error, and answer with `start_fake`, as for an unknown client: an error would show that the client exists. Repair a damaged record, and do not delete it: the client's export key would be lost. Other damage gives no error, the login only fails.

Records that `0.6` stored load as they are. If you keep the fields of a record apart, in columns of a database for example, make a `RegistrationRecord` of them and pass its `serialize()` to `restore`. `restore` does not check the client's public key. To check the old records too, pass each through `ServerRegistration::finish` once. If it refuses one, take that record from a backup. If no copy is good, the client has to register again, and gets another export key.

A server that keeps `RegistrationRecord` values in memory also passes each of them through `ServerRegistration::finish` once, and keeps the results. It must not do that at each login: the check takes time that the answer to an unknown client does not take. The fields of a `ClientRecord` are private; `client_public_key()` returns the client's public key.

**OPAQUE, when there is no such client.** `start_fake` returns a login state as well, which refuses every KE3. Go on as with any other client:

```rust
// 0.6
let ke2 = ServerLogin::<Suite>::start_fake(&setup, /* as before */)?;

// 0.7
let (ke2, state) = ServerLogin::<Suite>::start_fake(&setup, /* as before */)?;
```

**Errors.** A `match` over all variants of `PakeError`, `CpaceError`, `Spake2Error`, `Spake2PlusError` or `OpaqueError` needs a `_` arm, and an arm for `OpaqueError::InvalidMac` must be removed. OPAQUE code that recognized a bad message from the other side by `OpaqueError::InvalidInput` has to look for `DeserializationError`, on the server and on the client. `InvalidInput` now means that the mistake is on this side, such as a stored record that has the wrong length or an invalid public key. SPAKE2+ has a new `InvalidInput` for the same: the server gets it if the `L` that it stored is damaged.

**Groups, hashes and suites of your own.** The compiler asks for these:

- `CpaceGroup` needs `Zeroize`, which can be derived if the parts of your element type have it.
- `CpaceGroup::scalar_to_bytes` returns `Zeroizing<Vec<u8>>`. The new `scalar_from_bytes` reads those bytes back, and has to refuse everything else, including zero.
- `DhGroup` needs `validate_public_key`, which has to accept exactly the keys that `diffie_hellman` accepts.
- `Hash` needs `BLOCK_SIZE`, the size of its input block in bytes: 64 for SHA-256, 128 for SHA-512, 136 for SHAKE-256. A CPace suite has no `HASH_BLOCK_SIZE` any more. If that number was not the block size of the hash, the suite gets other generators, and both sides have to change together.
- The `NH` of a SPAKE2 or SPAKE2+ suite has to be the length of its hash, and SPAKE2's hash has to have at least 32 bytes. `cargo build` reports this, but only for code that runs the protocol with the suite. `cargo check` never does.

It does not ask for these:

- `CpaceGroup::from_bytes`, `DhGroup` and `Oprf` have to report a bad element from the peer as `PakeError::InvalidPoint` or `IdentityPoint`.
- OPAQUE gives `Oprf::derive_key` a seed of `NOK` bytes. It gave 32 before, whatever `NOK` was.

### Changed

- **Breaking: SPAKE2 gives out the session key only for the peer's confirmation MAC.** `finish` also succeeds when the passwords differ, and the key was in a public field, so an application that forgot the check saw nothing wrong. RFC 9382 Section 3.1 does not let a party consider the protocol complete before it has verified that MAC. `Spake2Unconfirmed` replaces `Spake2Output`, also as the result of `transcript::derive_key_schedule`; `verify_peer_confirmation`, `into_session_key` and `into_confirmation_mac` are gone. In SPAKE2+ and OPAQUE the key was behind the check already.
- **Breaking: an OPAQUE server checks a client's record before it stores it.** RFC 9807 Section 5 has both parties validate each other's public key before they use it. The server had no step for that, so a bad key came to light at a login, as an error. `ServerRegistration::finish` checks the key and the lengths and returns a `ClientRecord`, the only type that `ServerLogin::start` takes. `ClientRecord::restore` checks nothing but the length, on purpose: checking the key at every login would take time that the answer to an unknown client does not take, and the difference would tell which clients exist.
- **Breaking: `ServerLogin::start_fake` returns the login state** next to KE2. An application had to refuse the KE3 of an unknown client by itself, and could do it in a way that showed that the client does not exist.
- **Breaking: `CpaceGroup` requires `Zeroize`**, and CPace, SPAKE2 and SPAKE2+ wipe every group element they compute. Whoever finds CPace's generator in memory can guess the password offline, and so can whoever finds M or N multiplied by the password scalar of SPAKE2 or SPAKE2+. `generator::calculate_generator` returns the generator in `Zeroizing`. `P256Group` and `Ristretto255Group` also wipe themselves on drop.
- **`pakery-crypto` wipes the points behind the elements it sends**: public keys, and the blinded elements, evaluated elements and proofs of the OPRF, VOPRF and POPRF. Their encodings are public, but the coordinates of a point in memory show how it was computed.
- **Breaking: `DhGroup` has a function that checks a public key**, `validate_public_key`. It has to accept exactly the keys that `diffie_hellman` accepts. An OPAQUE client checks the server's key with it when it registers, and saves the scalar multiplication that the check used to cost.
- **Breaking: a bad element from the peer has an error of its own.** `pakery-crypto` reported it as `PakeError::InvalidInput`, the error for a bad argument of the caller, and OPAQUE passed that on; the identity as a ristretto255 public key was an `OpaqueError::InternalError`. It is `InvalidPoint` now, or `IdentityPoint` for the identity, and OPAQUE reports both as `DeserializationError`, which becomes `ProtocolError` when it is turned back into a `PakeError`. A bad key of one's own stays `InvalidInput`, now also a zero key in `diffie_hellman`. `CpaceGroup::from_bytes`, `DhGroup` and `Oprf` document this as their contract.
- **Breaking: damage in what a server stored has an error of its own.** SPAKE2+'s `Verifier::start` reported a damaged `L` like a bad share from the client, as `InvalidPoint` or `IdentityPoint`. It is the new `Spake2PlusError::InvalidInput` now. A stored OPAQUE record of the wrong length was a `DeserializationError`, like a bad message, and is `OpaqueError::InvalidInput` now.
- **Breaking: the OPAQUE suites that do not stretch the password say so.** `OpaqueRistretto255` and `OpaqueP256` are called `OpaqueRistretto255Unstretched` and `OpaqueP256Unstretched`. They are for tests: nothing makes a guess expensive for whoever steals a record and the server's secrets. The old names looked like the default ones.
- **Breaking: a hash states its block size**, as `Hash::BLOCK_SIZE`. CPace pads the password to that size. Every CPace suite stated it itself, as `HASH_BLOCK_SIZE`, and nothing compared the two. A suite with a wrong number agreed with no peer that follows the draft. With the right one it gets other generators, so both sides have to change together.
- **Breaking: five functions return their secret in `Zeroizing`**: `CpaceGroup::scalar_to_bytes`, CPace's `generator::generator_string`, and `serialize` of OPAQUE's `RegistrationRecord`, `Envelope` and `CredentialResponse`. They returned a plain `Vec<u8>`, and the caller had to wipe it.
- **Breaking: the five error enums are `#[non_exhaustive]`**, as `VoprfError` has been from the start. So are CPace's `CpaceOutput` and SPAKE2+'s `ProverOutput` and `Spake2PlusOutput`: a later release can add a variant or a field without breaking code.
- **Breaking: a SPAKE2 or SPAKE2+ suite has to use its whole hash.** One with an `NH` below the length of its hash compiled, used only part of the digest, and agreed with no peer that follows RFC 9382 or RFC 9383. It is a build error now. With the right `NH` the MACs and keys of such a suite are other ones, so both sides have to change together. SPAKE2 also refuses a hash of less than 32 bytes (RFC 9382 Section 3.2).

### Added

- **`ClientRecord::fake`** creates the record of a client that does not exist. RFC 9807 Section 6.3.2.2 recommends to store one among the real ones, so that looking up an unknown client takes as long as looking up a registered one. It goes to `ServerLogin::start` with the `credential_id` that the client would have if it were registered, never with one that all unknown clients share. `start_fake` needs no such record; the server's setup holds one for it.
- **`CpaceGroup::scalar_from_bytes`** reads back what `scalar_to_bytes` wrote. A SPAKE2+ server needs it for the `w0` it stored. There was only `scalar_from_wide_bytes`, which takes 64 bytes, so the server had to add 32 zero bytes itself, in front for P-256 and at the end for ristretto255. The new function refuses what `scalar_to_bytes` cannot have written, and zero.

### Removed

- **Breaking: `OpaqueError::InvalidMac`.** Nothing returned it.
- **Breaking: `SPAKE2_S_COMPRESSED`.** It was meant for the symmetric variant of SPAKE2, which is not implemented here, and it was not the point that RFC 9382 Section 5 derives for that variant.

### Fixed

- **Breaking (behaviour): an OPRF key is derived from `Nok` bytes**, as RFC 9807 Sections 5.2.2 and 6.3.2.2 say. `derive_oprf_key` used `Nseed`. Both are 32 in every suite of `pakery-crypto`, where nothing changes. An OPAQUE suite of your own whose `NOK` is not 32 gets other OPRF keys. Once the server runs `0.7`, the records that `0.6` made with it no longer open, whichever version the client runs. "Moving from 0.6" says what to do.
- **OPAQUE's client wipes all it computed from an envelope**, also when the envelope cannot be opened, as RFC 9807 Section 4.1.3 requires.
- **Every build profile keeps the whole wipe of a ristretto255 element.** An optimization barrier follows it.
- **The state of a VOPRF or POPRF client wipes every element in it**, with `zeroize()` and on drop.
- **An OPAQUE `ServerSetup` can be cloned.** Its `Clone` asked for a suite that is `Clone` itself, and none in `pakery-crypto` is.

### Fixed (documentation)

- The README says which protocol is for logging users in to a server: OPAQUE or SPAKE2+, not CPace or SPAKE2.
- What an application has to do itself has more entries. For CPace, SPAKE2 and SPAKE2+: every run is a guess, also one that ends early. For SPAKE2: A sends its confirmation MAC first, and the example does it that way. For SPAKE2+: what the server may store, how it reads that back, and how to register. For OPAQUE: the key stretching function, the identities and `context`, which all have to stay the same between registration and login or on both sides, and that each registration gives another export key.
- `CpaceP256` lists everything in which it differs from the draft's P-256 suite. SPAKE2's and SPAKE2+'s suite traits say what M and N have to be, and OPAQUE's what its MAC and its key stretching function have to be.
- Several references to sections of the RFCs were wrong.
- Each protocol crate says how an application can clear the stack, where the compiler can leave copies of a secret, and the repository's README says how much stack a protocol step uses.
- `SECURITY.md` says which advisories get an entry in the RustSec database.

### Notes

- **What is still left unwiped.** Wiping is best effort, as `SECURITY.md` says. Among what is left are copies on the stack and what the curve, hash and MAC crates hold themselves.
- **Supersedes a sentence in the `0.6.3` notes.** They said that curve25519-dalek 4.x, which `0.1.0` to `0.2.1` use, has no fixed release. It has one: 4.1.4 fixes [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620), although the advisory names only 5.1.0 and later as patched. `cargo update -p curve25519-dalek` takes a build of those versions to it. The released `0.6.3` entry is deliberately **not** edited in place, for the reason the `0.4.0` supersede note gives. Its two advisories, published after it was written, are [GHSA-7m57-549h-f2jw](https://github.com/djx-y-z/pakery/security/advisories/GHSA-7m57-549h-f2jw) for CPace and [GHSA-mhm2-8hvf-x7gm](https://github.com/djx-y-z/pakery/security/advisories/GHSA-mhm2-8hvf-x7gm) for OPAQUE.
- Since `0.6.3`, the repository has also gained the following. None of it is shipped code.
  - A release gets a short-lived token through crates.io's trusted publishing. No token is stored any more.
  - What the scheduled fuzz run finds is encrypted for the maintainer. It was public before, although it can be a vulnerability.
  - The job that measures timing builds code from crates.io, and can only read now. Another one opens the issue for a bad measurement, or for one that did not get to its end.
  - The test that an unknown client costs an OPAQUE server the same work as a registered one counts reading the stored record back.
  - The negative vectors check the exact error for every bad element, in both groups and in every OPAQUE step.
  - The RFC vectors run on the suites that `pakery-crypto` ships, not on copies of them in the tests. The suites that have no vectors are compared with the output of `0.6.3`, and for each length that an OPAQUE suite declares, an example shows that a wrong value does not build.
  - The mutation job of a pull request turns red if a changed line has a surviving mutant, also when another mutant timed out. The audit fails on a yanked crate too, and in the weekly run also on an advisory that some issue or pull request already names.

## [0.6.3] - 2026-12-27

Security and hardening release. It requires curve25519-dalek 5.1, the first release fixed for RUSTSEC-2026-0620; makes OPAQUE's `ServerLogin::start_fake`, the answer for a client that does not exist, do the same work as `ServerLogin::start`, which it used to exceed by a measurable amount; makes CPace refuse a party's own share sent back to it; wipes copies of the password, of the shared secrets and of secret scalars that CPace, SPAKE2 and SPAKE2+ left in freed memory; adds `ServerSetup::restore`, with which an OPAQUE server gets its setup back after a restart; and lets `pakery-crypto`'s ready-made PAKE suites build without `std`.

**No wire format changes, and no change to an existing API.** One function is new; every other type, trait and signature is as it was, and every RFC vector passes as before. Two changes in behaviour can be noticed:

- Some input that used to be accepted is refused: a party's own share in CPace, an invalid server key at OPAQUE registration, a zero key in `DhGroup::public_key_from_private`, and what else the entries below name. An honest run sends none of it.
- `ServerSetup::new` draws one more keypair seed and `Nh` more bytes from the generator, after the draws it made before. A generator replayed from a seed still gives the same OPRF seed and keypair, but what is drawn from it afterwards differs. `ServerLogin::start_fake` now draws what `start` draws, which is less than before.

Under the workspace's lockstep versioning all six crates are republished at `0.6.3`.

### Security

- **curve25519-dalek 5.1 is required** (was 5.0). curve25519-dalek 1.1.0 to 5.0.0 can return a wrong result from a scalar multiplication of an attacker-chosen Edwards or Ristretto point when it runs on its AVX-512 backend ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)). In 5.0.0, a build for a target with `avx512ifma` and `avx512vl` selects that backend on stable Rust 1.89 and later; `-C target-cpu=native` on such a machine is one. Every ristretto255 suite here multiplies points that a peer sent. Releases from `0.3.0` on accept the fixed version too: `cargo update -p curve25519-dalek` takes a `0.6.2` build to it. `0.1.0` to `0.2.1` use 4.x, which has no fixed release. The P-256 suites do not use curve25519-dalek.
- **`ServerLogin::start_fake` does the same work as `ServerLogin::start`.** It answers a login for a client that has no record, so that nobody can tell which clients exist. But it generated a keypair for the fake client on every call, one scalar multiplication more than a login for a registered client costs. On an Apple M1 Pro it took 17% longer on ristretto255 and 19% longer on P-256, so anyone able to time a server's answers could learn whether a client is registered. Nothing about a password or a key was exposed. Every release since `0.1.0` is affected.
  - `start_fake` now runs `start` on a fake client record that `ServerSetup` creates once, as RFC 9807 Section 6.3.2.2 recommends. The difference is gone from the measurement, and with one code path for both it cannot come back unnoticed: a new test logs every primitive call and every draw from the generator, with its input lengths, and requires the two functions' logs to be equal.
  - The fake-record test vectors of RFC 9807 Appendix C.2 now run for both suites.
  - What is left to the application, such as the time its own record lookup takes, is listed in the function's documentation.
- **CPace's `InitiatorState::finish` refuses the share this party sent**, with `CpaceError::InvalidPoint`. Whoever sent an initiator its own share, associated data and confirmation tag back passed the key confirmation of the draft's Section 10.4 without knowing the password, with nobody on the other side. The session key stayed unknown to the sender, so what the initiator encrypted with it was not readable. An initiator was not affected if it checks the responder's tag before it sends its own, or if it checks the associated data it receives, for the responder's name for instance; names in `ci` and fixed roles did not help. Draft 21 asks for no such check; the attack was reported on the draft's public tracker in August 2026 ([cfrg/draft-irtf-cfrg-cpace#21](https://github.com/cfrg/draft-irtf-cfrg-cpace/pull/21)).

### Added

- **`ServerSetup::restore` brings back an OPAQUE server's setup** from the OPRF seed and the private key that the server stored. Every registration record depends on both, and `ServerSetup` hands them out, but the only way to build a setup from them again was `new_with_key`, which is behind the `test-utils` feature and meant for replaying test vectors. `restore` checks both lengths, refuses a private key that the group does not accept, and computes the public key itself. The constant-time harness runs OPAQUE's logins on a restored setup.

### Changed

- **`pakery-crypto`'s PAKE suites build without `std`.** The `cpace`, `spake2`, `spake2plus` and `opaque` features used to bring the protocol crates in with their default features, and with them `std`, so with `default-features = false` none of the four built for a bare-metal target. CI now checks `pakery-crypto` with every other feature on for `thumbv7em-none-eabihf`.
- **The five error types implement `core::error::Error` with and without `std`**, as `VoprfError` already did. With `std` it is the same trait as before.
- **`DhGroup::public_key_from_private` rejects a zero key** as `InvalidInput`, on both groups. It used to return the encoding of the identity, which on P-256 is a single byte. No protocol called this function, and `diffie_hellman` rejected both a zero key and such a public key before.

### Fixed

These are hardening fixes. None changes the result of a run on valid input.

- **CPace wipes the temporaries that hold the password and `K`**: the generator string, the input to its hash, and the transcript that the session key is derived from, whose growing buffers were also freed unwiped ([#48](https://github.com/djx-y-z/pakery/pull/48)).
- **SPAKE2 and SPAKE2+ build their transcripts in one allocation that is wiped.** Appending to a growing buffer left copies of SPAKE2's `K` and of SPAKE2+'s `Z` and `V` in freed memory.
- **SPAKE2's and SPAKE2+'s secret scalars are passed by reference**, and the ephemeral ones are wiped once the state, which wipes itself, has its copy. The SPAKE2+ verifier's `y` was dropped without being wiped.
- **The MAC that a peer's tag is compared with is wiped.** After a mismatch it is a valid tag that the peer did not have. This covers `Mac::verify` and the OPAQUE client; OPAQUE's server also wipes its serialized copies of the credential response and the envelope.
- **`pakery-crypto` passes secret scalars and points to multiplications by reference.** By value, each call got a copy that no code could wipe. The operations are the same constant-time ones. The RFC 9497 modes also hold a server key in `Zeroizing` while it is generated, derived or parsed.
- **OPAQUE's client validates the server's public key at registration**, as RFC 9807 Sections 5 and 10.7 require. `ClientRegistrationState::finish` used to return a record and an export key for an invalid one, and every later login failed.
- **A state wiped with `zeroize()` no longer accepts an empty MAC.** The SPAKE2+ verifier, the OPAQUE server and SPAKE2's `verify_peer_confirmation` compared the peer's MAC with the wiped, empty one. Only a caller that went on using a state after wiping it could get there.
- **The base-mode OPRF's `client_blind` refuses two kinds of input it used to blind**: one that hashes to the identity, as RFC 9497 Section 3.3.1 requires, although none is known; and one over 65535 bytes, the RFC's limit (Section 1.2), which only `finalize` refused, after the round trip.
- **CPace works with a hash longer than the group needs.** The generator is computed from the first `2 * FIELD_SIZE_BYTES` bytes, as in Section 8.3 of the draft; before, a suite of one's own with such a hash could not start. The suites in `pakery-crypto` have none.
- **zeroize 1.9.1 is required.** Up to 1.9.0, `{:?}` on a `Zeroizing` prints what it holds, and the crypto traits return key material in it.
- **What is still left unwiped.** Wiping is best effort, as `SECURITY.md` says. Among what is left are the group elements the protocol crates hold (`CpaceGroup` does not require `Zeroize` of its element type), the `CtOption` that a parse or an inversion returns, buffers local to the hash and MAC crates, moved-from values and spilled registers.

### Fixed (documentation)

- Each protocol crate lists what its specification leaves to the application: that a CPace or SPAKE2 result says nothing about the password until the key is confirmed, how to name the parties, what CPace's symmetric mode needs, how to choose an OPAQUE `credential_id`, that registering an existing OPAQUE client again answers a password guess.
- The SPAKE2 and SPAKE2+ examples hash the password with Argon2id. They used a single SHA-512.
- `pakery-opaque`'s README says which secrets a server has to store, and the first example in the repository's README says that a CPace run does not prove the password.
- The copyright line of the MIT licence names the project, not the workspace's old name, and 2026, the year of the first commit, instead of 2024.

### Notes

- These fixes were checked by measurement as well as by reading: with an allocator that keeps every block that is freed, and by reading back the dead stack of an optimized aarch64 build. After a run of CPace, SPAKE2 or SPAKE2+, no freed heap block holds the password or a shared secret any more.
- Since `0.6.2`, the repository has also gained the following. None of it is shipped code.
  - `ci/check-graph-exclude.py`, which fails if a published crate comes to depend on a version that `deny.toml` takes out of its checks as test-only.
  - A check that all three lockfiles match their manifests.
  - cargo-deny fails on an unmaintained crate anywhere in the graph again. cargo-deny 0.22 had narrowed the default to direct dependencies.
  - A release is packaged and built in a job that does not have the crates.io token, and waits for the constant-time run, the security audit and the fuzz smoke run of the tagged commit too.
  - The check of the Valgrind suppressions also reads the symbols of the harness it runs on, and the check of the READMEs fails on an install snippet it cannot read.
  - An issue is opened when a scheduled constant-time, audit or mutation run fails.
  - `CONTRIBUTING.md` says how a pull request from a fork is run, reviewed and merged.
- crabgrind 0.6 replaces 0.4 behind the private constant-time test feature. `--all-features` builds no longer need libclang.
- All three lockfiles are refreshed.

## [0.6.2] - 2026-10-26

Maintenance release. It raises the minimum supported Rust version to `1.88`; wipes more secret material in `pakery-crypto` — the SHA-2 and BLAKE2b hasher states, Argon2id's block array and argon2's own copies of H0 and the final block, the secret scalars and points its base-mode OPRF and Diffie-Hellman code computes with, and a set of stack temporaries; keeps ristretto255's base-mode secret scalars secret through their parse, so that the constant-time harness now checks every multiplication by them, as it has checked P-256's since `0.6.1`; and has `pakery-opaque`'s exported building blocks run the compile-time length checks that its protocol entry points run.

**No wire format changes and no API changes.** Every type, trait, signature and output is unchanged and every RFC vector passes as before. There are two compatibility changes. One is the MSRV raise: Cargo's SemVer guide lists it as possibly breaking and recommends treating it as a minor change, which for a `0.x` crate is the patch number, and a build that resolves MSRV-aware against a `rust-version` (without one, a toolchain) from 1.85 to 1.87 stays on `0.6.1`. The other: an `OpaqueCiphersuite` whose declared lengths disagree with its primitives already failed to build through any protocol entry point, and now also fails to build through `pakery-opaque`'s building blocks and message parsers (see Changed); a correct suite is unaffected. `pakery-crypto`'s `argon2` feature now also depends on `blake2` 0.11 directly, the version argon2 already resolves, only to turn on its `zeroize` feature. Under the workspace's lockstep versioning all six crates are republished at `0.6.2`. `pakery-cpace`, `pakery-spake2` and `pakery-spake2plus` change only their README's MSRV line, and `pakery-core` also its `ct` module documentation and its `encoding` test module's imports.

### Changed

- **The minimum supported Rust version is now `1.88`** (was `1.85`). sha2 0.11.1 declares `rust-version = "1.88"`, and crypto-bigint 0.7.6 and ctutils 0.4.4 and later declare `1.87`. Under `resolver = "2"`, a 1.85 build that resolved sha2 0.11.1 already failed on `0.6.0` and `0.6.1`. At `1.88` the lockfile and CI test the versions a downstream build actually resolves.
  - crypto-bigint 0.7.6 and ctutils 0.4.4 are the first releases fixed for RUSTSEC-2026-0387 and RUSTSEC-2026-0385. crypto-bigint has since yanked 0.7.6 to 0.7.8 for an unrelated breaking change, and the lockfile holds 0.7.10. Nothing in pakery's manifests caps either crate, so a build on Rust 1.87 or later takes the fixed releases with `cargo update -p crypto-bigint -p ctutils`, on `0.6.1` as well. Where a lockfile holds more than one version of a crate, name the one to move, as in `-p crypto-bigint@0.7.5`.
- **`pakery-opaque`'s building blocks and message parsers run the compile-time length checks.** Every protocol entry point has called `assert_lengths` first since `0.5.0`. The 21 other exported functions without `self` that are generic over the suite — the `oprf`, `envelope` and `key_derivation` functions, the eight message parsers and the two `size` functions — now call it first too. So calling one directly with a suite whose lengths disagree is the same build error, naming the constant, instead of an unchecked run. The source guard now requires the call of every exported function without `self` except the two that take no suite, and exempts only a top-level function that cannot be generic over a suite.
- **`pakery-crypto`'s `argon2` feature also turns on blake2's `zeroize` feature**, through a direct optional dependency on `blake2` 0.11 (see Fixed). A second blake2 version, which would not carry the feature to argon2's, fails the duplicate-versions check of the published graph.

### Fixed

These are hardening fixes. None changes an output.

- **A hasher's state and buffered input are wiped when it drops.**
  - sha2's `zeroize` feature is on. It wipes the SHA-2 cores and digest's block buffer, which held the last block of every hashed password and OPRF input, and through them the HMAC and HKDF states built on SHA-2.
  - argon2's `zeroize` feature is on as well. It wipes argon2's own copies of H0 and of the final block.
  - argon2 does not pass `zeroize` on to blake2, so pakery-crypto turns blake2's on itself: the BLAKE2b states argon2 hashes with, H0's among them, are wiped when they drop. Local buffers inside argon2 and blake2, such as the padded last block and the long hash's output, are still left unwiped.
  - Each feature is pinned by a compile-time check in `pakery-crypto` itself, so dropping it from the manifest is a build error.
- **Argon2id's block array is wiped.** `Argon2idKsfWithParams::stretch` called argon2's `hash_password_into`, which allocates the `m`-KiB block array and frees it unwiped, though its blocks are derived from the password. `stretch` now allocates the array itself and wipes it on every path out. Running out of memory is still an error, not an abort. At the default costs (64 MiB, `t = 3`, `p = 4`) this adds about 2% to a stretch: about 2 ms of 92 ms, measured on an Apple M1 Pro.
- **More secret temporaries are wiped.**
  - `expand_message_xmd` now hashes each of its blocks, and the XOR it feeds into the next, into buffers it wipes. It previously kept them in plain locals and XORed byte by byte through by-value arrays.
  - The base-mode `finalize_hash` wipes the OPRF output's buffer.
  - P-256's `scalar_from_wide_bytes`, which derives SPAKE2's `w` from the password, wipes both halves, before and after their reduction, and so do `reduce_48_to_scalar` and the VOPRF suite's `scalar_from_wide`. ristretto255's reads the 64 bytes by reference instead of copying them.
  - The three P-256 rejection samplers (`P256Group::random_scalar`, the base-mode blind and the VOPRF suite's `random_scalar`) wipe their first parse of a candidate once it is decided on (the VOPRF suite's, the value unwrapped from it). The scalar they return is re-derived from the marked bytes, as before.
  - The P-256 VOPRF suite's `decode_scalar`, and six sites that built `FieldBytes` from a `Zeroizing` array by value, copy in place into a buffer they wipe. Its `encode_scalar` and the base-mode blind's encoding copy out of a `FieldBytes` that they then wipe.
  - `derive_key` wipes the accepted scalar and its encoding on both suites.
  - ristretto255's base-mode `finalize` keeps the unblinded element's encoding in a `Zeroizing`, as P-256's does.
- **The secret values the base-mode OPRF and Diffie-Hellman compute with are wiped.** On both groups the OPRF key in `server_evaluate`; the blind and the hashed password in `client_blind`; the blind, its inverse and the unblinded element in `finalize`; the Diffie-Hellman key in `diffie_hellman`, `derive_keypair` and `public_key_from_private`; and the shared point in `diffie_hellman`, are held in `Zeroizing`, so they are wiped on every path out. That includes the early returns: `client_blind` used to leave its blind unwiped if hashing the password to the group failed. The point encoders wipe what they copy: P-256's constant-time `encode_point_ct` and `P256Group::to_bytes` their affine copy and coordinate bytes, `point_to_bytes` its array, and ristretto255's `to_bytes` and Diffie-Hellman output their compressed form. P-256's `scalar_to_bytes` wipes its encoding, and ristretto255's reads the scalar by reference.
- **ristretto255's base-mode secret scalars stay secret through their parse.** `Ristretto255Dh::diffie_hellman`, `derive_keypair` and `public_key_from_private`, and `Ristretto255Oprf::server_evaluate` (the key) and its client state's `finalize` (the blind), used to parse from a declassified copy. dalek's parse is branch-free, but the `CtOption` check after it branches. So the constant-time harness ran every multiplication by these scalars untainted, and checked none of them. Each now declassifies only the accept/reject decision, as P-256's parses have since `0.6.1`, and its errors, their order and every output are unchanged. The harness reaches all five with marked input. A throwaway run with a branch on the secret scalar after each parse failed both constant-time legs, at all five sites and nowhere else. Each of the five also drops its extra copies of the secret bytes.
- **What is still left unwiped.** This release wipes what the bullets above name; it is not a full sweep, and as `SECURITY.md` says, wiping is best effort. Among what is left:
  - the group elements the protocol crates hold, CPace's and SPAKE2's `K` and SPAKE2+'s `Z` and `V`: nothing wipes them, because `CpaceGroup` does not require `Zeroize` of its element type, and requiring it would change the API;
  - the `CtOption` a parse or an inversion returns, secret operands the arithmetic takes by value, moved-from values and spilled registers;
  - the RFC 9497 VOPRF and POPRF protocol code and the protocol crates, which were not swept beyond the sites above.

### Notes

- Since `0.6.1`, the repository has also gained the following. None of it is shipped code.
  - A security policy, `SECURITY.md`.
  - A CI job that runs the unit tests of `pakery-core` and the four protocol crates without `std`. Each feature combination of `pakery-crypto` now runs its unit tests too.
  - A rule in the constant-time suppression policy: a report in crypto-bigint's `safegcd` inversion is never suppressed. `ci/check-ct-suppressions.py` refuses an entry with a line that names safegcd's module or types. It reads each `fun:` frame as a Valgrind glob and refuses it if it matches a reference name of one of safegcd's functions (all but `new`, `eq` and `fmt`, which every type has): the bare name an inlined frame carries, or a mangled one, v0 in the shapes of real symbols or legacy, after widening each crate hash or back-reference the frame keeps whole. It also refuses a frame that spells `invert` or matches one of a list of inversion names, a frame that matches `UnknownInlinedFun`, a frame with no letter or underscore in it, and any `...`, `obj:` or `src:` frame, and a `ct.yml` step holds its list of safegcd's functions to the locked crypto-bigint. A frame that matches no reference name is not refused, whatever it would match in a real build (a glob that keeps only part of a crate hash, for one), and neither is an entry anchored only on helpers the inversion calls or inlines; the expected counts and review are the backstop there.
  - A fuzz oracle that checks why a deterministic blind was refused.
  - An OPAQUE guard that finds the functions that must run the length checks by their shape, not their name.
  - `cargo audit` over the `fuzz/` and `dudect/` lockfiles.
  - cargo-deny fails on an unsound advisory or a yanked version anywhere in the graph. By default it checked unsoundness only for direct dependencies, and only warned about yanked versions.
- cargo-deny excludes elliptic-curve 0.13.8 from its graph. That line reaches only `pakery-tests`' differential suite (`publish = false`), and it pulls crypto-bigint 0.5.5, which has no fixed release for RUSTSEC-2026-0387. cargo-audit still scans those crates for every other advisory.
- All three lockfiles are refreshed. Among the moves are proptest 1.12, which needs Rust 1.88, and crypto-bigint 0.7.10.

## [0.6.1] - 2026-10-21

Additive release. It adds the two verifiable modes of RFC 9497 — the VOPRF and the POPRF — for both ciphersuites the crate already supports, and it fixes a constant-time defect in the P-256 base-mode OPRF and Diffie-Hellman group that every release since `0.1.0` shipped.

**No wire format changes and no breaking changes.** Every existing type, trait, signature and output is unchanged and every RFC vector passes as before; the P-256 fix produces the same bytes for every input by construction, which the RFC 9497 A.3.1 and RFC 9807 C.1.5/C.1.6 vectors and the `opaque-ke` differential pin, and so does the uncompressed encoder that joins it, which the RFC 9382 Appendix B and RFC 9383 Appendix C.1 vectors pin. MSRV stays 1.85 and no direct dependency is added. Under the workspace's lockstep versioning `pakery-core`, `pakery-cpace`, `pakery-opaque`, `pakery-spake2` and `pakery-spake2plus` are republished at `0.6.1` with no change to their API or behaviour: `pakery-cpace`, `pakery-spake2` and `pakery-spake2plus` change comments only, and `pakery-core` corrects its `ct` module documentation and moves its private, CI-only `__ctgrind` feature to crabgrind 0.4.

### Added

- **RFC 9497 VOPRF (`modeID = 0x01`) and POPRF (`modeID = 0x02`), for ristretto255-SHA512 and P256-SHA256**, in the new `pakery_crypto::verifiable_oprf` module and re-exported at the crate root: `Ristretto255Voprf{Server,Client,ClientState}`, `Ristretto255Poprf{Server,Client,ClientState}`, the same six for `P256`, and `VoprfError`.
  - *The server and client types are the contexts RFC 9497 §3.2 sets up.* The server holds `skS` — `generate` (`GenerateKeyPair`), `derive` (`DeriveKeyPair`, under each mode's context string), `from_secret_key` — and offers `blind_evaluate`, `blind_evaluate_batch` (one proof for up to 65535 elements; a POPRF batch shares one `info`) and `evaluate`. The client holds `pkS` and offers `blind`, `finalize` and `finalize_batch`.
  - *Bytes at the boundary.* Elements are `[u8; Ne]`, secret keys `[u8; 32]`, proofs `[u8; 64]` (`c || s`, §3.3), outputs `Zeroizing<[u8; Nh]>`. No curve type appears in a signature, so the curve crates' major versions are not part of this module's API.
  - *Errors are RFC 9497's* — `Deserialize`, `InvalidInput`, `Inverse`, `Verify`, `DeriveKeyPair` — plus `InputTooLong` (inputs and `info` are at most 65535 bytes), `Batch`, and `InputMismatch` below. The enum is `#[non_exhaustive]` and implements `core::error::Error` without `std`.
  - *Verified* against every RFC 9497 Appendix A vector of both suites and both modes (A.1.2, A.1.3, A.3.2, A.3.3, batch vectors included), and byte for byte against [`voprf`](https://crates.io/crates/voprf) 0.5 — keys, blinded and evaluated elements, and outputs, with each implementation's client verifying the other's proofs. Also covered by property tests, the negative-vector sweep, a new `verifiable_oprf` fuzz target, constant-time flows under Valgrind, and the in-crate rejection tests.
- **`hazmat` feature: `deterministic_blind` on every VOPRF / POPRF client.** It takes the blind as 64 caller-supplied bytes, reduced modulo the group order (little-endian for ristretto255, big-endian for P-256) and refused if that gives zero, instead of drawing it at random. That trades RFC 9497 §7.1's unconditional input secrecy for a computational one resting on the caller's derivation key, and makes repeated requests linkable; the contract is in the module documentation. It is a feature so that using it shows in the dependent's manifest, and it adds no dependency.

### Design decisions in the new modes

Each is stated on the API it concerns; none changes what an RFC 9497 peer sees.

- **The DLEQ proof nonce is hedged.** RFC 9497 §2.2.1 draws it with `RandomScalar`. Two proofs that share it reveal the key — in the POPRF even under different `info` — and a plain random draw repeats whenever the generator does: after a fork, a VM snapshot restore, with a seeded or cloned generator. Following RFC 9591 §4.1, the nonce is `HashToScalar` over 32 fresh random bytes, the secret key and the whole statement, under the tag `"pakery-DLEQNonce-" || contextString`, so different statements get different nonces even when the generator repeats. The proofs are ordinary RFC 9497 proofs. The RFC's "Proof" bytes are checked through a test-only entry that takes its nonce. The hedge is pinned by known answers computed with an independent model, and by tests that recover each proof's nonce and check that the same generator output gives a different nonce under another key, another statement and, in the POPRF, another `info`.
  - *Cost:* one extra `expand_message_xmd` per proof.
- **`finalize` checks the caller's own arguments.** The proof covers neither the input nor how the client derived the POPRF tweaked key, so a different input or `info` at `finalize`, or a state blinded by a client holding another key, would otherwise produce a wrong output or a misleading `Verify`. The client state keeps the hashed input and — as RFC 9497 §3.3.3 has the client do — the tweaked key, and `finalize` compares both before it parses anything the server sent. A mismatch is `InputMismatch`, which leaves `Verify` meaning one thing: the server's response does not verify.
- **The identity is rejected anywhere in a proof transcript, on both suites.** P-256 has no 33-byte encoding of it, and a proof whose `t2` and `t3` are the identity can only come from a prover whose nonce is zero, which an RFC-conformant one never is (erratum 8392). Zero `c` or `s` are accepted at parse time — RFC 9497 §4 lets `DeserializeScalar` return any value in `[0, p - 1]` — and then fail verification.

### Fixed

- **P-256: two secret points were serialized by code that branches on them.** sec1's compressed encoding (`Tag::compress_y`) branches on the parity of `y`, and `as_bytes` dispatches on the tag byte. `pakery-crypto` sent two secret points through it:
  - the unblinded value in the base-mode OPRF's `finalize` — on the client of OPAQUE P-256;
  - the shared point in `P256Dh::diffie_hellman` — OPAQUE P-256's three Diffie-Hellman computations, on the server one of them a static key times a point the peer chooses, once per login.
  RFC 9497 §7.4 requires operations on secret data to run in constant time, and so does this repository's policy. Every compressed P-256 encoding now goes through a constant-time encoder — `0x02 | y_is_odd || x` from the affine point, with the identity, which only a caller that has not ruled it out can reach, still encoded as SEC1's `0x00`. The bytes are those sec1 produced, for every input.
  - *Why the constant-time job had not caught it.* The secret scalars were parsed from declassified copies, so the points carried no taint when they were encoded; and three suppressions in `valgrind-ct.supp` anchored on the encoder's name would have hidden them anyway, on the stated ground — false for both points — that only public, wire-bound elements reached it. The scalars now stay tainted through the parse (only the accept/reject decision is declassified, and the errors, their messages and their order are unchanged), and the three suppressions are removed: under `ct.yml` the encoder now receives points computed from tainted scalars, and no suppression covers it.
  - *The uncompressed encoding too.* `P256Group::to_bytes`, through which CPace and SPAKE2 encode the shared `K`, and SPAKE2+ its `Z` and `V`, went through sec1's uncompressed form. Its tag dispatch reveals only whether the point is the identity, which every caller rules out first for those secret points; the other points it encodes are sent (the key shares, and SPAKE2+'s `L` at registration) or are SPAKE2+'s public `M` and `N`. So it leaked nothing; but it needed a suppression, and that suppression covered more than its call. Valgrind commons errors up by the top four code addresses on their stack, to which an inlined frame adds none, and in the debug build, where sec1 is not inlined, all four lie in sec1 for every tag dispatch through its `as_bytes`: the entry also took in every later dispatch, whatever called it. It now goes through a constant-time encoder as well — `0x04 || x || y`, the identity still `0x00`, the same bytes for every input — and nothing in `valgrind-ct.supp` touches sec1 any more: a run that put either sec1 encoder back failed both legs of `ct.yml`.
- **Secret bytes were freed or left on the stack unwiped, in both suites' base mode.** `DeriveKeyPair` converted its uniform bytes — which become the OPRF key and the Diffie-Hellman keys — into an array by taking the heap buffer apart, which frees it unwiped, and ristretto255's hash-to-group did the same with its hash of the password. Both buffers are now wiped, on both suites; the intermediate blocks inside `expand_message_xmd` are not yet. On P-256, `scalar_from_bytes` (OPRF keys, Diffie-Hellman secret keys, blinds) makes fewer copies of the scalar bytes and wipes the one it keeps — p256's `from_repr` takes its argument by value, which cannot be wiped — and the 48-byte reduction wipes its halves.

### Fixed (documentation)

- **The workspace README labelled the base-mode OPRF a "VOPRF".** `Ristretto255Oprf` and `P256Oprf` are RFC 9497's base mode (`0x00`), which OPAQUE uses; with real VOPRF types in the crate, the table would have read as though OPAQUE used one. It now lists all three modes per suite and says which one OPAQUE uses.

### Notes

- **A second differential oracle.** `pakery-tests/tests/differential_voprf.rs` compares the new modes with `voprf` 0.5 on both suites, behind the existing `differential` feature. Inputs are equalized through a planned RNG that serves each call exactly one chunk of exactly the planned length and fails if anything is left over. Two divergences of `voprf` are pinned by their own tests rather than worked around: it rejects a zero `c` or `s` while deserializing, and its POPRF `evaluate(input, None)` leaves out the `info` framing its own `finalize(.., None)` includes.
- **The public types are generated by a `macro_rules!` over one generic core**, and every branch lives in the core: cargo-mutants does not mutate macro bodies. `.cargo/mutants.toml` gains `hazmat` in its feature list — without it the deterministic-blind path is compiled out and its mutants become false survivors — its `Drop` exclusion is widened to the two new delegating impls, and one entry is added, for four equivalent mutants: `identity` and `scalar_zero` replaced with `Default::default()`, which the curve crates define as that same identity and zero. A unit test asserts that against the crates' own constants, so a dependency bump that changed it would fail a test instead of hiding a mutant.
- **CI** builds the module without `std` on `wasm32-unknown-unknown`, with and without `hazmat`, and checks that `getrandom` is absent from that production graph and that `hazmat` adds no dependency; the feature-combination matrix gains `hazmat`; `ct.yml` builds with `hazmat`, a guard test fails a constant-time run that would compile flows out, and the armed check now also fails one that does not run under Valgrind at all, or runs under a Valgrind tool other than memcheck; `audit.yml` fails on a `deny.toml` skip that no longer matches, or that no duplicate needs any more, where cargo-deny on its own only warns. In `valgrind-ct.supp`, the invariant `CtOption` assert in p256's hash-to-curve is now matched by its own two frames, one entry per build, instead of by everything beneath `hash_from_bytes`: in the new modes the release build inlines that call into generic callers, and Valgrind prints the frames inlined between them and `map_to_curve` as `UnknownInlinedFun`, so the old entry found no frame to anchor on.
- **The constant-time job checks more, and checks its own suppressions.**
  - *Ephemeral secrets are marked from the start.* P-256's `random_scalar` and base-mode blind now decide on an unmarked candidate, then mark the accepted bytes and re-derive the scalar from them, as the RFC 9497 suites do; ristretto255's random scalars were already marked. `DhGroup::derive_keypair` now marks its seed on both groups, because OPAQUE draws the seeds of its ephemeral key shares from the RNG and passes them in unmarked. Until now these scalars went unmarked until after use (the base-mode blind was marked only after `t * r`), so every P-256 multiplication by one ran with that scalar unmarked and its scalar-dependent steps unchecked: CPace's `g * ya`, `g * yb` and `K`; SPAKE2's `x * G`, `y * G` and `K`; SPAKE2+'s `x * G`, `y * G`, `Z` and the verifier's `V`; OPAQUE's ephemeral public keys and every Diffie-Hellman product computed with an ephemeral key; and the base-mode `t * r`. CPace's `K`, the verifier's `V`, the fixed-base products and OPAQUE's ephemeral ones carried no taint at all; the others were tainted only through their points. On ristretto255, whose Diffie-Hellman scalar parses launder taint by design, the seed's mark now reaches the ephemeral secret key's bytes. Outside the constant-time job nothing observable changes: the marks compile to no-ops, the bytes consumed and the scalars produced are the same, and an accepted draw is parsed once more. A guard test asks memcheck (`GET_VBITS`) whether each group's `random_scalar` and `derive_keypair` return marked secrets, and `DhGroup::public_key_from_private`, which no OPAQUE flow calls, now runs under the harness as well.
  - *Every suppression's count is checked.* Valgrind commons errors up by their top four code addresses, so an entry can absorb errors its pattern never matched, and `--quiet` hides how many it took. `ct.yml` now runs Valgrind with `-s`, which lists them, and `ci/check-ct-suppressions.py` fails the run unless the list is exactly the one `pakery-tests/valgrind-ct.expected` gives for the build: an entry missing, an entry not listed (Valgrind's default ones included) or a count that moves. `ci/test-check-ct-suppressions.py` proves each of those failures on every run. The debug entry's glob is narrowed to the one symbol it has to match.

## [0.6.0] - 2026-09-22

Breaking release, and a narrow one: it closes the one instance of the defect class `0.5.0` was about that `0.5.0` could not reach, and wipes four buffers of secret material that were dropped on an error path.

`0.5.0` tied an `OpaqueCiphersuite`'s nine length constants to the primitives they restate. A tenth quantity — RFC 9807 §7's `T = Nh`, the KSF's output length — could not join them, because the `Ksf` trait had no length to check against and the copy lived on `Argon2Params`, which `pakery-opaque` cannot see. `0.5.0` answered it with prose in two places and a test over the *shipped* Argon2id suites, which is no check at all for a ciphersuite this crate does not ship — and `pakery-opaque/README.md` teaches exactly how to write one. The length is now an argument to `Ksf::stretch`, so the mismatch is no longer representable, and the result is verified against `Nh` at the call site, so an implementation that ignores the argument is rejected rather than used.

Auditing that fix turned up the quantity that *could* have joined the nine and had not: the OPRF's own output length, which is also `Nh` and which every argument here leans on. It is the tenth assertion now.

**No wire format changes, and no re-registration.** Every RFC vector passes unchanged, and all four pre-built OPAQUE suites produce byte-identical output to `0.5.0` — the identity-KSF suites because their bytes are pinned to RFC 9807 Appendix C literals, whose vectors use the identity KSF; the Argon2id suites by construction, because the salt and the cost parameters are unchanged and the length now passed in is the constant it replaced. Nothing compares `0.5.0` bytes to `0.6.0` bytes directly. What the differential suite against `opaque-ke` adds is independent: it agrees byte-for-byte on both Argon2id suites, pinning the salt and `T = Nh` against a conformant peer at both `Nh` values. What changes is how that is guaranteed, not what it produces. The breaking changes affect code that implements `Ksf`, `Argon2Params` or `Oprf`, or names the `Nh32` types.

### Changed

- **Breaking: `Ksf::stretch` takes the output length as an argument** — `stretch(input: &[u8], output_len: usize)`. RFC 9807 §7 writes `T = Nh` in both of its recommended Argon2id configurations, tying it to the ciphersuite, so it belongs to the call — and the caller is the only party that knows `Nh`.
  - *The type system had already said so.* `IdentityKsf` backs both `OpaqueRistretto255` (`Nh = 64`) and `OpaqueP256` (`Nh = 32`), so no single constant on the implementation can be right for both. Any design that keeps the length on the type needs an "unconstrained" escape hatch for it — and an escape hatch on a length check is a one-token way to switch the check off.
  - *It is also the shape everything around it already has.* `argon2` 0.6, `scrypt` 0.12 and `pbkdf2` 0.13 all take the output length **at the call rather than as a property of the type** — each writes into a caller-supplied slice. (Each also carries an output length on its `Params`; scrypt's own documentation says that one is for the `PasswordHasher` API and that the low-level call "determines the output length using the size of the `output` slice".) `opaque-ke` — the conformant implementation this crate differential-tests against — spells its KSF `hash<L>`, mapping `L` to `L`; it reads the length off the input type rather than taking it as an argument, which is a different route to the same conclusion: the length is not an associated constant of the implementation.
  - *Migration:* add the parameter and honour it. An implementation that cannot produce the requested length must return an error, not a different length.
- **Breaking: `Argon2Params::OUTPUT_LEN`, `DefaultArgon2ParamsNh32` and `Argon2idKsfNh32` are removed.** `Argon2Params` is now a pure cost parameter set (`M_COST`, `T_COST`, `P_COST`), and one `Argon2idKsf` serves every suite. `0.5.0` added those two items to give `OpaqueP256Argon2` a 32-byte KSF; with the length at the call site there is nothing left for them to carry.
  - *Migration:* `Argon2idKsfNh32` → `Argon2idKsf`; drop `OUTPUT_LEN` from any `Argon2Params` impl. Nothing else changes, including the bytes either alias produced.
- **Breaking (behaviour, in the fail-closed direction): a stretch result that is not `Nh` bytes is rejected.** `derive_randomized_password` now fails with `OpaqueError::InternalError("KSF output length != Nh (RFC 9807 §7: T = Nh)")` instead of concatenating a wrong-length value into the `Extract` input.
  - *This is the half a signature cannot reach.* Passing `Nh` in makes the mismatch unrepresentable for a KSF that honours its argument; one that ignores it is the only remaining way to reproduce the pre-`0.5.0` P-256 defect, and it is the shape a hand-written downstream KSF can still take. The check is tied to the bytes returned, not to any declaration about them.
  - *No new error variant*, so the error enums are unchanged; and the condition depends only on the local ciphersuite, never on remote input, so it is not an oracle under `OpaqueError`'s own security note.
- **Breaking (behaviour): `IdentityKsf` rejects an `output_len` that differs from its input length** rather than silently returning the input at the wrong length. In OPAQUE both are `Nh`, which this release now enforces rather than assumes (see the `Oprf::OUTPUT_LEN` entry below), so no shipped suite reaches the error — and a hand-written suite that would have reaches a build error first. The failure surfaces as `PakeError::InvalidInput`, which `pakery-opaque` maps to `OpaqueError::InvalidInput`; it is a different path from the `T = Nh` check below, which reports `InternalError`.

### Added

- **Breaking: `Oprf::OUTPUT_LEN`, and the tenth compile-time assertion it makes possible.** `Oprf` declared `KEY_LEN` (`Nok`) and `ELEMENT_LEN` (`Noe`), but nothing for the length of `OprfClientState::finalize`'s output — which is `Nh`. So the claim this release leans on ("the KSF input is the OPRF output, which is `Nh` bytes") held for the four shipped suites and was unenforced for every other. `assert_lengths` now runs ten `const` assertions, and `NH` is checked twice: against `Hash::OUTPUT_SIZE` and against `Oprf::OUTPUT_LEN`.
  - *It was reachable.* A hand-written suite naming a SHA-512 `Hash` (`NH = 64`) and a SHA-256 `Oprf` (32-byte output) passed all nine `0.5.0` assertions and built. It is now a build error naming the constant — verified by reinjecting the defect, as with the other nine.
  - *Migration:* declare `OUTPUT_LEN` on any `Oprf` impl — the length your `finalize` returns, 64 for a SHA-512 OPRF and 32 for a SHA-256 one. Every implementation in this workspace is updated.
- **`derive_randomized_password` verifies the OPRF output it was handed, not only the stretched result.** The assertion above pins what an `Oprf` *declares*; `finalize` returns a `Vec<u8>`, so this is the check tied to the bytes. It fails with `OpaqueError::InternalError("OPRF output length != Nh")` before the KSF is called, so no work is done on a wrong-length input.

### Fixed

- **Four buffers of secret material were dropped unwiped when a fallible call in front of them failed**, against this repository's own rule that intermediate secrets on the stack are built with `Zeroizing::new`.
  - `pakery-opaque`'s `ServerSetup::new` is the one that mattered: `oprf_seed` is filled from the RNG and *then* `DhGroup::generate_keypair` runs, which can fail — on that early return a buffer holding the server's long-term secret was dropped as a plain `Vec`. The struct's `ZeroizeOnDrop` only starts covering it once it is a field.
  - `Argon2idKsfWithParams::stretch` and both `Kdf::expand` implementations (`HkdfSha512`, `HkdfSha256`) hold the same shape. There the documented error paths all fail before anything is written, so in practice the dropped buffer was zeros — but that is an argument about *when* a dependency writes, which a future version could invalidate silently.

### Notes

- **The `0.5.0` wiring test is retired, not quietly deleted.** `opaque_vectors.rs::test_shipped_argon2_suites_stretch_to_their_nh` asserted that each shipped Argon2id suite was paired with the KSF alias of the matching length. There is one alias now and `pakery-opaque` passes `NH` to it, so the pairing it guarded no longer exists — the test would assert that `stretch(_, NH)` returns `NH` bytes, which is a tautology. What replaces it pins the half that is still reachable: a ciphersuite whose KSF ignores the requested length must fail registration rather than produce a record. Every new runtime branch is mutation-verified by hand — gutting it, or inverting its comparison, fails a named test.
- **A second structural guard, `the_only_ksf_stretch_call_is_followed_by_the_length_check`**, built in the shape of the existing `every_entry_point_asserts_lengths`. It asserts there is exactly one `Ksf` stretch call in `pakery-opaque` and that the `T = Nh` check sits directly behind it. The check is a property of that call site rather than of the trait, so a second call added later would reopen the hole while every test still passed.
  - *Both guards now walk `src/` recursively instead of naming the files they scan, and match with whitespace removed.* A hardcoded `include_str!` list does not see a file added later, a literal substring does not see `Ksf::stretch (`, and a non-recursive walk does not see `src/<subdir>/<file>.rs` — the last reproduces the first one level up, and no file count notices, because the number of `.rs` files directly under `src/` is unchanged. All three evasions were measured rather than assumed. The guards remain a backstop: they match source text, so a local alias for the trait is invisible to them, and the control is the runtime check. The walk needs `std`, which `cargo test` has by default; the `--no-default-features` jobs only ever run `cargo check`, which does not build test code at all.
- **Supersedes the `0.3.0` entry on the `argon2` `0.5` → `0.6` bump, which recorded a behaviour change it did not have.** That entry established that no protocol output changed and that `Params::new`'s accept/reject bounds were untouched. It did not record that memory allocation became *fallible*: `hash_password_into` allocated `vec![Block::default(); m]` in `0.5` — infallible, so exhaustion reached the allocation error handler and aborted the process — while `0.6` allocates through `Blocks::new(len).ok_or(Error::OutOfMemory)?`, which surfaces here as `PakeError::ProtocolError("argon2 hash")`. It is a robustness improvement rather than a regression, and it is most visible on `wasm32-unknown-unknown`, where an abort is a module trap the caller cannot inspect rather than a value it can handle, and where RFC 9807 §7's own recommended `m = 2^21` (2 GiB) makes exhaustion reachable. Downstreams that hand-rolled `try_reserve` + `hash_password_into_with_memory` to avoid the abort can stop. The released `0.3.0` entry is deliberately **not** edited in place, for the reason the `0.4.0` supersede note gives: `ci/release-notes.py` derives the published GitHub release body from it and a published body cannot be amended.
- **Provenance.** The KSF length gap, the undocumented `argon2` behaviour change and the `stretch` buffer were raised by a downstream integrator reviewing `0.5.0`. The `ServerSetup::new` instance and the two `Kdf::expand` ones were found by auditing the shape they pointed at. The structural fix shipped here is not the one that report recommended — it suggested an `Option<usize>` constant on the trait plus a tenth compile-time assertion; that is where the `IdentityKsf` argument above comes from, and it is why the length moved to the call instead.

## [0.5.0] - 2026-09-21

Breaking release. Two interop defects in the Argon2id key-stretching function, plus the structural gap that let them ship: an OPAQUE ciphersuite's nine length constants were hand-written and tied to nothing, so four of them could be wrong without a single pakery-to-pakery test noticing. They are now checked against the primitives at compile time, which required new associated constants on four `pakery-core` traits.

Every OPAQUE envelope this crate produced under an Argon2id suite was undecryptable by a conformant peer, and both failures were silent. **Users of the Argon2id suites must re-register.** Users on `IdentityKsf` or a hand-written `Ksf` are unaffected.

**No wire format changes beyond the Argon2id KSF.** CPace, SPAKE2, SPAKE2+ and the identity-KSF OPAQUE suites are byte-identical to `0.4.0`; every RFC vector passes unchanged. The other breaking change is to the trait surface, and it affects only code that implements a `pakery-core` crypto trait itself — not code that merely uses the shipped ciphersuites.

### Fixed

- **Breaking: the Argon2id KSF salt was `b"OPAQUE-Argon2id"`, not `zeroes(16)`.** RFC 9807 §7 specifies `S = zeroes(16)` for both of its recommended Argon2id configurations, and that is what conformant implementations use — `opaque-ke`'s `Ksf` impl passes `&[0; argon2::RECOMMENDED_SALT_LEN]`, which `argon2` defines as `16`. The old value was wrong on two counts by two separate standards: wrong bytes per RFC 9807 §7, and wrong length per RFC 9106 §4, which recommends a 128-bit salt for both of its options — `b"OPAQUE-Argon2id"` is 15 bytes. It never errored because `argon2`'s `MIN_SALT_LEN` is `8`.
  - *Scoped honestly.* §7 opens "Absent an application-specific profile, the following configurations are RECOMMENDED", so this is an interop defect rather than a specification violation. The interop framing is the stronger one regardless, because the constant's own docstring made the interop claim — "Fixed at `b"OPAQUE-Argon2id"` for cross-implementation interop" — about the one value that does not have that property.
  - *The failure was silent.* Registration and login both succeed. Only a conformant peer fails to open the envelope, where it presents as a wrong password.
- **Breaking: `OpaqueP256Argon2` stretched to 64 bytes where RFC 9807 §7 requires `T = Nh` = 32.** The KSF output is concatenated into the `Extract` input that derives the randomized password (`randomized_pwd = Extract("", concat(oprf_output, Harden(oprf_output)))`), so its length changes the result. `OpaqueP256Argon2` declares `NH = 32` but used `Argon2idKsf`, whose `OUTPUT_LEN` is 64 — correct for ristretto255-SHA512, wrong for P256-SHA256. opaque-ke's KSF is length-preserving (`hash<L>` maps `L` to `L`, called with the OPRF output), so a conformant peer stretches to exactly `Nh`.
  - The ristretto255 suite was never affected by this second defect: `Nh` is 64 there, which is what it used.
  - **New:** `Argon2idKsfNh32` (and its parameter set `DefaultArgon2ParamsNh32`) — the same costs with `OUTPUT_LEN = 32`. `OpaqueP256Argon2` now uses it. Hand-written SHA-256 ciphersuites should too; `Argon2idKsf` remains correct for SHA-512 suites.
  - *Same root cause as the salt, in a different dress:* a parameter that is suite-dependent by specification was hardcoded once, globally.

### Added

- **Length constants on four `pakery-core` traits, so OPAQUE's can be checked against them.** `Mac::OUTPUT_SIZE`, `Kdf::EXTRACT_SIZE`, `DhGroup::SK_LEN` / `PK_LEN`, and `Oprf::KEY_LEN` / `ELEMENT_LEN`. RFC 9807 defines `Nm`, `Nx`, `Nsk`, `Npk`, `Nok` and `Noe` as exactly these quantities; until now Rust had no way to read them off the associated types, so `OpaqueCiphersuite` restated them and nothing compared the two.
  - **Breaking for implementors of those four traits**, which must now declare the constants. It is *not* breaking for code that only names the shipped types or writes an `OpaqueCiphersuite` impl. Every implementation in this workspace is updated; the concrete values are `HmacSha512` 64 / `HmacSha256` 32, `HkdfSha512` 64 / `HkdfSha256` 32, `Ristretto255Dh` 32/32, `P256Dh` 32/33, `Ristretto255Oprf` 32/32, `P256Oprf` 32/33.

### Changed

- **Breaking (behaviour, in the fail-closed direction): every `OpaqueCiphersuite` is now length-checked at compile time.** A private `assert_lengths::<C>()` runs nine `const` assertions — `NN == 32`, `NSEED == 32`, and the other seven against the primitives above — and is called from all nine public entry points (`ServerSetup::new` / `new_with_key`, `ClientRegistration::start`, `ServerRegistration::start`, `ClientLogin::start` / `start_with_blind_and_nonce_and_seed`, `ServerLogin::start` / `start_with_nonce_and_seed` / `start_fake`). A suite whose constants disagree with its own primitives no longer builds, and the error names the offending constant.
  - *A shipped suite that was already correct is unaffected.* All four pre-built OPAQUE suites pass unchanged.
  - *These are post-monomorphization const evaluations*, so they fire on `cargo build` and `cargo test`, not on `cargo check` — which is why the MSRV job, which only checks, is not where this gate lives. A downstream crate sees the error when it builds its own call to an entry point.
- **`NN` and `NSEED` now default to 32 and should not be spelled out.** RFC 9807 §2 fixes both for every configuration — "all random nonces and seeds ... are of length Nn and Nseed bytes, respectively, where Nn = Nseed = 32" — so offering them as free required constants was itself the defect. Existing impls that state `= 32` keep compiling; the `pakery-opaque` README example no longer lists them.
- **`Argon2Params` documents that `OUTPUT_LEN` is not a free tuning knob.** It is `Nh` of the ciphersuite the KSF is paired with. The trait shape is unchanged, and the salt remains deliberately outside it — RFC 9807 §7 fixes it, so exposing it would only add a supported way to produce envelopes no conformant peer can open. Callers with a genuine need implement `Ksf` directly; the escape hatch is the trait, not a knob on the default path.

### Fixed (documentation)

Three user-facing claims were broader than what the code does. No wire format changes; each was contradicted by a test file in this repository that said the opposite.

- **`Spake2Ristretto255` and `Spake2PlusRistretto255` are not RFC suites, and the READMEs said they were validated as such.** RFC 9382 and RFC 9383 tabulate M and N for P-256, P-384, P-521, edwards25519 and edwards448 only; ristretto255 is in neither. For other groups RFC 9382 §2 says to derive the points with RFC 9380 `hash_to_curve` from a seed like `"M SPAKE2 seed OID x"`, and Appendix A generated the tabulated ones from `"<OID or name> point generation seed (M)"`. This crate's constants use `SHA-512("M SPAKE2 ristretto255")` fed to `from_uniform_bytes` — neither recipe, and not `hash_to_curve` at all (no `expand_message_xmd`, no DST). An implementation following RFC 9382 §2 arrives at different points, so these suites have **no conformant peer**. The constants are kept, because they have shipped since `0.1.0` and changing them would break every deployment without buying interoperability with anything; they are documented as non-standard instead, in the READMEs, in `spake2_constants.rs` and on both suite types.
- **`pakery-cpace`'s README claimed validation against the draft's test vectors without saying which suite.** True for ristretto255 (draft-21 Appendix B.3); not true for `CpaceP256`, which deliberately uses its own DSI and SHA-512 because CPace needs a hash output of at least twice the field size, and to which only the draft's suite-independent point-validation vectors apply. Both the README and the `CpaceP256` docstring now say so.
- **`SECURITY_TESTING.md` claimed positive vectors "for all 4 protocols on both groups".** Five of the eight combinations have them; the other three have no standard to draw them from and are covered by round-trip and property tests. The entry is now a table naming the appendix behind each.
- Smaller provenance corrections: the OPAQUE vector files cited the draft and its reference implementation, but the pinned values are byte-identical to RFC 9807 Appendix C.1.1/C.1.2 (ristretto255) and C.1.5/C.1.6 (P-256), verified against the published RFC — they now cite it, and `fuzz/examples/gen_seeds.rs` no longer calls C.1.1 "D.1.1". `pakery-cpace`'s `generator.rs` and `transcript.rs` headers said draft-18 while the vectors and `SECURITY_TESTING.md` say draft-21.

### Notes

- **The cost parameters did not change, and that is deliberate.** `DefaultArgon2Params` stays at `m = 65536` KiB (64 MiB), `t = 3`, `p = 4` — which is bit-exactly RFC 9106 §4's **SECOND RECOMMENDED** Argon2id option, the one §4 designates for memory-constrained environments. It is a named standardized configuration, not an arbitrary undershoot, and it sits about 3.4× above OWASP's 2025 baseline of 19 MiB. RFC 9807 §7 names RFC 9106's *first* recommended option instead (`m = 2^21`, 2 GiB, `t = 1`); both are standardized, and 2 GiB per stretch is not a workable default for a browser or a phone, where it would fail at runtime rather than at compile time. Applications that can afford it should spell out an `Argon2Params` impl with `M_COST = 1 << 21` and `T_COST = 1`. The docstrings now name the standard instead of claiming "production-tuned", which was unfalsifiable and is what let the question go unexamined for four releases.
- **Supersedes a sentence in the `0.4.0` notes.** That entry said "`multiple-versions` stays at `warn` until `opaque-ke` ships a stable release on the current wave". It stopped being true before this release: `deny.toml` sets `multiple-versions = "deny"`, and the graph is split across two `cargo deny` invocations rather than the check being loosened — `check advisories licenses sources` on the full graph, `--exclude-unpublished check bans` on the published one. `opaque-ke` is in fact still on the previous RustCrypto wave; that was never what gated the flip. The released `0.4.0` entry is deliberately **not** edited in place, because `ci/release-notes.py` derives the published GitHub release body from it and a published body cannot be amended.
- **This release adds one more duplicate to the test-only set, by design.** `opaque-ke` 4.0.1 implements its `Ksf` trait for `argon2` 0.5 while the workspace is on 0.6, so the differential Argon2id cases reach it through `opaque_ke::argon2` — the exact build opaque-ke dispatches on, rather than a fourth renamed alias that could drift. Like the `proptest` and `opaque-ke` copies the `0.4.0` notes describe, it reaches only `pakery-tests`, which is `publish = false`, so `--exclude-unpublished check bans` prunes it: verified `bans ok` on this tree. Argon2id output is identical across the two lines, which those cases rely on and also prove — our side stretches with 0.6, opaque-ke's with 0.5, and the results are byte-compared.
- **Two CI gates were reporting in ways that could mislead, and are fixed here.** `ci/docsrs-build.py` run on a stable toolchain failed every crate with `E0554` — each one gates its `doc_cfg` attributes behind `#![cfg_attr(docsrs, feature(doc_cfg))]` — and then reported "6 crate(s) do not document cleanly", blaming the crates for what was a wrong invocation and sending the reader after a documentation defect that did not exist. It now refuses to run on a non-nightly toolchain and says why. Separately, the `mutants` `summarize` job reported only survivors: an `exclude_re` entry added to silence one drives `missed` to zero while shrinking `caught`, which nothing reported. It now aggregates each shard's `outcomes.json` and puts total / caught / missed / timeout / unviable and the `exclude_re` count on the run summary, and warns when it has aggregated fewer than 8 shard files. Neither changes a published crate.
- **No in-place migration is possible.** RFC 9807 §8 already requires re-registration for any KSF change: "Any such change will require users to reregister to create a new RegistrationRecord." There is nothing to offer beyond saying so.

### Why four releases shipped this

Three tests covered the KSF and none could see the salt defect, each blind for a different reason. The P-256 output-length defect had no test at all.

- `differential_opaque.rs` was the only test comparing against a conformant implementation, and the only evidence the `0.3.0` and `0.4.0` changelogs cited for cross-implementation agreement — but it substituted the identity KSF on **both** sides, removing exactly the component that diverged. Correct logic over an input set that excluded the bug.
- `opaque_vectors.rs::argon2_tests::test_argon2_roundtrip` drove the real Argon2id KSF but compared this crate to itself. A wrong salt applied symmetrically round-trips perfectly.
- `ksf.rs::default_alias_matches_v0_1_config` pinned the stretch output against this crate's own `v0.1.0` and **asserted the defective constant** — a backward-compatibility pin wearing the shape of a correctness pin.
- Nothing instantiated a P-256 Argon2id ciphersuite anywhere in the workspace, so the `T = Nh` mismatch had no test to be blind to.

Together the first three read as thorough coverage. `zeroes(16)` as a KSF salt appeared nowhere in the workspace: there was no conformance test to fix, only one to write.

**What replaces them.** The salt and the output length are now pinned as observable *properties* rather than as constants:

- A known-answer test compares `Argon2idKsfWithParams::stretch` against `argon2` invoked by hand with `S = [0u8; 16]`, with the pre-`0.5.0` salt as a negative control. Editing the constant makes the two diverge — which an assertion of a constant against its own literal cannot detect.
- The differential suite gains four Argon2id cases (both suites × default and explicit identities) running the real KSF on **both** sides, plus a direct stretch comparison against opaque-ke at both `Nh` values. The P-256 cases pin the salt and `T = Nh` simultaneously against a conformant peer. Costs are minimal (`m = 8`, `t = 1`, `p = 1`); both properties are cost-independent, so a fast run proves them in full.
- A wiring test asserts, for each *shipped* Argon2id suite, that its KSF stretches to its own `NH` — the invariant the P-256 defect violated. It runs beside `test_argon2_roundtrip` in `opaque_vectors.rs`, which is precisely the file that had no P-256 Argon2id coverage, and it fails on the pre-`0.5.0` wiring while the round-trip beside it still passes.
- The `v0.1.x` vector is **deleted** rather than renamed. Its 64 pinned bytes were produced with the old salt, so no rename or `#[ignore]` leaves it meaningful — and keeping a green test that asserts the old constant is what this release is fixing. Its one durable part, the assertions on `m`/`t`/`p`/`OUTPUT_LEN`, is re-homed into a test that names the standard those values come from and costs no Argon2 run.

Each of these was verified to fail against a reintroduced defect, not merely to pass against the fix.

**The same root cause, everywhere else it lives.** `T = Nh` was one instance of a general shape: a quantity the specification derives from something else, written out by hand, with nothing tying the copy to the source. Auditing the rest of `OpaqueCiphersuite` for that shape found four more. Each constant was set to a wrong value and two oracles were run — `prop_opaque` (pakery against pakery, including serialize/deserialize round-trip and a truncation sweep) and the RFC 9807 vectors:

| Constant | Wrong value | `prop_opaque` | RFC 9807 vectors |
|---|---|---|---|
| `NN` | 32 -> 16 | **0 failed** | 3 failed |
| `NSEED` | 32 -> 16 | **0 failed** | 8 failed |
| `NOK` | 32 -> 7 | **0 failed** | **0 failed** |
| `NSK` | 32 -> 999 | **0 failed** | **0 failed** |
| `NOE` | 32 -> 33 | 2 failed | 2 failed |
| `NM` | 64 -> 32 | 5 failed | 11 failed |
| `NPK` | 32 -> 33 | 5 failed | 12 failed |
| `NX` | 64 -> 32 | 7 failed | 17 failed |
| `NH` | 64 -> 32 | 8 failed | 19 failed |

`NN` and `NSEED` changed the bytes on the wire while every pakery-to-pakery test stayed green. `NOK` and `NSK` were never read by the library at all — `grep` found zero uses outside their own declarations — so any value passed everything, including all 27 RFC 9807 vector tests.

The shipped suites were correct, but only because RFC 9807 publishes vectors for exactly the two ciphersuites this crate ships. A hand-written suite — which `pakery-opaque`'s README teaches, and which warned about `T = Nh` and nothing else — had no such net. The sibling crates already carried the idiom that was missing here: `pakery-cpace/src/generator.rs`, `pakery-spake2/src/transcript.rs` and `pakery-spake2plus/src/transcript.rs` each tie a declared constant to `Hash::OUTPUT_SIZE` with a `const` assertion. `pakery-opaque`, with nine hand-written constants, had none.

All nine are now checked at compile time, and each check was verified by reintroducing its defect and confirming the build fails naming that constant. Because the checks only fire for a ciphersuite monomorphized through an entry point, a source-level test asserts that all nine entry points call `assert_lengths::<C>()` as their first statement — it fails when a call is removed, which is the only failure mode a ciphersuite test cannot see.

**And the guard was itself unverified, which `cargo-mutants` caught.** The first mutation run over this release reported one survivor: replacing the body of `assert_lengths` with `()`. Measured directly — gut the body, and all 354 tests stayed green *and* a suite declaring `NH = 32` against a SHA-512 hash built cleanly. So the mutant was not equivalent; it disabled the guard outright, and nothing in the suite could tell. That is the same lesson one level up: a compile-time assertion has no runtime effect for a *correct* input, and its only observable consequence is which *wrong* programs fail to build — of which a test binary contains none, by construction. `assert_lengths` now returns the number of invariants it checks, and a unit test asserts that count: emptying the body is a type error, and replacing the count fails the test. The count is a tripwire on the body being intact, not a proof of the assertions themselves — those remain verified by defect reinjection.

## [0.4.0] - 2026-09-19

Breaking release: the RNG bound moves from `rand_core` 0.9 to 0.10. This is a public-dependency break of the same kind as `p256` / `curve25519-dalek` in `0.3.0` — downstream code must move to the rand_core 0.10 wave in lockstep, or its generator will not satisfy the bound. No protocol output changes: every RFC test vector passes bit-exactly across the bump, and MSRV stays at `1.85`. This settles the decision `0.3.0` deferred in its Notes.

### Changed

- **Breaking (public dependency): the RNG bound is now `rand_core` 0.10.** In 0.10, `CryptoRng` is a blanket impl over `TryCryptoRng<Error = Infallible>` rather than a trait a generator implements by hand, so a type that satisfied the 0.9 bound does not satisfy this one. The bound sits in every public entry point that consumes randomness — `CpaceInitiator::start`, `CpaceResponder::respond`, `PartyA::start`, `PartyB::start`, `Prover::start`, `Verifier::start`, `ServerSetup::new`, the OPAQUE registration and login entry points together with the `oprf_client_blind` helper beside them — and in the three core traits `CpaceGroup::random_scalar`, `DhGroup::generate_keypair` and `Oprf::client_blind`. **Callers** therefore break, not only this workspace. Move `rand`, `rand_chacha` and `getrandom` to the 0.10 wave (`rand` 0.10, `rand_chacha` 0.10, `getrandom` 0.4) together with this crate.
  - *Replacing `OsRng`.* `rand_core::OsRng` no longer exists — 0.10 dropped it along with the Cargo features that gated it. The OS-backed generator is now `getrandom::SysRng`, still fallible, so the adapter is unchanged: write `rand_core::UnwrapErr(getrandom::SysRng)` where you had `rand_core::UnwrapErr(rand_core::OsRng)`, and add `getrandom = { version = "0.4", features = ["sys_rng"] }`. getrandom re-exports the matching `rand_core`, so `getrandom::rand_core::UnwrapErr` also works if you would rather not name it twice.
  - *Hand-written generators.* `rand_core::RngCore` is deprecated in 0.10 and carries a blanket impl, so it can no longer be implemented. Implement `TryRng` with `type Error = rand_core::Infallible` and the `TryCryptoRng` marker instead; `Rng` and `CryptoRng` then follow automatically. This affects deterministic test RNGs in particular.
- **docs.rs now labels every feature-gated item with the feature that gates it.** With `all-features = true` (added in `0.3.1` so the full API renders at all), `Argon2idKsf`, the entire P-256 half of `pakery-crypto`, the ten pre-built ciphersuites, the eight `test-utils` methods and the `std`-only `Error` impls all appeared next to unconditional API with nothing to mark them optional. Each crate now opts into rustdoc's `doc_cfg`, and each manifest asks docs.rs for it. No effect on any build that is not docs.rs.

### Removed

- **Breaking: the `os_rng` feature, from all six published crates.** `rand_core` 0.10 ships no `[features]` section at all, so there is nothing left for it to forward to; a manifest that still enables it now fails with `the package does not have the feature 'os_rng'`. Little is lost: no source in this workspace ever read the feature, and reaching `OsRng` always required naming `rand_core` as a direct dependency anyway. Depend on `getrandom` (or `rand`) for a generator instead.
- `pakery-core`'s `std` feature no longer forwards to `rand_core/std`, which 0.10 also does not have. The feature itself stays and still drives `#![no_std]`, so no downstream action is needed.

### Fixed

- **`pakery-core` documented an intra-doc link that docs.rs could not resolve.** The `ct` module links to `crabgrind`, which is an optional dependency behind the private `__ctgrind` feature — and `pakery-core` deliberately pins docs.rs to `features = ["std"]` to keep that feature out of a documentation build. The link has therefore rendered as plain text since it was written, on `0.3.1`'s page as much as on any other. It is an explicit URL now, which resolves in every feature configuration. CI never caught it because the `doc` job builds `--all-features`, where crabgrind is present; a new `docs.rs configuration` job closes that gap, building each crate on nightly with the feature set its own `[package.metadata.docs.rs]` declares.

### Notes

- **No protocol output changes.** The CPace, SPAKE2, SPAKE2+ and OPAQUE vector suites, the RFC 9497 P-256 OPRF vectors and the `opaque-ke` v4 differential suite all agree byte-for-byte across the bump. That is the substantive check on the migration: the deterministic RNGs those vectors replay had to be rewritten against `TryRng`, and any change to how many bytes they hand out, or in what order, would have moved the outputs.
- **`pakery-crypto`'s hand-rolled scalar sampling is unchanged, and now for a different reason.** Through `0.3.x` the comments said `Scalar::random` could not be called because `ff` and `curve25519-dalek` want a rand_core 0.10 RNG while the bound here was 0.9. For P-256 that is no longer true, and the reason not to call it is the one that always mattered: the 32-byte rejection-sampling contract the RFC 9497 / 9807 vectors depend on. For ristretto255 the original reason still holds — dalek's `Scalar::random` is `#[cfg(feature = "rand_core")]`, and that feature is off because `0.3.0` dropped `group`.
- **Published dependency trees now hold one `rand_core`.** A `p256` build carried both 0.9 (this workspace's bound) and 0.10 (via `elliptic-curve` 0.14 / `crypto-bigint` 0.7 and `crypto-common` 0.2) through `0.3.x`; it resolves a single 0.10 now. The 0.9 and 0.6 copies that remain in the repository reach only `pakery-tests`, which is `publish = false`, through `proptest` and `opaque-ke` v4's older wave. `deny.toml` records this; `multiple-versions` stays at `warn` until `opaque-ke` ships a stable release on the current wave.
- **The documentation gate behind these claims can now fail.** Two of its checks had been passing by not looking: a fence-parsing bug left a space-separated info string (`rust ignore` rather than `rust,ignore`) unrecognised as an *opening* fence, so every later block in a README went unchecked while the script still reported success, and examples that spell their own `fn main()` were wrapped into a nested function nobody called, so they compiled but never ran. Both are fixed, a third check compares each crate's `[package.metadata.docs.rs]` against its `[features]`, and `ci/test-check-docs.py` rebuilds every one of these shapes as a fixture repository and asserts the checker reports it — so the gate's own failure path is exercised on each run rather than assumed.
- `rand_core` 0.10, `rand_chacha` 0.10 and `getrandom` 0.4 all declare `rust-version = 1.85`, so this release does **not** move the MSRV. The `-Z minimal-versions` job resolves their floors — `rand_core` 0.10.0, `getrandom` 0.4.0, `rand_chacha` 0.10.0 — and builds on them.

## [0.3.1] - 2026-09-09

Documentation-only release. **No code changes** — the compiled output of every crate is byte-identical to `0.3.0`. The manifests change only in metadata: the `categories` correction and the `[package.metadata.docs.rs]` block, both below.

`0.3.0` was published before its README fixes landed, so its crates.io and docs.rs pages document a Cargo feature that does not exist and show examples that cannot be built. A published version's README can never be amended, and both sites render the *latest* version by default, so this release exists to replace what a new reader sees.

### Fixed

- **Feature tables named a `getrandom` feature that was renamed to `os_rng` in `0.2.0`.** Copying the documented feature name gave `error: the package does not have the feature 'getrandom'`. Affected all seven READMEs.
- **Install snippets did not declare everything their own examples import.** Every crate example calls `rand_core::OsRng` while no snippet listed `rand_core` (E0433); the `pakery-opaque`, `pakery-spake2` and `pakery-spake2plus` examples import `pakery_core`, and the `pakery-crypto` example imports `pakery_cpace`, none of which were listed (E0432/E0433). Five of the six crate READMEs could not be built by following them.
- **The root README's example did not compile and had no `[dependencies]` block at all.** It used `rand_core::OsRng` directly, which since `rand_core` 0.9 implements only `TryRngCore` — `error[E0277]: the trait bound OsRng: CryptoRng is not satisfied`. The per-crate READMEs were corrected for this in `0.2.0`; the root one was missed.
- **The SPAKE2 and SPAKE2+ examples called `Ristretto255Group::scalar_from_wide_bytes` without importing the `CpaceGroup` trait that provides it** (E0599).
- **`pakery-crypto` documented four of its nine features.** The `cpace`, `spake2`, `spake2plus` and `opaque` features were undocumented (`os_rng` was there under the wrong name, per the first bullet), and with them the entire `suites` module of ten pre-built ciphersuites (`CpaceRistretto255`, `OpaqueP256Argon2`, …) — so the documentation taught spelling out a ciphersuite by hand, length constants and all, and never mentioned the ready-made ones. `SPAKE2_S_COMPRESSED` was likewise missing from the exported-type tables.
- **The OPAQUE example used `IdentityKsf` without a warning.** `pakery-opaque`'s own introduction sells resistance to offline dictionary attack, which an identity key-stretching function removes. The example now says so and points at `Argon2idKsf` and the Argon2id suites.
- **`CONTRIBUTING.md` gave the wrong publication order** (`pakery-crypto` second rather than last), which would fail a manual release: `pakery-crypto`'s optional features depend on the four protocol crates, and crates.io requires them to exist on the registry first.
- Smaller corrections: `pakery-tests/README.md` claimed MSRV-job coverage that `ci.yml` deliberately excludes; `SECURITY_TESTING.md` carried a stale test count and described `cargo audit` / `cargo deny` as weekly when they also run per push and PR; the architecture diagram omitted `Ksf` and Argon2id.

### Changed

- **docs.rs now renders each crate's full API.** No crate declared `[package.metadata.docs.rs]`, so docs.rs built with default features only, hiding most of the public surface. For `pakery-crypto` (`default = ["std", "ristretto255"]`) that meant the rendered documentation contained **no P-256 types, no `Argon2idKsf`, and no `suites` module at all** — while the README documents all of them. Every published crate now pins its docs.rs feature set: `all-features = true`, except `pakery-core`, which is pinned to `["std", "os_rng"]` so the private `__ctgrind` feature (crabgrind, Valgrind client requests) stays out of a documentation build.
- **crates.io category `no-std::no-alloc` → `no-std`** for all six published crates. Every crate unconditionally declares `extern crate alloc` and uses `Vec<u8>` on protocol paths, so `no-alloc` was never accurate.

### Notes

- These regressions shipped because READMEs were free-form Markdown that nothing compiled and nothing compared against the manifests. `ci/check-docs.py` now gates the repository: feature tables are checked against `[features]` in both directions, version requirements and the stated MSRV against `[workspace.package]`, and every documented example is **built and run** as a standalone crate whose `Cargo.toml` is the snippet the README itself shows. Since `publish.yml` runs the full CI suite, this release is also the first to have its documentation verified before publication.
- Test-only: `SPAKE2_S_COMPRESSED` is now pinned by a derivation test (it is public API that no ciphersuite consumes, so nothing constrained it), and the Argon2 backward-compatibility vector's provenance was re-captured by running the published `pakery-crypto` `0.1.0` rather than inferred from the `0.2.0` alias.

## [0.3.0] - 2026-09-08

### Changed

- **Breaking (MSRV): the minimum supported Rust version is now `1.85`** (was `1.79`). Every crate in the coupled RustCrypto group below declares `rust-version = 1.85` and most ship edition-2024 manifests, so the bump is a precondition rather than a choice. Raising the MSRV is semver-relevant for downstream users; it is deliberately paid once, here, for the whole group.
- **Breaking (public dependencies): `p256` and `curve25519-dalek` are public dependencies of `pakery-crypto`.** `CpaceGroup::Scalar` is bound to `p256::Scalar` / `curve25519_dalek::Scalar`, and those types reach default-feature public signatures (e.g. `pakery_spake2::PartyA::start`, `pakery_cpace::CpaceInitiator`). Independently of the MSRV, a downstream crate that names `p256::Scalar` or `curve25519_dalek::Scalar` must move to `p256` 0.14 / `curve25519-dalek` 5.0 in lockstep, or it will get two incompatible copies of the same type in its tree.
- **Coherent dependency group bump.** These were held back together — see the `0.2.0` note about `digest 0.11` — until every member had a stable release. All are now landed in one release:
  - `curve25519-dalek` `4.1` → `5.0`
  - `p256` `0.13` → `0.14` (hash-to-curve moved to the standalone `hash2curve` `0.14` crate, re-exported as `p256::hash2curve`)
  - `digest` `0.10` → `0.11`, `sha2` `0.10` → `0.11`, `hmac` `0.12` → `0.13`, `hkdf` `0.12` → `0.13`
  - `argon2` `0.5` → `0.6` (pulls `blake2` `0.11` and `password-hash` `0.6` transitively)
  - `zeroize` `1.8` → `1.9`, `zeroize_derive` `1.3` → `1.5`
- **No protocol output changes.** All RFC test vectors pass bit-exactly across the bump: RFC 9497 P-256 OPRF (`test_vector_1`/`test_vector_2`, `derive_key_pair`), RFC 9380 `expand_message_xmd`, and the CPace / SPAKE2 / SPAKE2+ / OPAQUE vector suites. The Argon2id KSF output is unchanged too — `Argon2idKsf::stretch` still matches its pinned byte vector (captured from the `v0.2.0` alias, with `v0.1.0` equivalence inferred from per-parameter assertions; see `TODO.md`). `argon2` `0.6` also leaves `Params::new`'s accept/reject bounds untouched, so no existing downstream cost configuration stops being accepted. The OPAQUE differential suite against `opaque-ke` v4 (which stays on the previous RustCrypto wave) continues to agree byte-for-byte on both suites.
- `pakery-crypto`'s hand-rolled scalar sampling is unchanged and remains deliberate: `p256`'s and `curve25519-dalek`'s own `Scalar::random` now take a `rand_core 0.10` RNG, while this workspace's public bound stays `rand_core 0.9`. The 32-byte (P-256) / 64-byte-wide (ristretto255) consumption pattern is a fixed contract the RFC vector tests depend on.

### Removed

- `curve25519-dalek`'s `group` feature is no longer enabled. It had been on since the first commit but was never used — this crate reaches ristretto255 through dalek's own inherent API. Dropping it keeps `group` `0.14`, `ff` `0.14` and a second `rand_core` out of the *default* (`ristretto255`) dependency tree. It does **not** remove them from a `p256` build: `elliptic-curve` `0.14` pulls `group` `0.14` / `ff` `0.14`, and `rand_core` `0.10` arrives independently via `crypto-bigint` `0.7` and `crypto-common` `0.2`. Downstream code that relied on feature unification to get the `group`/`ff` trait impls for `RistrettoPoint` must now enable that feature itself.
- Dead `[workspace.dependencies]` entries `group`, `ff` and `generic-array`, which no member crate inherited.

### Notes

- `rand_core` stays at `0.9`. `rand_core 0.10` ships **no** Cargo features at all, so the `os_rng` (and `std`) features that all six published crates forward to it would have to be removed from their public API — a separate breaking decision, tracked in `TODO.md`.
- The `MSRV` CI job now runs `cargo check --workspace --all-features` rather than a bare `cargo check --workspace`. The bare form never compiled non-default optional features, so a user-reachable feature (`pakery-crypto/argon2`) could silently require a newer toolchain than the declared `rust-version`.
- `pakery-crypto` now selects `p256`'s `group-digest` feature instead of `hash2curve`. This is **not** a rename — `p256` `0.14` has both, with `group-digest = ["hash2curve", "sha2"]` — and the wider one is required because `impl GroupDigest for NistP256` is gated on it (the impl needs `sha2` for its `type ExpandMsg = ExpandMsgXmd<Sha256>`). No downstream effect: `pakery-crypto` pins `p256`'s features itself and forwards none of them. Relatedly, `p256/voprf` disappeared from `pakery-tests`' `differential` feature because `p256` `0.14` no longer has a `voprf` feature; `opaque-ke`'s requirement is now satisfied by the `p256-013` alias.
- Internal note for anyone diffing intermediates: `hash_to_curve` output is unchanged, but `p256`'s `OsswuMap::osswu()` is **not** interchangeable across `0.13`/`0.14`. The `c2` constant changed from `sqrt(-Z^3)` to the RFC 9380 F.2.1.2-literal `sqrt(-Z)`, compensated by `map_to_curve` no longer re-deriving `y` through `decompress`. The composed result is identical (verified against the RFC 9380 J.1.1 vectors); the raw `osswu()` `y` differs for roughly half of inputs.
- `pakery-tests` now pulls `p256 0.13` and `sha2 0.10` under renamed aliases, solely so the `opaque-ke` v4 differential suite keeps compiling: `opaque-ke` names concrete types in its `CipherSuite` associated types and is still on the previous wave. That crate is `publish = false`, so this does not affect published dependency trees.

## [0.2.1] - 2026-07-13

### Security

- **`pakery-crypto` (P-256): reject malleable SEC1 point encodings.** P-256 point deserialization previously accepted the SEC1 *compact* tag (`0x05`): `sec1`/`primeorder` would decompact a 33-byte `0x05 || x` string to the same group element as its compressed (`0x02`/`0x03`) form, so two distinct byte strings mapped to one point — a non-canonical, malleable encoding. `oprf_p256` point parsing is now compressed-SEC1-only (tags `0x02`/`0x03`), rejecting identity, uncompressed, and compact encodings. `P256Group::from_bytes` (CPace / SPAKE2) still accepts compressed and uncompressed forms but now rejects the identity (`0x00`) and compact (`0x05`) tags. Ristretto255 was never affected (its encoding is already canonical). No effect on honest clients, which emit compressed keys.
- **`pakery-crypto` (OPRF, both suites): reject an identity evaluation element in `finalize`.** The OPRF client `finalize` now returns an error instead of proceeding when the server-supplied evaluated element is the group identity — closing a defense-in-depth gap in both the Ristretto255 and P-256 OPRF used by OPAQUE.

### Added

- `pakery-spake2plus`: `KeySchedule` and `VerifierState` now implement `zeroize::Zeroize` publicly. Behaviour is unchanged — their `Drop` impls delegate to `zeroize()` as before — but the trait is now callable directly on a live value.

## [0.2.0] - 2026-05-03

### Changed

- **Breaking (source-level):** `rand_core` bumped from `0.6` to `0.9`. Public RNG-bound APIs migrate from `impl CryptoRngCore` to `impl CryptoRng`. No behavioural change, but callers must update their `use` statements and trait bounds. Existing `rand_core::OsRng` usage now goes through `rand_core::UnwrapErr(OsRng)` because in `rand_core 0.9` `OsRng` only implements `TryRngCore` directly.
- **Breaking (feature):** the per-crate `getrandom` Cargo feature was renamed to `os_rng` (matches the upstream `rand_core` rename). All six published crates (`pakery-core`, `pakery-cpace`, `pakery-opaque`, `pakery-spake2`, `pakery-spake2plus`, `pakery-crypto`) are affected. Update `features = ["getrandom"]` to `features = ["os_rng"]` in your `Cargo.toml`.
- `getrandom` is bumped from `0.2` to `0.3` transitively via `rand_core 0.9`. Modern `getrandom_backend = "wasm_js"` rustflags are now honoured by the dependency tree. The legacy `getrandom = { version = "0.2", features = ["js"] }` target-specific shim is no longer required for downstream WASM users that do not enable the `os_rng` feature.
- `pakery-core`'s `std` feature now activates `rand_core/std` (previously it was a no-op). No behavioural change unless `os_rng` is also enabled, in which case `getrandom`'s `std` is enabled too.

### Added

- `pakery-spake2plus`: `ProverOutput::into_session_key`, `ProverOutput::into_confirm_p`, and `Spake2PlusOutput::into_session_key` — ergonomic field consumers that replace the `mem::replace` / `mem::take` boilerplate previously required to extract fields from these `ZeroizeOnDrop` outputs. The original `pub` fields stay intact; the methods are additive.
- `pakery-spake2`: `Spake2Output::into_session_key` and `Spake2Output::into_confirmation_mac` — same ergonomic-consumer pattern, mirroring SPAKE2+. The original `pub` fields and `verify_peer_confirmation` method are unchanged.
- `pakery-crypto`: `Argon2Params` trait, `DefaultArgon2Params` zero-sized parameter set, and `Argon2idKsfWithParams<P>` generic. `Argon2idKsf` is now a type alias for `Argon2idKsfWithParams<DefaultArgon2Params>`, letting new users plug in custom Argon2id cost / output-length settings without copying the impl. Trait positions (`type Ksf = Argon2idKsf;`) and stretch outputs are bit-exact backward-compatible with `0.1.x` (verified by a pinned-vector test). Note: `Argon2idKsf` is now a type alias rather than a unit struct, so value-position constructions like `let _ = Argon2idKsf;` or `Argon2idKsf {}` no longer compile — instantiate `Argon2idKsfWithParams::<DefaultArgon2Params>(core::marker::PhantomData)` if you somehow need a value, but trait usage (the only intended path) is unchanged.
- `.cargo/config.toml`: `cargo wasm-check` alias that verifies all user-facing crates compile cleanly against `wasm32-unknown-unknown` with default features off (the contract for WASM downstream users).

### Notes

- The CHANGELOG claim "WASM (`wasm32-unknown-unknown`) support" added in `0.1.0` is now accurate: user-facing crates build cleanly for WASM with default features off, no target-specific `getrandom` shim required. Downstream users who additionally need `os_rng` on WASM still have to enable `getrandom`'s `wasm_js` feature in their own `Cargo.toml` (this is a `getrandom 0.3+` ecosystem requirement).
- `digest 0.11` / `sha2 0.11` / `hmac 0.13` / `hkdf 0.13` are intentionally NOT bumped in this release. They form a coherent group blocked by transitive `digest 0.10` constraints in `curve25519-dalek 4.1` / `p256 0.13` / `elliptic-curve 0.13`. The bump is deferred until those crates ship stable majors (`curve25519-dalek 5.x`, `p256 0.14`, `elliptic-curve 0.14`).

## [0.1.0] - 2026-03-07

### Added

- `pakery-core`: shared cryptographic trait abstractions (`Hash`, `Kdf`, `Mac`, `CpaceGroup`, `DhGroup`, `Oprf`, `Ksf`)
- `pakery-cpace`: CPace balanced PAKE protocol (draft-irtf-cfrg-cpace)
- `pakery-opaque`: OPAQUE augmented PAKE protocol (RFC 9807)
- `pakery-spake2`: SPAKE2 balanced PAKE protocol (RFC 9382)
- `pakery-spake2plus`: SPAKE2+ augmented PAKE protocol (RFC 9383)
- `pakery-crypto`: concrete implementations for Ristretto255 and P-256 cipher suites
- Ristretto255 / SHA-512 cipher suite support
- P-256 / SHA-256 cipher suite support
- Argon2id key-stretching function support for OPAQUE
- Custom RFC 9497 OPRF implementation (Ristretto255 and P-256)
- `no_std` support across all crates (no heap allocation required)
- WASM (`wasm32-unknown-unknown`) support
- RFC test vector validation for all protocols
- Constant-time operations via `subtle`
- Secret zeroization via `zeroize`
