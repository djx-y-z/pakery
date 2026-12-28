# Contributing to pakery

Thank you for considering contributing to pakery!

## Getting started

1. Fork the repository and clone it locally
2. Install Rust 1.88+ via [rustup](https://rustup.rs/), and Python 3.11+ for the
   scripts in `ci/`, which the hook below runs too
3. Install the pre-commit hook:

```bash
cp .githooks/pre-commit .git/hooks/
```

Copy it rather than pointing `core.hooksPath` at `.githooks`: git would then run
whatever hooks the checked-out branch contains, so checking out somebody else's
pull request could run code from it. If you have set it, also run
`git config --unset core.hooksPath`: git ignores `.git/hooks` as long as it is
set.

4. Run the test suite to make sure everything works:

```bash
cargo test --workspace --all-features
```

## Development workflow

### Running checks locally

Before submitting a PR, run the main CI checks locally:

```bash
# Build
cargo check --workspace --all-features

# Tests
cargo test --workspace --all-features

# Linting
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Formatting
cargo fmt --all -- --check

# Documentation
RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --all-features --no-deps

# Documentation, the way docs.rs will build it: each crate alone, with the
# feature set its own [package.metadata.docs.rs] declares. The line above
# does not cover this -- 0.3.1 published a broken intra-doc link through
# exactly that gap. Needs a nightly toolchain, as docs.rs does.
python3 ci/docsrs-build.py --toolchain nightly

# Documentation claims vs code: feature tables, install snippets, MSRV, and
# every README example compiled and run. The break-tests come first and are
# not optional -- two of these checks have failed open before.
python3 ci/test-check-docs.py
python3 ci/check-docs.py

# Supply chain: advisories, licences, sources over the whole resolved graph,
# then duplicate versions over the published graph alone. Two invocations,
# two graphs -- a plain `cargo deny check` is expected to FAIL the bans
# check, and deny.toml says why.
cargo deny --all-features check advisories licenses sources
cargo deny --all-features --exclude-unpublished check bans

# The other checks in ci/ have break-tests of their own. Run them if you change
# a script, what deny.toml excludes, or the Valgrind suppressions.
python3 ci/test-check-graph-exclude.py
python3 ci/check-graph-exclude.py
python3 ci/test-check-ct-suppressions.py
python3 ci/test-release.py
python3 ci/test-fuzz-long.py    # needs age

# After a change to a dependency or a version: fuzz/ and dudect/ are workspaces
# with lockfiles of their own, and CI fails if one of the three falls behind.
for dir in . fuzz dudect; do
  cargo metadata --format-version 1 --manifest-path "$dir/Cargo.toml" > /dev/null
done
```

What else CI runs (Valgrind, fuzzing, Miri, minimal versions, `no_std` and wasm
builds) is in [SECURITY_TESTING.md](SECURITY_TESTING.md).

### Mutation testing (advisory)

CI runs [cargo-mutants](https://mutants.rs) weekly over the whole workspace
(sharded) and incrementally on PR diffs (advisory, never a merge gate); see
`.github/workflows/mutants.yml`. Configuration — the feature set, the
test-package list, and every exclusion with its justification — lives in
`.cargo/mutants.toml`.

```bash
cargo install cargo-mutants

# Mutants in code you changed (fast):
git diff main | cargo mutants --in-diff /dev/stdin

# Full run (hours; -j 4 on an 8-core machine):
cargo mutants -j 4
```

Results land in `mutants.out/` (`missed.txt` is the list that matters). Every
surviving mutant is either a missing test — add one — or provably equivalent
code — document it in `.cargo/mutants.toml` `exclude_re` with a justification.

### Project structure

| Crate | Description |
|-------|-------------|
| `pakery-core` | Shared cryptographic traits (`Hash`, `Kdf`, `Mac`, `CpaceGroup`, `DhGroup`, `Oprf`, `Ksf`) |
| `pakery-cpace` | CPace balanced PAKE (draft-irtf-cfrg-cpace-21) |
| `pakery-opaque` | OPAQUE augmented PAKE (RFC 9807) |
| `pakery-spake2` | SPAKE2 balanced PAKE (RFC 9382) |
| `pakery-spake2plus` | SPAKE2+ augmented PAKE (RFC 9383) |
| `pakery-crypto` | Concrete crypto implementations (Ristretto255, P-256), the RFC 9497 VOPRF and POPRF, ready-made suites |
| `pakery-tests` | Integration tests: RFC vectors, property, negative, differential and constant-time tests (not published) |

Outside the workspace: `fuzz/` (fuzz targets) and `dudect/` (timing benches) are
workspaces of their own, and `ci/` holds the scripts CI runs.

### Key conventions

- Protocol crates depend only on `pakery-core` traits, never on concrete crypto
- All crates use `#![forbid(unsafe_code)]`
- All public API changes must maintain `no_std` compatibility
- Test against RFC test vectors where available
- Commit messages: `type(scope): description`. The type is `feat`, `fix`,
  `test`, `docs`, `ci`, `deps` or `release`; the scope is a crate without
  `pakery-`, or a part such as `ct` or `audit`, and can be left out

### Writing about where a change came from

`pakery` is judged on conformance to its specifications, never on what any
particular consumer finds convenient. The first bullet above is that rule in
its technical form; this is the same rule applied to prose.

**Credit a finding, do not recount the conversation.** If an outside report
surfaced a defect, say so — that is useful, and it is how a reader judges how
the defect was found. Keep it anonymous unless the reporter asks otherwise.

What does not belong in a changelog entry, a commit message or a docstring:

- what an outside party *proposed*, and that we chose something else;
- the name of a consuming project, product or private codebase;
- any framing in which a design decision is a response to a consumer rather
  than a reading of the specification.

The reason is not diplomacy. A design argument has to stand on the spec, and
if it does, the conversation that prompted it adds nothing a reader can act
on. `0.6.0` moved the KSF output length to the call site because `IdentityKsf`
backs both a 64-byte and a 32-byte suite, so no constant on the type can be
right for both — that argument is complete, checkable against the code, and
needs no account of who suggested what. An entry that instead says a fix "is
not the one that report recommended" asks the reader to take on faith a
private exchange they cannot see, which is precisely the class of claim
`SECURITY_TESTING.md` records as caught by nothing but review.

Writing about *classes* of user is unaffected and often necessary — "a
hand-written downstream KSF", "downstreams that hand-rolled `try_reserve`".
Those describe who is affected, which is the reader's own question.

## Submitting changes

1. Create a branch from `main`
2. Make your changes with clear, focused commits
3. Ensure all CI checks pass locally (see above)
4. Open a pull request against `main`

`main` takes changes only through a pull request, but **no status check is
configured as required**: nothing on the server blocks a merge over a red
run. That is deliberate rather than an oversight — repository admins bypass
the ruleset that protects `main`, so a required check in it would not stop the
account that actually merges — and it makes step 3 the real gate. Read the CI
result before merging. Only the maintainer can merge, so this holds for pull
requests from outside as well.

If you work in a fork, CI waits until the maintainer has approved the run.

Please sign your commits. A repository rule lets only signed ones into any
branch, and GitHub applies it to the commits of a pull request even when they
are to be squashed. An unsigned pull request can still go in, as a copy that the
maintainer signs, with you as its author; GitHub then shows the pull request as
closed, not as merged.

### Reviewing a pull request from outside

This is a cryptographic library, so read the whole diff before you approve its CI
run or check the branch out. Building a checked-out branch runs code from it:
build scripts, proc macros, tests, `.cargo/config.toml`. So can opening it in an
editor or an AI tool, which read settings from the folder, `.claude/` for one.
Read a new dependency or a changed lockfile as carefully as code. If a change is
not meant to alter any result, compare the code before and after it on the same
inputs.

The author can push again at any time, so merge the commit you have read. Write
the message of the merge yourself: the default one copies those of all commits.

```bash
gh pr merge <number> --squash --match-head-commit <commit> \
  --subject "<type>(<scope>): <description> (#<number>)" --body-file <file>
```

GitHub refuses this if a commit of the pull request is unsigned. Then squash the
commit you have read on top of `main` yourself, with its author's name and your
signature:

```bash
git fetch origin main pull/<number>/head
git switch -c <branch> origin/main
git merge --squash <commit>
git commit -S --author="$(git log -1 --format='%an <%ae>' <commit>)" -F <file>
```

Land it as you would a commit of your own, and close the pull request with a
link to it.

## Releasing a new version

This workspace uses **lockstep versioning** — all crates share a single version defined in the root `Cargo.toml`. When releasing, every crate is published with the same version number.

### How to bump the version

All version numbers are centralized in `Cargo.toml` at the workspace root:

1. Update `[workspace.package] version` (the version of all crates)
2. Update `[workspace.dependencies] pakery-core` version (the dependency version used by other crates)
3. Update `[workspace.dependencies] pakery-*` versions for any other inter-crate dependencies
4. Refresh the three lockfiles (the last command under "Running checks locally")
5. For a **minor** bump (`0.x` → `0.y`), update the `pakery-* = "0.x"`
   install snippets in every `README.md`. Cargo treats `0.x` and `0.y` as
   incompatible, so a snippet left behind tells readers to install a release
   that no longer exists on the new line. The `docs-check` CI job fails the
   build if one is missed — including on the release tag itself.
6. Update `CHANGELOG.md` with the new version and changes; its entry becomes the
   text of the GitHub release
7. Commit, get the commit onto `main`, and wait for its CI. The mutation tests,
   the long fuzz run and dudect do not run on a push: start them by hand
   (`gh workflow run Mutants --ref main`), and wait until all three have passed.
   The dudect run is green even if its measurement failed, so look at the job
   that measures
8. Tag that commit with `v<version>` and push the tag — the publish workflow
   handles the rest

The `docs-check` job also fails if steps 2 and 3 leave a crate requiring the
previous version of another.

### What the publish workflow does

`.github/workflows/publish.yml` first runs CI, the constant-time check, the
security audit and the fuzz smoke run on the tagged commit, and builds all six
crates from their packages, in jobs that have no secrets. Only then does
`ci/publish.py` upload them, in the one job that has a crates.io token and that
compiles nothing. No token is stored: the job gets one from crates.io through
[trusted publishing](https://crates.io/docs/trusted-publishing), which is set up
in the settings of each crate. If a release stops halfway, re-run the failed
job: crates that are already on crates.io are skipped, provided they were
published from the same commit.

The order of publication is the list in `ci/publish.py`:

1. `pakery-core` (no internal dependencies)
2. `pakery-cpace`, `pakery-opaque`, `pakery-spake2`, `pakery-spake2plus` (depend on `pakery-core`)
3. `pakery-crypto` **last**

`pakery-crypto` must come last, not second: its `cpace` / `spake2` /
`spake2plus` / `opaque` features declare optional dependencies on the four
protocol crates. crates.io requires every dependency in a published
manifest — optional ones included — to already exist on the registry at a
matching version, so publishing `pakery-crypto` before them is rejected.

## Reporting security issues

If you discover a security vulnerability, please **do not** open a public issue. Instead, report it privately via GitHub's [security advisory](https://github.com/djx-y-z/pakery/security/advisories/new) feature. [SECURITY.md](SECURITY.md) says what to include and what happens next.

## License

By contributing, you agree that your contributions will be licensed under the same terms as the project: MIT OR Apache-2.0.
