#!/usr/bin/env python3
"""Break-tests for ci/check-docs.py: prove each check can actually fail.

A documentation gate nobody has seen fail is decoration. Every case below is
a regression that some version of the checker let through silently, rebuilt
as a fixture repository: the case asserts the checker reports a finding.

Two of the three fixtures target *fail-open* parse bugs, where the checker
printed "all claims verified" precisely because it had stopped looking. That
is why a case is only meaningful next to the version that missed it, so the
A/B is reproducible:

    python3 ci/test-check-docs.py --script <older copy of check-docs.py>

must report the cases that version predates as NOT DETECTED. A case that is
red against both versions proves nothing about the fix.

Each case therefore says what it proves. A "fix" case reproduces a defect
that was actually shipped, and an older checker has to miss it. A "guard"
case pins behaviour that has always been correct, so it is red against every
version -- it earns its place by failing if someone breaks that behaviour
later, not by demonstrating a past bug. Reading a guard as evidence of a fix
would be exactly the mistake this file exists to prevent.

Fixtures are synthetic repositories in a temp dir; the checker's module-level
REPO (and CRATES, where the crate list is not what is under test) is pointed
at them, so nothing here depends on the real workspace's current contents.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import shutil
import sys
import tempfile
from pathlib import Path

# Importing the checker must not leave a ci/__pycache__ behind and dirty the
# tree of whoever runs this.
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
DEFAULT_SCRIPT = HERE / "check-docs.py"

# Every fixture workspace needs these: check-docs.py reads the workspace
# version, MSRV and edition from the repo root before doing anything else.
ROOT_MANIFEST = """\
[workspace]
members = []

[workspace.package]
version = "0.3.1"
rust-version = "1.85"
edition = "2021"
"""


def load(script: Path):
    spec = importlib.util.spec_from_file_location("check_docs_under_test", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------
# Fixtures. Each returns (description, builder, runner).
# --------------------------------------------------------------------------

# A space-separated info string is valid CommonMark and rustdoc accepts it;
# the comma form was handled but the space form was not, so the *opening*
# fence went unrecognised and the *closing* one was parsed as an opening
# fence. Fence parity inverted for the rest of the file and every later block
# became invisible -- including the plainly broken ```rust block here.
FENCE_PARITY_EXAMPLES = """\
# Fixture

```toml
[dependencies]
```

```rust ignore
let this_block_is_legitimately_skipped = 1;
```

```rust
THIS_IS_NOT_RUST_AND_MUST_NOT_COMPILE;
```
"""

# Same root cause, different victim: the version check never sees the ```toml
# block that follows a space-separated info string, so a stale install
# snippet sails through.
FENCE_PARITY_VERSIONS = """\
# Fixture

```rust ignore
let x = 1;
```

```toml
[dependencies]
pakery-core = "0.1"
```
"""

# Blocks were wrapped in `fn main() { ... }` unconditionally, so a snippet
# that spells its own `fn main()` became a nested function nobody calls: it
# compiled, it never ran, and the gate's headline property ("built AND run")
# quietly did not hold for it.
OWN_MAIN = """\
# Fixture

```toml
[dependencies]
```

```rust
fn main() {
    assert_eq!(2 + 2, 5, "this example must fail when it is actually run");
}
```
"""


def case_fence_parity_examples(repo: Path) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    (repo / "README.md").write_text(FENCE_PARITY_EXAMPLES)


def case_fence_parity_versions(repo: Path) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    (repo / "README.md").write_text(FENCE_PARITY_VERSIONS)


def case_own_main(repo: Path) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    (repo / "README.md").write_text(OWN_MAIN)


def _fixture_crate(repo: Path, body: str) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    crate = repo / "fixture-crate"
    crate.mkdir()
    (crate / "Cargo.toml").write_text(body)


# docs.rs builds default features only unless told otherwise, so a public
# feature missing from a hand-written `features` list is simply absent from
# the rendered documentation -- the exact defect 0.3.1 existed to fix,
# recreated where no check was looking.
STALE_DOCS_RS = """\
[package]
name = "fixture-crate"
version = "0.0.0"

[package.metadata.docs.rs]
features = ["std"]

[features]
default = ["std"]
std = []
newthing = []
__private = []
"""

# The mirror image, and the reason the check cannot simply demand
# `all-features = true`: pakery-core deliberately excludes `__ctgrind`, which
# pulls crabgrind and emits Valgrind client requests. A private feature left
# out of the docs.rs set is correct, and must stay green.
DELIBERATE_PRIVATE_EXCLUSION = """\
[package]
name = "fixture-crate"
version = "0.0.0"

[package.metadata.docs.rs]
features = ["std", "os_rng"]

[features]
default = ["std"]
std = []
os_rng = []
__ctgrind = []
"""


def case_stale_docs_rs(repo: Path) -> None:
    _fixture_crate(repo, STALE_DOCS_RS)


def _fixture_crate_with_lib(repo: Path, body: str, lib: str) -> None:
    _fixture_crate(repo, body)
    src = repo / "fixture-crate" / "src"
    src.mkdir()
    (src / "lib.rs").write_text(lib)


# `#![cfg_attr(docsrs, ...)]` and `rustdoc-args = ["--cfg", "docsrs"]` are two
# halves of one switch, kept in two files with nothing linking them. Delete
# the manifest half and the attribute goes inert: docs.rs builds green and
# renders a page with every feature badge gone. pakery-crypto alone renders
# 101 of them, and a published page can never be amended.
CFG_ATTR_WITHOUT_RUSTDOC_ARGS = """\
[package]
name = "fixture-crate"
version = "0.0.0"

[package.metadata.docs.rs]
all-features = true

[features]
default = ["std"]
std = []
"""

CFG_ATTR_LIB = """\
#![cfg_attr(docsrs, feature(doc_cfg))]

pub fn nothing() {}
"""

# The mirror image, and the reason the check cannot simply demand the
# attribute everywhere: a crate that never opted into doc_cfg is correct as
# it stands and must stay green.
NO_DOCSRS_OPT_IN = """\
[package]
name = "fixture-crate"
version = "0.0.0"

[package.metadata.docs.rs]
all-features = true

[features]
default = ["std"]
std = []
"""

PLAIN_LIB = """\
pub fn nothing() {}
"""


def case_cfg_attr_without_rustdoc_args(repo: Path) -> None:
    _fixture_crate_with_lib(repo, CFG_ATTR_WITHOUT_RUSTDOC_ARGS, CFG_ATTR_LIB)


def case_no_docsrs_opt_in(repo: Path) -> None:
    _fixture_crate_with_lib(repo, NO_DOCSRS_OPT_IN, PLAIN_LIB)


def case_private_exclusion(repo: Path) -> None:
    _fixture_crate(repo, DELIBERATE_PRIVATE_EXCLUSION)


# check_features was verified in 60b2976 against four historical regression
# shapes, so these are guards rather than reproductions: one per direction of
# the check, including the `(default)` annotation, which is the easiest of the
# three to break without noticing.
FEATURES_MANIFEST = """\
[package]
name = "fixture-crate"
version = "0.0.0"

[package.metadata.docs.rs]
all-features = true

[features]
default = ["std"]
std = []
os_rng = []
"""

FEATURES_README = """\
# fixture-crate

## Features

| Feature | Description |
|---|---|
| `std` (default) | standard library support |
| `os_rng` | operating-system RNG |
"""


# The root README is checked separately, for features common to every protocol
# crate.
ROOT_README = """\
# Fixture workspace

## Features

| Feature | Description |
|---|---|
| `std` (default) | standard library support |
"""


def _features_fixture(repo: Path, manifest: str, readme: str) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    (repo / "README.md").write_text(ROOT_README)
    crate = repo / "fixture-crate"
    crate.mkdir()
    (crate / "Cargo.toml").write_text(manifest)
    (crate / "README.md").write_text(readme)


def case_feature_undeclared(repo: Path) -> None:
    _features_fixture(
        repo,
        FEATURES_MANIFEST,
        FEATURES_README + "| `phantom` | documented, never declared |\n",
    )


def case_feature_undocumented(repo: Path) -> None:
    _features_fixture(
        repo,
        FEATURES_MANIFEST + "newthing = []\n",
        FEATURES_README,
    )


def case_root_heading_reworded(repo: Path) -> None:
    _features_fixture(repo, FEATURES_MANIFEST, FEATURES_README)
    readme = ROOT_README.replace("## Features", "## Common features")
    (repo / "README.md").write_text(readme + "| `phantom` | declared nowhere |\n")


def case_default_annotation_wrong(repo: Path) -> None:
    _features_fixture(
        repo,
        FEATURES_MANIFEST,
        FEATURES_README.replace("| `os_rng` |", "| `os_rng` (default) |"),
    )


# The version check read a snippet line by line with patterns that only knew
# `name = "0.1"` and `name = { version = "0.1", ... }`. What it could not read it
# skipped, so each of these stale snippets passed. `0.1` is not what the
# fixture workspace publishes.
UNREAD_SNIPPETS = {
    "comment": """```toml
[dependencies]
pakery-core = "0.1" # shared traits
```""",
    "dependency-table": """```toml
[dependencies.pakery-core]
version = "0.1"
```""",
    "single-quotes": """```toml
[dependencies]
pakery-core = { version = '0.1' }
```""",
    "tilde-fence": """~~~toml
[dependencies]
pakery-core = "0.1"
~~~""",
    "fragment": """```toml
pakery-core = "0.1" # one line to add to Cargo.toml
```""",
    "renamed-dependency": """```toml
[dependencies]
core = { package = "pakery-core", version = "0.1" }
```""",
}

# These the old patterns could read, in any table.
READ_SNIPPETS = {
    "dev-table": """```toml
[dev-dependencies]
pakery-core = "0.1"
```""",
    "target-table": """```toml
[target.'cfg(unix)'.dependencies]
pakery-core = "0.1"
```""",
    "workspace-table": """```toml
[workspace.dependencies]
pakery-core = { version = "0.1", default-features = false }
```""",
    "patch-table": """```toml
[patch.crates-io]
pakery-core = { version = "0.1", path = "../pakery/pakery-core" }
```""",
}


def case_snippet(body: str):
    def build(repo: Path) -> None:
        (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
        (repo / "README.md").write_text(f"# Fixture\n\n{body}\n")

    return build


NO_VERSION = """```toml
[dependencies]
pakery-core = { git = "https://example.invalid/pakery" }
```"""

# Accepted because only the minor was compared.
AHEAD_OF_THE_WORKSPACE = """```toml
[dependencies]
pakery-core = "0.3.2"
```"""

NOT_TOML = """```toml
[dependencies
pakery-core = "0.3"
```"""

GOOD_SNIPPET = """```toml
[dependencies]
pakery-core = "0.3.1" # shared traits
pakery-crypto = { version = "0.3", features = ["p256"] }

[patch.crates-io]
pakery-core = { path = "../pakery/pakery-core" }
```"""


def case_snippet_elsewhere(repo: Path) -> None:
    (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
    (repo / "docs").mkdir()
    (repo / "docs" / "GUIDE.md").write_text(READ_SNIPPETS["dev-table"])


def case_snippet_in_build_output(repo: Path) -> None:
    case_snippet_elsewhere(repo)
    (repo / "target").mkdir()
    shutil.move(repo / "docs", repo / "target" / "docs")


def case_msrv_prose(sentence: str):
    def build(repo: Path) -> None:
        (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
        (repo / "README.md").write_text(f"# Fixture\n\n{sentence}\n")

    return build


def case_crates_out_of_step(repo: Path) -> None:
    (repo / "Cargo.toml").write_text(
        ROOT_MANIFEST
        + """
[workspace.dependencies]
pakery-core = { version = "0.3.0", path = "pakery-core" }
"""
    )


def case_msrv_job(toolchain: str):
    def build(repo: Path) -> None:
        (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
        workflows = repo / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text(
            f"""jobs:
  other:
    steps:
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: "1.85"

  msrv:
    name: MSRV
    steps:
      - uses: dtolnay/rust-toolchain@master
        with:
          {toolchain}
"""
        )

    return build


# A dependency line with a comment after it was not redirected to the
# checkout, so the example was built against the crate on crates.io. The
# function it calls exists only in the fixture's own copy.
def case_example_from_checkout(dependency: str, crate: str):
    def build(repo: Path) -> None:
        (repo / "Cargo.toml").write_text(ROOT_MANIFEST)
        src = repo / "pakery-core" / "src"
        src.mkdir(parents=True)
        (repo / "pakery-core" / "Cargo.toml").write_text(
            '[package]\nname = "pakery-core"\nversion = "0.3.1"\nedition = "2021"\n\n[workspace]\n'
        )
        (src / "lib.rs").write_text("pub fn only_in_this_checkout() {}\n")
        (repo / "README.md").write_text(
            f"""# Fixture

```toml
[dependencies]
{dependency}
```

```rust
{crate}::only_in_this_checkout();
```
"""
        )

    return build


def run_main(only: str):
    """The command as CI runs it: a finding has to reach the exit status."""

    def run(mod, repo: Path, target: Path) -> None:
        mod.CRATES = mod.PROTOCOL_CRATES = ["fixture-crate"]
        argv = ["check-docs.py", "--only", only, "--target-dir", str(target)]
        argv, sys.argv = sys.argv, argv
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                status = mod.main()
        finally:
            sys.argv = argv
        if status != bool(mod.findings):
            mod.findings[:] = [f"exit status {status} with {len(mod.findings)} finding(s)"]

    return run


def run_unknown_check(mod, repo: Path, target: Path) -> None:
    argv, sys.argv = sys.argv, ["check-docs.py", "--only", "version"]
    try:
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            mod.main()
    except SystemExit as stop:
        if stop.code:
            mod.findings.append("unknown check refused")
    finally:
        sys.argv = argv


def run_features(mod, repo: Path, target: Path) -> None:
    mod.CRATES = ["fixture-crate"]
    mod.PROTOCOL_CRATES = ["fixture-crate"]
    mod.check_features()


def run_examples(mod, repo: Path, target: Path) -> None:
    mod.check_examples(target, False)


def run_versions(mod, repo: Path, target: Path) -> None:
    mod.check_versions()


def below_target(run):
    """The same on a checkout that itself lies in a folder called `target`."""

    def moved(mod, repo: Path, target: Path) -> None:
        checkout = repo / "target" / "checkout"
        content = list(repo.iterdir())
        checkout.mkdir(parents=True)
        for entry in content:
            shutil.move(entry, checkout / entry.name)
        mod.REPO = checkout
        run(mod, checkout, target)

    return moved


def run_docsrs(mod, repo: Path, target: Path) -> None:
    # Absent in versions that predate the check: that is the "not detected"
    # state for this case, not an error in the harness.
    fn = getattr(mod, "check_docs_rs_features", None)
    if fn is None:
        return
    mod.CRATES = ["fixture-crate"]
    fn()


def run_docsrs_cfg(mod, repo: Path, target: Path) -> None:
    # Absent in versions that predate the check: that is the "not detected"
    # state for this case, not an error in the harness.
    fn = getattr(mod, "check_docs_rs_cfg", None)
    if fn is None:
        return
    mod.CRATES = ["fixture-crate"]
    fn()


# (name, why it matters, fixture, check to run, what one of the findings has to
# say or None if there must be none, what the case proves)
CASES = [
    (
        "fence-parity-examples",
        "a space-separated info string (```rust ignore) hides every later "
        "block, so a plainly broken example is never compiled",
        case_fence_parity_examples,
        run_examples,
        "does not build/run",
        "fix",
    ),
    (
        "fence-parity-versions",
        "the same inverted parity hides a ```toml install snippet pinned to "
        "a version the workspace no longer publishes",
        case_fence_parity_versions,
        run_versions,
        "does not accept the current workspace version",
        "fix",
    ),
    (
        "example-with-own-main",
        "an example that spells its own fn main() is compiled but never run, "
        "so a false assertion in it cannot fail",
        case_own_main,
        run_examples,
        "does not build/run",
        "fix",
    ),
    (
        "stale-docs-rs-features",
        "a public feature missing from the hand-written docs.rs feature list "
        "is silently absent from the rendered documentation",
        case_stale_docs_rs,
        run_docsrs,
        "newthing",
        "fix",
    ),
    (
        "private-feature-excluded-on-purpose",
        "a __-prefixed private feature left out of the docs.rs list is "
        "correct and must NOT be reported",
        case_private_exclusion,
        run_docsrs,
        None,
        "guard",
    ),
    (
        "docsrs-cfg-attr-without-rustdoc-args",
        "a crate whose lib.rs opts into doc_cfg while its manifest never "
        "passes --cfg docsrs renders on docs.rs with every badge missing",
        case_cfg_attr_without_rustdoc_args,
        run_docsrs_cfg,
        "does not pass `--cfg docsrs`",
        "fix",
    ),
    (
        "docsrs-no-opt-in-at-all",
        "a crate that never opted into doc_cfg is correct and must NOT be "
        "reported",
        case_no_docsrs_opt_in,
        run_docsrs_cfg,
        None,
        "guard",
    ),
    (
        "feature-documented-but-not-declared",
        "a README feature table naming a feature the manifest never declares",
        case_feature_undeclared,
        run_features,
        "documents Cargo feature `phantom`",
        "guard",
    ),
    (
        "feature-declared-but-not-documented",
        "a manifest feature the README feature table never mentions",
        case_feature_undocumented,
        run_features,
        "does not document Cargo feature `newthing`",
        "guard",
    ),
    (
        "root-features-heading-reworded",
        "without a heading that the checker knows, the root README's table is "
        "not read, and a feature in it that no crate has goes unnoticed",
        case_root_heading_reworded,
        run_features,
        "has no table of common features",
        "fix",
    ),
    (
        "default-annotation-wrong",
        "a README marking a feature (default) that `default = [...]` omits",
        case_default_annotation_wrong,
        run_features,
        "marks `os_rng` as (default)",
        "guard",
    ),
    *(
        (
            f"stale-version-in-{name}",
            "a stale install snippet passes because the checker cannot read it",
            case_snippet(body),
            run_versions,
            "does not accept the current workspace version",
            "fix",
        )
        for name, body in UNREAD_SNIPPETS.items()
    ),
    *(
        (
            f"stale-version-in-{name}",
            "a stale requirement is reported in any table of a snippet",
            case_snippet(body),
            run_versions,
            "does not accept the current workspace version",
            "guard",
        )
        for name, body in READ_SNIPPETS.items()
    ),
    (
        "open-ended-requirement",
        "a requirement that also accepts later, incompatible releases",
        case_snippet('```toml\n[dependencies]\npakery-core = ">=0.3"\n```'),
        run_versions,
        "is not a plain version",
        "fix",
    ),
    (
        "stale-version-outside-a-readme",
        "every Markdown file is read, not only the READMEs",
        case_snippet_elsewhere,
        run_versions,
        "docs/GUIDE.md",
        "guard",
    ),
    (
        "stale-version-in-a-checkout-below-target",
        "a folder above the checkout that is called `target` hides every file",
        case_snippet_elsewhere,
        below_target(run_versions),
        "docs/GUIDE.md",
        "fix",
    ),
    (
        "broken-example-in-a-checkout-below-target",
        "the same for the examples",
        case_own_main,
        below_target(run_examples),
        "does not build/run",
        "fix",
    ),
    (
        "stale-version-in-build-output",
        "Markdown in the workspace's own `target` must NOT be reported",
        case_snippet_in_build_output,
        run_versions,
        None,
        "guard",
    ),
    *(
        (
            f"stale-msrv-{name}",
            "prose that states an MSRV the manifests do not declare",
            case_msrv_prose(sentence),
            run_versions,
            "manifests declare rust-version = 1.85",
            "guard",
        )
        for name, sentence in (
            ("in-a-readme", "The minimum supported Rust version is **1.80**."),
            ("for-contributors", "2. Install Rust 1.80+ via rustup"),
        )
    ),
    *(
        (
            f"command-fails-on-{label}",
            "the command makes this check and exits with an error if it finds "
            "something",
            build,
            run_main(only),
            finding,
            "guard",
        )
        for label, only, build, finding in (
            ("a-feature", "features", case_feature_undeclared, "phantom"),
            ("a-version", "versions", case_snippet(READ_SNIPPETS["dev-table"]), "does not accept"),
            ("docsrs-features", "docsrs", case_stale_docs_rs, "newthing"),
            ("docsrs-cfg", "docsrs", case_cfg_attr_without_rustdoc_args, "does not pass `--cfg docsrs`"),
            ("an-example", "examples", case_own_main, "does not build/run"),
        )
    ),
    (
        "command-passes-without-findings",
        "the command exits with success if there is nothing to report",
        case_no_docsrs_opt_in,
        run_main("docsrs"),
        None,
        "guard",
    ),
    (
        "requirement-ahead-of-the-workspace",
        "a snippet that requires a patch release newer than the workspace",
        case_snippet(AHEAD_OF_THE_WORKSPACE),
        run_versions,
        "does not accept the current workspace version",
        "fix",
    ),
    (
        "dependency-without-a-version",
        "a snippet that names a pakery crate without the version to use",
        case_snippet(NO_VERSION),
        run_versions,
        "gives `pakery-core` no version",
        "fix",
    ),
    (
        "snippet-is-not-toml",
        "a snippet that cargo could not read either",
        case_snippet(NOT_TOML),
        run_versions,
        "does not parse",
        "fix",
    ),
    (
        "current-versions",
        "requirements the workspace satisfies must NOT be reported",
        case_snippet(GOOD_SNIPPET),
        run_versions,
        None,
        "guard",
    ),
    (
        "workspace-crates-out-of-step",
        "a release whose crates still accept the previous one of each other",
        case_crates_out_of_step,
        run_versions,
        "the workspace version is 0.3.1",
        "fix",
    ),
    (
        "msrv-job-on-another-toolchain",
        "the MSRV job checks a toolchain that is not the declared rust-version",
        case_msrv_job('toolchain: "1.86"'),
        run_versions,
        "the msrv job runs on 1.86",
        "fix",
    ),
    (
        "msrv-job-without-a-toolchain",
        "an MSRV job whose toolchain the checker cannot find is not a pass",
        case_msrv_job("components: clippy"),
        run_versions,
        "the msrv job runs on no toolchain",
        "fix",
    ),
    (
        "msrv-job-on-the-declared-toolchain",
        "an MSRV job on the declared rust-version must NOT be reported",
        case_msrv_job('toolchain: "1.85"'),
        run_versions,
        None,
        "guard",
    ),
    *(
        (
            f"example-built-from-the-checkout-{name}",
            "a comment after the dependency, or another name for it, must NOT "
            "send the example to the published crate instead of this checkout",
            case_example_from_checkout(dependency, crate),
            run_examples,
            None,
            "fix",
        )
        for name, dependency, crate in (
            ("comment", 'pakery-core = "0.3" # shared traits', "pakery_core"),
            ("renamed", 'traits = { package = "pakery-core", version = "0.3" }', "traits"),
        )
    ),
    (
        "unknown-check-name",
        "a misspelt --only checks nothing and reports success",
        case_crates_out_of_step,
        run_unknown_check,
        "unknown check refused",
        "fix",
    ),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--script",
        default=str(DEFAULT_SCRIPT),
        help="checker to exercise; point at an older copy to reproduce the A/B",
    )
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--only", default="", help="run just this case by name")
    args = ap.parse_args()

    script = Path(args.script).resolve()
    print(f"exercising {script}\n")

    base = Path(tempfile.mkdtemp(prefix="check-docs-selftest-"))
    failures = []
    try:
        for name, why, build, run, want, proves in CASES:
            if args.only and args.only != name:
                continue
            repo = base / name
            repo.mkdir()
            build(repo)

            mod = load(script)
            mod.REPO = repo
            mod.findings.clear()
            run(mod, repo, base / "target")
            got = list(mod.findings)

            if any(want in f for f in got) if want else not got:
                verdict = "ok" if want else "ok (correctly silent)"
                print(f"  [{verdict}] {name} ({proves})")
            elif want:
                print(f"  [NOT DETECTED] {name} ({proves})\n      {why}")
                failures.append((name, proves))
            else:
                print(f"  [FALSE POSITIVE] {name} ({proves})\n      {why}")
                failures.append((name, proves))
            if args.verbose and got:
                for f in got:
                    print(f"        finding: {f.splitlines()[0]}")
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print()
    if failures:
        names = [f"{name} ({proves})" for name, proves in failures]
        print(f"{len(failures)} case(s) not handled as expected: {names}")
        if any(proves == "guard" for _, proves in failures):
            print(
                "At least one is a `guard` case, which pins behaviour that "
                "has always been correct. A guard must be red against every "
                "version of the checker, including older copies passed with "
                "--script, so this is a real regression whichever script was "
                "exercised."
            )
        else:
            print(
                "All of these are `fix` cases. Against the current checker "
                "that is a real regression; against an older copy passed "
                "with --script it is the expected result, and is exactly "
                "what makes the fix meaningful."
            )
        return 1
    print(f"all {len(CASES) if not args.only else 1} break-test case(s) behaved as expected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
