#!/usr/bin/env python3
"""Break-tests for the release scripts, ci/publish.py and ci/release-notes.py.

Both run for real only when a tag is pushed, and what they get wrong then
cannot be taken back. Here publish.py works on a throwaway repository, with a
stand-in for `cargo` that records how it was called and answers as told, and
with packages made on the spot in place of crates.io.

Usage:  python3 ci/test-release.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
VERSION = "1.2.3"

# What cargo prints when the version exists, before and after it asks the
# registry.
EXISTS = "error: crate pakery-core@1.2.3 already exists on crates.io index"
UPLOADED = "error: failed to publish: crate version `1.2.3` is already uploaded"

FAKE_CARGO = """#!{python}
import json, os, pathlib, sys
here = pathlib.Path(__file__).parent
with (here / "calls").open("a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
answer = json.loads((here / "answers").read_text()).get(sys.argv[-1])
print(answer or "Published", file=sys.stderr)
sys.exit(101 if answer else 0)
"""


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def package(name: str, commit: str | None, **git: bool) -> bytes:
    """A .crate as cargo makes it; without the commit if there is none."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        file = "Cargo.toml" if commit is None else ".cargo_vcs_info.json"
        data = json.dumps({"git": {"sha1": commit, **git}, "path_in_vcs": name}).encode()
        info = tarfile.TarInfo(f"{name}-{VERSION}/{file}")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def run_publish(tmp: Path, answers: dict[str, str], registry: dict[str, bytes]):
    """Exit code, output and cargo calls of one run of publish.py."""
    mod = load("publish")
    mod.REPO, mod.PAUSE = tmp, 0
    (tmp / "answers").write_text(json.dumps(answers))
    (tmp / "calls").write_text("")

    def urlopen(request, timeout):
        name = request.full_url.rsplit("/", 1)[1].removesuffix(f"-{VERSION}.crate")
        if name not in registry:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", None, None)
        return contextlib.nullcontext(io.BytesIO(registry[name]))

    mod.urllib.request.urlopen, saved = urlopen, mod.urllib.request.urlopen
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            code = mod.main()
    finally:
        mod.urllib.request.urlopen = saved
    return code, out.getvalue(), [json.loads(c) for c in (tmp / "calls").read_text().splitlines()]


def test_publish(failures: list[str]) -> int:
    crates = load("publish").CRATES
    path = os.environ["PATH"]
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name).resolve()
        (tmp / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{VERSION}"\n')
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(tmp)]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "Cargo.toml"], check=True)
        subprocess.run([*git, "-c", "commit.gpgsign=false", "commit", "-qm", "x"], check=True)
        head = subprocess.run(
            [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        cargo = tmp / "cargo"
        cargo.write_text(FAKE_CARGO.format(python=sys.executable))
        cargo.chmod(0o755)

        here = package(crates[1], head)
        # Another commit with the same short name.
        other = package(crates[1], head[:-1] + ("0" if head[-1] != "0" else "1"))
        dirty = package(crates[1], head, dirty=True)
        # (label, cargo's refusals, packages on crates.io, exit code, how many
        # crates are tried, what the output has to say)
        cases = [
            ("a clean release", {}, {}, 0, 6, ""),
            ("a rerun", {crates[1]: EXISTS}, {crates[1]: here}, 0, 6, "already published from this commit"),
            ("a rerun, told by the registry", {crates[1]: UPLOADED}, {crates[1]: here}, 0, 6, "already published"),
            ("a rerun from another commit", {crates[1]: EXISTS}, {crates[1]: other}, 1, 2, f"not {head}"),
            ("a package with uncommitted changes", {crates[1]: EXISTS}, {crates[1]: dirty}, 1, 2, "with changes on top of"),
            ("a package without a commit", {crates[1]: EXISTS}, {crates[1]: package(crates[1], None)}, 1, 2, "cannot be read"),
            ("a package that cannot be fetched", {crates[1]: EXISTS}, {}, 1, 2, "cannot be read"),
            ("a package that is not one", {crates[1]: EXISTS}, {crates[1]: b"<html>"}, 1, 2, "cannot be read"),
            ("any other refusal", {crates[2]: "error: 403 Forbidden"}, {}, 1, 3, "cargo publish failed"),
        ]
        os.environ["PATH"] = f"{tmp}{os.pathsep}{path}"
        try:
            for label, answers, registry, want, tried, says in cases:
                code, out, calls = run_publish(tmp, answers, registry)
                if code != want or says not in out:
                    failures.append(f"publish, {label}: exit {code}, not {want}, saying {out!r}")
                # `--no-verify`, or it would build with the token in reach;
                # `--locked`, and no `--allow-dirty`.
                expected = [["publish", "--locked", "--no-verify", "-p", c] for c in crates[:tried]]
                if calls != expected:
                    failures.append(f"publish, {label}: called cargo with {calls}")
        finally:
            os.environ["PATH"] = path
    return len(cases)


def test_order(failures: list[str]) -> int:
    """The list in publish.py against the real manifests: every crate that is
    published, each after the ones it depends on."""
    crates = load("publish").CRATES
    members = tomllib.loads((REPO / "Cargo.toml").read_text())["workspace"]["members"]
    manifests = {m: tomllib.loads((REPO / m / "Cargo.toml").read_text()) for m in members}
    published = {m for m, t in manifests.items() if t["package"].get("publish", True)}
    if set(crates) != published or len(crates) != len(published):
        failures.append(f"publish.py publishes {crates}, the workspace has {sorted(published)}")
    for i, crate in enumerate(crates):
        for dep in manifests[crate].get("dependencies", {}):
            if dep in published and dep not in crates[:i]:
                failures.append(f"publish.py publishes {crate} before {dep}, which it needs")
    return 1


def test_notes(failures: list[str]) -> int:
    mod = load("release-notes")
    head = "# Changelog\n\n"
    # (label, changelog, exit code)
    cases = [
        ("a section", "## [1.2.3] - 2026-01-01\n\n### Fixed\n\n- A bug.\n\n## [1.2.2]\n\n- Old.\n", 0),
        ("no section", "## [1.2.2]\n\n- Old.\n", 1),
        ("an empty section", "## [1.2.3]\n\n## [1.2.2]\n\n- Old.\n", 1),
        ("a section of headings only", "## [1.2.3]\n\n### Added\n\n### Fixed\n\n## [1.2.2]\n\n- Old.\n", 1),
    ]
    with tempfile.TemporaryDirectory() as name:
        mod.REPO = Path(name)
        (mod.REPO / "Cargo.toml").write_text('[workspace.package]\nrepository = "https://example.invalid/r"\n')
        for label, text, want in cases:
            (mod.REPO / "CHANGELOG.md").write_text(head + text)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = mod.main(["release-notes.py", "v1.2.3"])
            if code != want or bool(out.getvalue()) != (want == 0) or "Old." in out.getvalue():
                failures.append(f"release notes, {label}: exit {code}, not {want}: {out.getvalue()!r}")
    return len(cases)


def main() -> int:
    failures: list[str] = []
    cases = test_publish(failures) + test_order(failures) + test_notes(failures)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        return 1
    print(f"OK: all {cases} cases behave as expected against publish.py and release-notes.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
