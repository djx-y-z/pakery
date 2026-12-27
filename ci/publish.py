#!/usr/bin/env python3
"""Publish the crates of a release to crates.io, in dependency order.

publish.yml runs this in the job that holds the registry token. Nothing is
built here (`--no-verify`): a build runs the build scripts and proc macros of
every dependency, and they would find the token in their environment. The
workflow's `package` job has built every package before this starts.

A published version cannot be replaced. If a release stopped halfway and runs
again, the crates that are on crates.io already are skipped, but only if they
were packaged from the commit being released. Otherwise one version would mix
two commits, so this fails instead.

ci/test-release.py exercises all of this with a stand-in for cargo.

Usage:  python3 ci/publish.py
Exit code 0 = all crates are published from this commit, 1 = one is not, and
nothing after it was tried.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# crates.io wants every dependency to exist first, optional ones included, and
# pakery-crypto has the four protocol crates as optional dependencies.
CRATES = [
    "pakery-core",
    "pakery-cpace",
    "pakery-opaque",
    "pakery-spake2",
    "pakery-spake2plus",
    "pakery-crypto",
]

# Between two crates, on top of cargo's own wait for the index.
PAUSE = 30


def published_commit(name: str, version: str) -> str:
    """The commit that the package on crates.io was made from."""
    request = urllib.request.Request(
        f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
        headers={"User-Agent": "pakery release workflow"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        package = io.BytesIO(response.read())
    with tarfile.open(fileobj=package, mode="r:gz") as tar:
        git = json.load(tar.extractfile(f"{name}-{version}/.cargo_vcs_info.json"))["git"]
    # Cargo says so if it packed files that differ from the commit.
    if git.get("dirty"):
        raise ValueError(f"it was packed with changes on top of {git['sha1']}")
    return git["sha1"]


def publish(name: str, version: str, commit: str) -> str | None:
    """Publish one crate. Returns what went wrong, if anything did."""
    run = subprocess.run(
        ["cargo", "publish", "--locked", "--no-verify", "-p", name],
        cwd=REPO,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    print(run.stdout, flush=True)
    if run.returncode == 0:
        return None
    if not re.search(r"already (uploaded|exists)", run.stdout):
        return f"cargo publish failed for {name}"
    try:
        there = published_commit(name, version)
    except (OSError, KeyError, ValueError, tarfile.TarError) as err:
        return f"{name} {version} is on crates.io, but its commit cannot be read: {err!r}"
    if there != commit:
        return f"{name} {version} is on crates.io from commit {there}, not {commit}"
    print(f"{name} {version} was already published from this commit", flush=True)
    return None


def main() -> int:
    with (REPO / "Cargo.toml").open("rb") as fh:
        version = tomllib.load(fh)["workspace"]["package"]["version"]
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO, check=True, capture_output=True, text=True
    ).stdout.strip()

    for i, name in enumerate(CRATES):
        if i:
            time.sleep(PAUSE)
        print(f"Publishing {name} {version} from {commit}", flush=True)
        problem = publish(name, version, commit)
        if problem:
            print(f"::error::{problem}. Not tried: {', '.join(CRATES[i + 1:]) or 'none'}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
