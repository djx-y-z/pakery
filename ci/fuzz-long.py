#!/usr/bin/env python3
"""Fuzz one target for the scheduled run, and keep what it finds private.

A failing input can be a vulnerability. SECURITY.md asks for those in private,
but everybody can read the log and the artifacts of a run on GitHub. So nothing
that the fuzzer prints reaches this script's own output: it goes to a file. If
the run finds nothing, the last line of its statistics is printed. If it finds
something, that file and the failing inputs are encrypted to the key in
fuzz/findings-key.pub, and the result is all that <out> holds.

A run is clean only if every sign says so. The exit codes alone do not: `cargo
fuzz cmin` ends with 0 after an input that crashed, and so does a run with
`-fork` on macOS. So it also counts as a failure if the fuzzer kept an input, or
if its statistics are missing or name a failure.

The caller builds the target first, so that the log shows a build that fails.

ci/test-fuzz-long.py proves that each of these works. fuzz/README.md says how to
read a finding.

Usage:  python3 ci/fuzz-long.py <target> <out> [--seconds N] [--triple T]
Exit code 0 = the target was fuzzed and nothing was found, 1 = anything else.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KEY = REPO / "fuzz" / "findings-key.pub"
STATS_RE = re.compile(r"^#\d+: cov: .* oom/timeout/crash: (\d+/\d+/\d+) time: \d+s.*$", re.M)


def has_files(folder: Path) -> bool:
    return folder.is_dir() and any(folder.iterdir())


def encrypt(source: Path, sealed: Path) -> bool:
    try:
        return subprocess.run(["age", "-R", KEY, "-o", sealed, source]).returncode == 0
    except FileNotFoundError:
        return False


def fuzz(target: str, triple: str, seconds: int, log: Path) -> bool:
    """Fuzz, then minimize the corpus. False as soon as a command fails."""
    corpus = f"fuzz/corpus/{target}"
    (REPO / corpus).mkdir(parents=True, exist_ok=True)
    # `-s none`: SECURITY_TESTING.md says why no sanitizer is used. The three
    # `-ignore_…=0` end the run at its first failure, for which cargo-fuzz has
    # no flag of its own.
    run = ["cargo", "fuzz", "run", "--target", triple, target, corpus, f"fuzz/seeds/{target}"]
    run += ["-s", "none", "--", f"-fork={os.cpu_count()}", f"-max_total_time={seconds}"]
    run += ["-ignore_crashes=0", "-ignore_ooms=0", "-ignore_timeouts=0"]
    cmin = ["cargo", "fuzz", "cmin", "--target", triple, target, "-s", "none"]
    with log.open("wb") as out:
        return all(
            subprocess.run(command, cwd=REPO, stdout=out, stderr=out).returncode == 0
            for command in (run, cmin)
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Fuzz one target; encrypt what it finds.")
    parser.add_argument("target")
    parser.add_argument("out", type=Path)
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--triple", default="x86_64-unknown-linux-gnu")
    args = parser.parse_args()

    inputs = REPO / "fuzz" / "artifacts" / args.target
    for folder in (inputs, args.out):
        if has_files(folder):
            sys.exit(f"{folder} holds files of an earlier run: move them away first")

    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp, "log")
        log.touch()
        # A key that does not work has to show before the run, not after it.
        if not encrypt(log, Path(tmp, "probe")):
            sys.exit(f"age is not installed, or does not encrypt to {KEY}")

        print(f"Fuzzing {args.target} for {args.seconds} s. Its output is not shown here:")
        print("fuzz/README.md says why, and how to read what a run finds.", flush=True)
        clean = fuzz(args.target, args.triple, args.seconds, log)
        stats = list(STATS_RE.finditer(log.read_text(errors="replace")))
        if clean and stats and stats[-1][1] == "0/0/0" and not has_files(inputs):
            print(stats[-1][0])
            return 0

        plain = Path(tmp, "finding.tar.gz")
        with tarfile.open(plain, "w:gz") as tar:
            tar.add(log, f"{args.target}/log")
            if inputs.is_dir():
                tar.add(inputs, f"{args.target}/inputs")
        args.out.mkdir(parents=True, exist_ok=True)
        sealed = args.out / f"{args.target}.tar.gz.age"
        if encrypt(plain, sealed):
            print("The run did not end clean. What it left is encrypted.")
        else:
            sealed.unlink(missing_ok=True)
            print("The run did not end clean, and what it left could not be encrypted.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
