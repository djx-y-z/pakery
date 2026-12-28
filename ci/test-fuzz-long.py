#!/usr/bin/env python3
"""Break-tests for ci/fuzz-long.py: what a run finds must never show.

The script runs for real once a week, and a mistake would publish an input that
breaks a released version. Here it works on a throwaway repository, with a
stand-in for `cargo` that behaves as cargo-fuzz was seen to, and with a key made
on the spot. `age` is the real one: the test also reads the finding back.

Usage:  python3 ci/test-fuzz-long.py
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# What must not show: what the fuzzer prints, and the failing input.
SECRET = "SECRET-FINDING"
EARLIER = "#29079: cov: 431 ft: 623 corp: 14 exec/s: 14539 oom/timeout/crash: 0/0/0 time: 2s job: 1"
STATS = "#687063: cov: 534 ft: 816 corp: 90 exec/s: 14072 oom/timeout/crash: 0/0/0 time: 30s job: 9"

FAKE_CARGO = """#!{python}
import json, pathlib, sys
here = pathlib.Path(__file__).parent
with (here / "calls").open("a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
says, keeps, code = json.loads((here / "answers").read_text())[sys.argv[2]]
print(says)
print(says, file=sys.stderr)
if keeps:
    kept = pathlib.Path("fuzz/artifacts/flow")
    kept.mkdir(parents=True, exist_ok=True)
    (kept / keeps).write_text(says)
sys.exit(code)
"""

# An `age` that encrypts nothing after the first call, the one that tries the
# key, and leaves behind a file that it has not finished.
FAILING_AGE = """#!{python}
import pathlib, sys
used = pathlib.Path(__file__).with_name("used")
pathlib.Path(sys.argv[sys.argv.index("-o") + 1]).write_text("half")
sys.exit(1 if used.exists() else used.touch())
"""

CLEAN = {"run": [f"{SECRET}\n{EARLIER}\n{STATS}\nend", None, 0], "cmin": [SECRET, None, 0]}

FAILED = 0


def check(name: str, ok: bool, detail: object = "") -> None:
    global FAILED
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {detail}"))
    FAILED += not ok


class Case:
    """A repository with the script, a `cargo` that answers as told, and a run."""

    def __init__(self, tmp: Path, name: str, answers: dict, key: str, **tools: str):
        self.root = tmp / name.replace(" ", "-")
        self.out = self.root / "found"
        self.tools = self.root / "tools"
        for folder in ("ci", "fuzz/seeds/flow", "tools"):
            (self.root / folder).mkdir(parents=True)
        shutil.copy(REPO / "ci" / "fuzz-long.py", self.root / "ci")
        (self.root / "fuzz/findings-key.pub").write_text(key)
        (self.tools / "answers").write_text(json.dumps(CLEAN | answers))
        for tool, text in {"cargo": FAKE_CARGO, **tools}.items():
            (self.tools / tool).write_text(text.replace("{python}", sys.executable))
            (self.tools / tool).chmod(0o755)

    def run(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.root / "ci/fuzz-long.py", "flow", self.out, "--seconds", "30"],
            env=os.environ | {"PATH": f"{self.tools}{os.pathsep}{os.environ['PATH']}"},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def calls(self) -> list[list[str]]:
        log = self.tools / "calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def found(self) -> list[str]:
        return sorted(f.name for f in self.out.iterdir()) if self.out.is_dir() else []


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        identity = tmp / "identity"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity], check=True)
        key = "# a comment\n" + identity.with_suffix(".pub").read_text()

        print("a clean run")
        case = Case(tmp, "clean", {}, key)
        run = case.run()
        check("passes", run.returncode == 0, run)
        check("shows its last statistics", STATS in run.stdout, run.stdout)
        shown = [text for text in (SECRET, EARLIER) if text in run.stdout]
        check("shows nothing else of the fuzzer", shown == [], shown)
        check("leaves nothing to upload", case.found() == [], case.found())
        fuzz, cmin = case.calls()
        check("fuzzes, then minimizes", [fuzz[1], cmin[1]] == ["run", "cmin"], (fuzz, cmin))
        check("ends at the first failure", "-ignore_crashes=0" in fuzz, fuzz)
        check("takes the time from the caller", "-max_total_time=30" in fuzz, fuzz)

        good = f"{SECRET}\n{EARLIER}\n{STATS}"
        bad = good.replace(STATS, STATS.replace("0/0/0", "0/0/1"))
        for name, command, answer in [
            ("a crash", "run", [bad, "crash-1", 77]),
            ("a crash with exit code 0", "run", [good, "crash-1", 0]),
            ("a crash while minimizing", "cmin", [SECRET, "crash-2", 0]),
            ("a failure without an input", "run", [good, None, 1]),
            ("a failure while minimizing", "cmin", [SECRET, None, 1]),
            ("a failure only in the statistics", "run", [bad, None, 0]),
            ("no statistics", "run", [SECRET, None, 0]),
        ]:
            print(name)
            inputs = [answer[1]] if answer[1] else []
            case = Case(tmp, name, {command: answer}, key)
            run = case.run()
            check("fails", run.returncode == 1, run)
            check("shows nothing of it", SECRET not in run.stdout, run.stdout)
            check("does not name the input", "crash-" not in run.stdout, run.stdout)
            check("leaves one file", case.found() == ["flow.tar.gz.age"], case.found())
            sealed = case.out / "flow.tar.gz.age"
            check("which is encrypted", sealed.read_bytes().startswith(b"age-encryption.org/v1\n"))
            opened = subprocess.run(["age", "-d", "-i", identity, sealed], stdout=subprocess.PIPE)
            with tarfile.open(fileobj=io.BytesIO(opened.stdout)) as tar:
                files = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}
            want = sorted(["flow/log"] + [f"flow/inputs/{i}" for i in inputs])
            check("and holds the log and the inputs", sorted(files) == want, sorted(files))
            check("with what they said", all(SECRET.encode() in f for f in files.values()), files)

        print("age fails after the run")
        case = Case(tmp, "age fails", {"run": [SECRET, "crash-1", 77]}, key, age=FAILING_AGE)
        run = case.run()
        check("fails", run.returncode == 1, run)
        check("shows nothing of it", SECRET not in run.stdout, run.stdout)
        check("leaves nothing to upload", case.found() == [], case.found())
        check("says so", "could not be encrypted" in run.stdout, run.stdout)

        print("what stops the script before the run")
        case = Case(tmp, "no key", {}, "# only a comment\n")
        run = case.run()
        check("a file without a key", run.returncode == 1 and not case.calls(), run)
        case = Case(tmp, "old inputs", {}, key)
        old = case.root / "fuzz/artifacts/flow/crash-0"
        old.parent.mkdir(parents=True)
        old.touch()
        run = case.run()
        check("inputs of an earlier run", run.returncode == 1 and not case.calls(), run)
        check("which stay where they are", old.exists())
        case = Case(tmp, "old findings", {}, key)
        case.out.mkdir()
        (case.out / "other").touch()
        run = case.run()
        check("findings of an earlier run", run.returncode == 1 and not case.calls(), run)

    print("the key in this repository")
    key = REPO / "fuzz/findings-key.pub"
    lines = [line for line in key.read_text().splitlines() if not line.startswith("#")]
    check("is one key", len(lines) == 1, lines)
    # An SSH key often ends with a comment that names a person and a computer.
    check("has no comment behind it", [len(line.split()) for line in lines] == [2], lines)
    age = subprocess.run(["age", "-R", key], input=b"", stdout=subprocess.PIPE)
    check("is one that age takes", age.returncode == 0)

    print("all pass" if not FAILED else f"{FAILED} failed")
    return bool(FAILED)


if __name__ == "__main__":
    sys.exit(main())
