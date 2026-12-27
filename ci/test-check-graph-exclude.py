#!/usr/bin/env python3
"""Break-tests for ci/check-graph-exclude.py: prove each check can fail.

Every case builds a small `cargo metadata` document and a deny.toml by hand and
names the finding it must produce, so a case cannot pass because some other
check happened to fire. Nothing here runs cargo or reads the real workspace.

Usage:  python3 ci/test-check-graph-exclude.py [--script <path to checker>]
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import sys
import tempfile
from pathlib import Path

# Importing the checker must not leave a ci/__pycache__ behind.
sys.dont_write_bytecode = True

DEFAULT_SCRIPT = Path(__file__).resolve().parent / "check-graph-exclude.py"

OLD = "old-curve@0.13.8"


def load(script: Path):
    spec = importlib.util.spec_from_file_location("check_graph_exclude_under_test", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def metadata(edges: dict[str, list[str]], unpublished: tuple[str, ...] = ("tests@1.0.0",)) -> dict:
    """A `cargo metadata` document. Members of the workspace are `*@1.0.0`."""
    names = sorted(set(edges) | {dep for deps in edges.values() for dep in deps})
    return {
        "packages": [
            {
                "id": f"id:{n}",
                "name": n.split("@")[0],
                "version": n.split("@")[1],
                "publish": [] if n in unpublished else None,
            }
            for n in names
        ],
        "workspace_members": [f"id:{n}" for n in names if n.endswith("@1.0.0")],
        "resolve": {
            "nodes": [
                {"id": f"id:{n}", "deps": [{"pkg": f"id:{d}"} for d in edges.get(n, [])]}
                for n in names
            ]
        },
    }


def deny(*exclude) -> dict:
    return {"graph": {"exclude": list(exclude)}}


# Only the unpublished crate reaches the old line; the published ones use the
# new version of the same crate.
SOUND = {
    "core@1.0.0": ["curve@5.1.0"],
    "crypto@1.0.0": ["core@1.0.0", "old-curve@0.14.3"],
    "tests@1.0.0": ["crypto@1.0.0", "peer@4.0.0"],
    "peer@4.0.0": [OLD],
    OLD: ["old-bigint@0.5.5"],
}

# (label, deny.toml, metadata, substring of the finding, or None for no finding)
CASES = [
    ("only an unpublished crate reaches it", deny(OLD), metadata(SOUND), None),
    ("an empty list", deny(), metadata(SOUND), None),
    (
        "a published crate depends on it directly",
        deny(OLD),
        metadata({**SOUND, "core@1.0.0": ["curve@5.1.0", OLD]}),
        f"pulls it in: core@1.0.0 -> {OLD}",
    ),
    (
        "a published crate reaches it through another crate",
        deny(OLD),
        metadata({**SOUND, "crypto@1.0.0": ["helper@2.0.0"], "helper@2.0.0": [OLD]}),
        f"pulls it in: crypto@1.0.0 -> helper@2.0.0 -> {OLD}",
    ),
    (
        "the second entry is the one that is reached",
        deny(OLD, "curve@5.1.0"),
        metadata(SOUND),
        "`curve@5.1.0` is excluded from every check",
    ),
    (
        "the crate that reaches it is published after all",
        deny(OLD),
        metadata(SOUND, unpublished=()),
        f"pulls it in: tests@1.0.0 -> peer@4.0.0 -> {OLD}",
    ),
    ("a bare crate name", deny("old-curve"), metadata(SOUND), "`old-curve` is not one exact version"),
    ("a version range", deny("old-curve@0.13"), metadata(SOUND), "is not one exact version"),
    ("an operator", deny("old-curve@=0.13.8"), metadata(SOUND), "is not one exact version"),
    ("a table entry", deny({"crate": OLD}), metadata(SOUND), "is not one exact version"),
    ("a version that left the graph", deny("old-curve@0.13.7"), metadata(SOUND), "is not in the graph"),
    ("no exclude list", {"graph": {}}, metadata(SOUND), "no `[graph] exclude` list"),
    ("no graph table", {}, metadata(SOUND), "no `[graph] exclude` list"),
    (
        "no published member",
        deny(OLD),
        metadata({"tests@1.0.0": [OLD]}),
        "no published member",
    ),
]


def run_main(mod, deny_text: str, document: dict) -> int:
    """`main()` on a deny.toml on disk and the given metadata."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "deny.toml").write_text(deny_text)
        mod.REPO = Path(tmp)
        mod.cargo_metadata = lambda: document
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return mod.main()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--script", type=Path, default=DEFAULT_SCRIPT)
    mod = load(parser.parse_args().script)

    failures = 0

    def report(label: str, ok: bool, detail: str) -> None:
        nonlocal failures
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}{'' if ok else ': ' + detail}")

    for label, config, document, want in CASES:
        got = mod.check(config, document)
        if want is None:
            report(label, got == [], f"expected no finding, got {got}")
        else:
            report(label, len(got) == 1 and want in got[0], f"expected one finding with {want!r}, got {got}")

    text = f'[graph]\nexclude = ["{OLD}"]\n'
    report("main() exits 0 when sound", run_main(mod, text, metadata(SOUND)) == 0, "it did not")
    broken = metadata({**SOUND, "core@1.0.0": [OLD]})
    report("main() exits 1 on a finding", run_main(mod, text, broken) == 1, "it did not")

    print(f"{len(CASES) + 2 - failures} of {len(CASES) + 2} cases pass")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
