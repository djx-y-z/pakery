#!/usr/bin/env python3
"""Check that what deny.toml takes out of the crate graph stays test-only.

`[graph] exclude` in deny.toml removes exact versions from every cargo-deny
check: advisories, licences, sources and duplicate versions. They are there
because only `pakery-tests` (publish = false) pulls them in. Should a published
crate ever pull one in, cargo-deny would not see it, and neither would
cargo-audit: audit.yml ignores the advisories behind the exclusions, and it can
ignore one only for every version at once. So nothing would report a crate with
a known advisory in what users build.

For every entry this asserts that

  - it names one exact version (`name@1.2.3`). cargo-deny also takes a bare name
    or a range, either of which could cover the versions we publish against;
  - that version is in the graph. An entry that matches nothing is left over,
    and would take effect again unnoticed if the version came back;
  - no published workspace member reaches it, with every feature on, for any
    target, through any kind of dependency. Development dependencies count,
    although they do not reach users: cargo-deny's duplicate-version check
    covers them too.

ci/test-check-graph-exclude.py proves that each of these can fail.

Usage:  python3 ci/check-graph-exclude.py
Exit code 0 = all checks pass, 1 = at least one finding.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXACT_RE = re.compile(r"[A-Za-z0-9_-]+@\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")


def cargo_metadata() -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--all-features", "--locked"],
        cwd=REPO,
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    return json.loads(out)


def check(deny: dict, metadata: dict) -> list[str]:
    """Every finding, as text. An empty list means the exclusions are sound."""
    exclude = deny.get("graph", {}).get("exclude")
    if not isinstance(exclude, list):
        # An empty list says that nothing is excluded. A missing one may as well
        # mean that the key moved and this script reads the wrong place.
        return ["deny.toml has no `[graph] exclude` list; if nothing is excluded, keep it empty"]

    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    label = {i: f"{p['name']}@{p['version']}" for i, p in packages.items()}

    # `publish` is null when unrestricted and `[]` for `publish = false`.
    published = [i for i in metadata["workspace_members"] if packages[i]["publish"] != []]
    if not published:
        return ["the workspace has no published member, so nothing was checked"]

    # How each crate a published member reaches is reached, for the message.
    path: dict[str, list[str]] = {i: [label[i]] for i in published}
    todo = list(published)
    while todo:
        parent = todo.pop()
        for dep in nodes[parent]["deps"]:
            if dep["pkg"] not in path:
                path[dep["pkg"]] = path[parent] + [label[dep["pkg"]]]
                todo.append(dep["pkg"])

    findings = []
    for entry in exclude:
        if not isinstance(entry, str) or not EXACT_RE.fullmatch(entry):
            findings.append(f"`{entry}` is not one exact version (`name@1.2.3`)")
            continue
        ids = [i for i in nodes if label[i] == entry]
        if not ids:
            findings.append(f"`{entry}` is not in the graph; remove it from `[graph] exclude`")
        for i in ids:
            if i in path:
                findings.append(
                    f"`{entry}` is excluded from every check, but a published crate "
                    f"pulls it in: {' -> '.join(path[i])}"
                )
    return findings


def main() -> int:
    with (REPO / "deny.toml").open("rb") as fh:
        deny = tomllib.load(fh)
    findings = check(deny, cargo_metadata())
    for finding in findings:
        print(f"deny.toml: {finding}", file=sys.stderr)
    if findings:
        return 1
    entries = ", ".join(deny["graph"]["exclude"]) or "nothing"
    print(f"graph exclude check: {entries} excluded, and no published crate reaches it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
