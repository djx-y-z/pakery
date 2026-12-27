---
name: bump-version
description: Raise the version that all pakery crates share, for a release - manifests, lockfiles, README snippets and the changelog. Use when asked to bump the version or to prepare a release.
argument-hint: <new version>
---

Raise the workspace version of all pakery crates to: $ARGUMENTS

`CONTRIBUTING.md`, "How to bump the version", has the steps and the reasons.
This is how to carry them out.

1. Read the current version from `[workspace.package]` in the root
   `Cargo.toml`. The new one has to be `major.minor.patch` and greater than the
   current one; `ci/check-docs.py` cannot read a pre-release. If it is not, say
   so and stop.

2. In the root `Cargo.toml`, set `[workspace.package] version` and the `version`
   of all six `pakery-*` entries in `[workspace.dependencies]`.

3. Refresh the three lockfiles; `fuzz/` and `dudect/` are workspaces of their
   own:

   ```bash
   for dir in . fuzz dudect; do
     cargo metadata --format-version 1 --manifest-path "$dir/Cargo.toml" > /dev/null
   done
   ```

4. For a minor or a major bump, change the `pakery-* = "<major>.<minor>"`
   install snippets in every README. A patch bump needs no edit: `"0.6"` accepts
   `0.6.1`. Check with `python3 ci/check-docs.py --only versions`.

5. In `CHANGELOG.md`, add `## [<version>] - <today's date, YYYY-MM-DD>` above the
   newest entry. `ci/release-notes.py` makes the GitHub release from it, and a
   release without it is refused. Take the content from the commits since the
   last tag; follow "Writing about where a change came from" in
   `CONTRIBUTING.md`.

6. Run `cargo check --workspace --all-features` and `python3 ci/check-docs.py`.

7. Report the old and the new version and the files you changed. Do not commit,
   tag or push: the maintainer signs the commit and the tag. Remind them that the
   mutation tests, the long fuzz run and dudect do not run on a push and have to
   be started by hand before the tag.
