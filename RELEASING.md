# Releasing

This repository is versioned with [Semantic Versioning](https://semver.org/)
and its history is recorded in `CHANGELOG.md`
([Keep a Changelog](https://keepachangelog.com/) format). The current
version lives in the `VERSION` file; where a package defines
`__version__`, keep it in sync with `VERSION`.

The latest published release is v0.3.0 (2026-12-19, tag `v0.3.0` on
GitHub); `VERSION` records that released version. The earlier
baseline changelog section (`- baseline (not yet tagged)`) is
history, not a published release.

## Cutting a release (maintainer checklist)

A release is a mechanical step once `Unreleased` is up to date; every
user-visible change should already have added its changelog entry in
the pull request that introduced it.

1. Preflight on `main`: CI green; `CHANGELOG.md` `Unreleased` lists
   every user-visible change since the last tag (honest
   limits included, synthetic/demo data labelled as such);
   the `hunter-shared` pin is the intended one (currently v0.3.0,
   pinned by full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in
   `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`;
   `tests/test_hunter_shared_pin.py` guards it).
2. Choose the version: patch for fixes only, minor for added
   features (the usual case while `Unreleased` has an `Added`
   section), major for a breaking bundle/index/schema change. While
   the version is `0.x`, a breaking change bumps the minor instead.
3. Open one release pull request that only: bumps `VERSION` (and
   `__version__` if present) to the chosen version, moves the
   `Unreleased` entries under `## [X.Y.Z] - YYYY-MM-DD`, and leaves a
   fresh empty `## [Unreleased]` section above it. CI must be green
   (the version tests also check `VERSION` against the changelog).
4. Merge it, then in the GitHub web UI create tag `vX.Y.Z` on the
   merge commit and a GitHub Release from that tag, using the
   `## [X.Y.Z]` changelog section verbatim as the notes. Never move
   or reuse a published tag; a mistake means a new patch release.
5. After publishing, update HunterSuite's pinned known-good suite
   combination (`suite_versions.json`: version, tag and
   `tag_published: true`) to this version and re-run its end-to-end demo
   before announcing the combination as tested. Until that flip, the
   installer honestly falls back to the default branch with a warning.
   Keep the pinned combination embedded in `install.py` (the single-file
   bootstrap installer) in sync with `suite_versions.json` in the same
   change; `tests/test_bootstrap_installer.py` guards it.

## Shared code

The shared contract lives in the `hunter-shared` package
(`feedphantom/hunter-shared`), pinned here at v0.3.0 by full commit SHA
`4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in `requirements.txt`,
`requirements-lock.txt` and `pyproject.toml`.
`tests/test_hunter_shared_pin.py` guards that pin in CI. The local
`hunter_common.py` and `hunter_bridge.py` are thin compatibility shims
re-exporting from `hunter_shared.common` / `hunter_shared.bridge` /
`hunter_shared.ui`; they are not vendored copies, and the old
`shared_code_manifest.json` is retired. Changing shared behaviour means
a change in `hunter-shared` followed by a pin bump here (full SHA plus
the version comment in all three files), not editing a local copy.
`docs/shared-package-proposal.md` is the historical record of how this
was adopted.
