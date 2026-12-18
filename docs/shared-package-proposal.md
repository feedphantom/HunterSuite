# Shared package proposal: `hunter_common.py` + `hunter_bridge.py`

Status: adopted (Option A) — historical record. Written 2026-12-17
alongside the round of pull requests that unified the vendored copies
(see "Phase 0"). The `feedphantom/hunter-shared` package now exists and
HunterSuite pins it at v0.1.1 by full commit SHA
`62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in `requirements.txt`,
`requirements-lock.txt` and `pyproject.toml` (guarded by
`tests/test_hunter_shared_pin.py`); `hunter_common.py` and
`hunter_bridge.py` are thin compatibility shims over `hunter_shared.*`
and `shared_code_manifest.json` is retired. The rest of this document
is kept as the original proposal and migration plan, so its
present-tense descriptions of vendored copies and the manifest refer
to the state before the migration, not to today.

## Where we are

Every Hunter repository vendors the same two files at its root:

- `hunter_common.py` (~8 KB): the bundle contract (`hunter.bundle/v1`,
  size/finding limits, severities), `safe_web_url`, `load_bundle` /
  `make_bundle`, the `t()` i18n helper and the Streamlit `setup_page`
  sidebar (suite app list and ports).
- `hunter_bridge.py` (~21 KB): the local interchange layer — suite data
  directory (`HUNTER_SUITE_DIR`), the SQLite exchange/search index,
  case handoff queue, prior-mentions lookup — importing
  `load_bundle`, `safe_web_url` and `utc_now` from `hunter_common`.

Streamlit is only imported lazily inside the UI helpers, so the core is
standard-library only and importing either module creates no data and
makes no network requests. `shared_code_manifest.json` pins the SHA-256
of both copies and `tests/test_shared_code_manifest.py` enforces it in
each repository's existing CI. That guard works, but every shared
change is still a seven-repository propagation round, and divergence
creeps in between rounds (it had, twice, before Phase 0).

## Recommendation in one paragraph

Create a small dedicated repository, `feedphantom/hunter-shared`,
holding the two modules as an installable package `hunter-shared`
(import name `hunter_shared`), versioned and tagged with the same
`VERSION` / `CHANGELOG.md` / `RELEASING.md` mechanics as the tools.
Do not publish to PyPI initially: each tool pins the package in its
`requirements.txt` by full commit SHA (with the version in a comment),
so installation stays a single `pip install -r requirements.txt`,
local-first after install, with no new account or publishing surface.
Migrate one tool at a time behind compatibility shims, keeping the
manifest test as the guard until a tool has switched. If the pilot
shows the coupling costs more than the duplication, stop: vendoring
plus a sync script (Option C) remains a respectable end state for two
files totalling ~30 KB.

## Options considered

### A. Dedicated `hunter-shared` repository (recommended)

- Single source of truth, its own version/tags/changelog; a shared
  change is one PR there plus a pin bump per tool, which can be
  staggered (tools need not move in lockstep, unlike today's manifest).
- Creating the repository is a maintainer/web step (the GitHub App
  cannot create repositories); its installation already covers all
  current and future repositories, so no access change is needed.
- Cost: one more repository to release, and a git dependency in every
  `requirements.txt` (needs `git` on the installing machine and
  network at install time — pip already needs network, `git` is the
  new requirement, notably on Windows).

### B. Package inside HunterSuite (`packages/hunter-shared/`)

- No new repository; installed via
  `git+https://github.com/feedphantom/HunterSuite.git@<sha>#subdirectory=packages/hunter-shared`.
- Couples every tool's pin to HunterSuite's history and versioning,
  and makes the launcher the owner of the contract the other tools
  implement. Acceptable fallback if a new repository is unwanted.

### C. Keep vendoring, add a sync script

- A script (in HunterSuite) copies the canonical files into sibling
  checkouts and rewrites each manifest; the manifest test stays.
- Zero install-time change and each tool remains clone-and-run with
  no extra dependency — the strongest local-first/independence story.
- Still seven PRs per shared change, and tools cannot pin different
  shared versions. Honest option: the duplication is small.

### D. Publish to PyPI

- Nicest install UX (`hunter-shared==X.Y.Z`, Dependabot understands
  it), but adds an account, a public name to defend, and a publishing
  pipeline to secure. Revisit only if external users appear.

## Package shape (Option A)

```text
hunter-shared/
  pyproject.toml          # name hunter-shared, no runtime deps
  VERSION  CHANGELOG.md  RELEASING.md
  src/hunter_shared/
    __init__.py           # re-exports the public names, __version__
    common.py             # today's hunter_common.py, minus UI helpers
    bridge.py             # today's hunter_bridge.py, minus UI helpers
    ui.py                 # setup_page, render_* (lazy streamlit import)
  tests/                  # the manifest/bundle/index tests, synthetic data
```

- Core stays standard-library only; `ui.py` keeps the lazy Streamlit
  import so `import hunter_shared` never requires Streamlit. An
  optional `hunter-shared[ui]` extra can declare Streamlit later if
  the lazy import proves confusing — decision for the pilot.
- Compatibility contract, versioned with the package: bundle schema
  `hunter.bundle/v1`, the SQLite exchange/search schema, the
  `HUNTER_SUITE_DIR` environment variable and the suite port list.
  Additive changes within a major version; a breaking schema change
  bumps the major (minor while `0.x`) and every tool's changelog
  records the pin it moved to.
- No attribution logic moves into the package: prior-mentions stays a
  read-only local lookup that explicitly does not establish identity
  or attribution, exactly as today.

## How a tool installs it without breaking independence

`requirements.txt` gains one pinned line, e.g.:

```text
# hunter-shared v0.1.0
hunter-shared @ git+https://github.com/feedphantom/hunter-shared.git@<full-commit-sha>
```

Pinning by commit SHA (not tag) makes the install reproducible even
if a tag were moved. Each tool keeps working standalone: it does not
need the other tools, HunterSuite, or network access at run time —
only the usual one-time `pip install`. Verify in the pilot whether
Dependabot's pip ecosystem proposes bumps for a git pin; assume not
and budget a manual pin bump per shared release (that is the point:
adopting a shared change becomes a reviewed, per-tool decision).

## Migration, in phases

- **Phase 0 — unify the vendored copies (done as PRs, 2026-12-17).**
  `hunter_common.py` everywhere becomes the ReverseHunter/HunterSuite
  copy (sidebar lists ReverseHunter, port 8513);
  `hunter_bridge.py` everywhere becomes the InfoHunter superset
  (prior-mentions helpers promoted to canonical instead of extracted
  to an InfoHunter-only module, because cross-enrichment is a
  suite-wide concern). Every manifest returns to `canonical` for
  both files. This is the exact content the package would start
  from, so no behaviour change is smuggled into the packaging step.
- **Phase 1 — create `hunter-shared` from the canonical copies.**
  Move the files, add `pyproject.toml`, split `ui.py`, port the
  relevant tests with synthetic fixtures, tag `v0.1.0` via the same
  RELEASING checklist. No tool changes yet.
- **Phase 2 — pilot in one tool** (DetectionHunter suggested: small,
  no `hunter_osint.py` entanglement). Replace the two vendored files
  with thin shims (`from hunter_shared.common import *` style,
  explicit re-exports) so existing imports keep working, add the
  pinned requirement, and replace the manifest test with a pin test
  (installed `hunter_shared.__version__` equals the pinned version).
  Prove a clean-clone install on Ubuntu and Windows in the existing
  CI matrix before merging.
- **Phase 3 — roll out tool by tool**, one PR each, in any order;
  tools on the package and tools still vendoring interoperate because
  the bundle/index contract is unchanged. The manifest file is
  deleted from a tool only in the PR that switches it.
- **Phase 4 — remove the shims** once every tool imports
  `hunter_shared` directly, and decide on the `[ui]` extra and on
  PyPI (Option D) with real usage data.

Rollback at any phase is reverting that tool's PR: the vendored
copies and manifest are still in its history.

## Decisions needed from the maintainer

1. Option A (new `hunter-shared` repo), B (inside HunterSuite) or
   C (keep vendoring + sync script)? Phase 0 is useful under all
   three; nothing else should start before this is chosen.
2. If A/B: git-SHA pinning as above, or PyPI from the start?
3. Split the Streamlit UI helpers into `ui.py` (proposed) or keep
   the two modules byte-identical to today for a zero-diff move?
4. Pilot tool: DetectionHunter, or another?
