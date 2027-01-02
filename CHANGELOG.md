# Changelog

All notable changes to HunterSuite are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut.

## [Unreleased]

### Added

- CTI briefing generator, week 2: panel review view in HunterSuite
  («Briefing CTI» section: filter by status, move stories up/down,
  discard/restore, edit Markdown, draft -> reviewed -> published,
  download md/html/pdf; published briefings are read-only and
  reordering regenerates the text), local APTHunter-style actor
  context (aliases, habitual sectors, well-known techniques, MITRE
  group id where certain; historical context only, never automatic
  attribution), md/html/pdf export of reviewed/published briefings
  (printable HTML plus a stdlib-only A4 PDF writer; no new dependency)
  and documented systemd timer/cron examples for scheduled draft
  generation (nothing is scheduled by the suite itself). Compatible
  SQLite migration for week-1 databases (`stories.context_json`,
  `briefing_stories.excluded`). Offline tests with fixtures.

- CTI briefing generator, week-1 MVP (`huntersuite/briefing/`, docs in
  `docs/briefing.md`): curated catalogue of 20 public sources with type,
  language and terms (sources without a public RSS/API and the
  consult-only brechas.es MCP stay disabled with the reason recorded),
  per-source ingestion with isolated failures (RSS/Atom, CISA KEV JSON,
  ransomware.live claims labelled unconfirmed), normalization (CVE,
  MITRE techniques named by the source, actors, sectors, Spain/Europe
  geography), deduplication (shared CVE, actor+target, title
  similarity; never actor alone), explainable ranking, diverse
  selection of 5-8 stories, deterministic Spanish template rendering
  and a local SQLite archive (`sources`, `items`, `stories`,
  `briefings`, `briefing_stories`, `citations`) with
  draft/reviewed/published states. CLI:
  `python -m huntersuite.briefing {fuentes,generar,listar,ver,estado}`.
  No LLM, no customer frontend, no multi-user; briefings are born as
  drafts and need human review. Offline tests with fixtures.

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Fixed

- Documentation landing page (`docs/index.html`) now shows the
  current released versions (InfoHunter/APTHunter/ReverseHunter/
  HunterSuite v0.3.0; Detection/Watch/CaseHunter v1.2.0) with
  release links to match, instead of the previous v0.2.0/v1.1.0.

### Added

- `install.py`: single-file, stdlib-only bootstrap installer for a clean
  machine (Python 3.11+ and Git only). It clones all seven tools at the
  tags pinned in `suite_versions.json` (HunterSuite at `suite_version`,
  the six applications at their pins; never the default branch, and an
  unpublished pin is a reported conflict, not a fallback), creates one
  `.venv` per tool, installs `requirements.txt` plus the optional
  OSINT/PDF extras when present, leaves a `hunter`/`hunter.cmd` launcher
  in the destination folder and verifies offline (`VERSION` vs pin per
  tool, `hunter estado --json` smoke test, `hunter update` when the
  pinned HunterSuite provides it — v0.3.0 predates it, so the pin check
  is the equivalent there). `--dry-run` prints the plan and writes
  nothing; `--dest`, `--only`, `--python`, `--manifest` and
  `--skip-verify` cover the usual variations. No sudo and nothing
  outside `--dest`: dirty, version-mismatched or foreign checkouts are
  reported as conflicts and left untouched, re-runs reuse ready tools
  and only re-run pip when requirement files changed. Downloaded alone
  it uses the pinned combination embedded in the script (kept in sync
  with `suite_versions.json` by a test); from a checkout it reads the
  manifest beside it. This complements the panel installer, which
  prepares the six applications from an already running HunterSuite.

- `hunter update` (alias `actualizar`): installed vs pinned versions
  for the six tools, HunterSuite itself and the `hunter-shared` SHA
  pin, reading local files only by default. `--check` is the
  command's only network use (latest stable GitHub release per
  `feedphantom/*` repository; a failed check is reported as an
  error, never as up to date), and `--check --write-pins`
  (`--dry-run` to preview) refreshes `suite_versions.json` to those
  verified tags only — upgrades only, nothing written on a partial
  check, dated note appended to the manifest. The command never
  downloads, replaces or upgrades a checkout and never runs git or
  pip: outdated/missing tools get the exact by-hand commands
  (clone/checkout of the pinned tag plus venv/`pip install`), the
  `hunter-shared` pin is report-only (bumping it stays a reviewed
  PR), and the exit code is 0 only when everything matches its pin
  (and, with `--check`, no newer release exists), 1 when there is
  something to update or review. `--json` carries the full report.

- Global-search coverage and pruning for the tanda-3 namespaces:
  `catalog.refresh_index` now also indexes ATT&CK techniques and
  software (`attack-technique:`/`attack-software:`) and CISA KEV
  (`kev:`) from APTHunter's local dataset/cache, and InfoHunter's
  local query history (`info-history:`, bounded facts, secret-shaped
  paths filtered) besides PDF report names — all read from local
  files, sibling apps never imported or executed, KEV never
  downloaded here (it needs one explicit prior load in APTHunter,
  otherwise it is reported skipped). Refresh and prune reports now
  carry per-producer/per-namespace counts: indexed (`detail`),
  pruned/kept (`namespaces`) and skipped with reasons (`skipped`,
  status `partial` when some namespaces were skipped);
  `hunter indice refrescar|podar` prints them and `--json` carries
  the full report. Pruning is per namespace and only against a
  complete enumeration — absent/corrupt/capped sources skip that
  namespace, never a blind wipe — and ReverseHunter `rh-index:`
  opt-in rows are counted on refresh but never pruned here (no
  local source to enumerate; removal is explicit in ReverseHunter),
  reported as skipped with that reason.


- Global search UI/CLI on the hunter-shared v0.3.0 FTS5 engine:
  facet pickers with counts (producer, severity, kind, entity type,
  case), date range, real total with pagination, highlighted
  snippets (HTML-escaped, only `<mark>` survives), a by-entity view
  grouping results by normalized entity across tools/cases, local
  saved searches (`saved_searches.json` in the suite data dir) and
  shareable query-param links. CLI: `hunter buscar` gains
  `--severidad/--tipo/--kind/--caso/--desde/--hasta/--entidad`,
  `--facetas` and `--offset` (existing `--producer/--limit/--json`
  unchanged); new `hunter indice refrescar|estado|podar`, where
  pruning only removes refresh-owned namespace rows
  (`attack-group:`/`report:`/`watchhunter:`) whose source is gone
  and skips producers whose source is missing or capped.
  `hunter_bridge` re-exports `search_count`, `search_facets` and
  `prune_search_items`.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [0.3.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Documentation cleanup: `RELEASING.md`, `CONTRIBUTING.md`, `README.md`,
  `docs/` and the pull request template no longer describe the retired
  vendored copies / `shared_code_manifest.json`; they now describe the
  `hunter-shared` v0.1.1 pin (full commit SHA) and the thin local
  `hunter_common.py` / `hunter_bridge.py` shims. The shared-package
  proposal is marked adopted/historical.

- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot:
  `hunter_common.py` and `hunter_bridge.py` are now thin
  compatibility shims re-exporting from `hunter_shared.common` /
  `hunter_shared.bridge` / `hunter_shared.ui`, including the suite
  branding helpers (`setup_page`, brand header/footer, icon/version
  resolution via this checkout as `base_dir`), so
  `shared_code_manifest.json` is retired in favour of a pin test.
  Bundle/index contract, `suite_versions.json` tool pins and the demo
  are unchanged; rollback is reverting this change.

### Added

- Suite health view (**Salud / Health**, ES/EN): local read-only snapshot
  with installed vs pinned versions, installation/running state, data
  sizes and modification times, index/delivery counts, WatchHunter
  collector last activity and drift warnings. The only network action is
  the explicit newer-release check against the GitHub releases API, which
  reports and never installs; failures are shown, not hidden.
- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux.
- Static suite page in `docs/index.html` (seven tools, demo, pinned
  releases, ES summary, no external resources), ready for GitHub Pages
  from `main`/`docs` once enabled in repository settings.
- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.
- Unified `hunter` CLI (`python hunter.py ...`, docs in
  `docs/cli.md`): `estado` (pinned vs installed versions, ports,
  shared-index summary, `--json`), `buscar` over the local index,
  `analizar` reusing the InfoHunter/APTHunter/WatchHunter CLIs and
  adding DetectionHunter/ReverseHunter runners (static triage, the
  sample is never executed), and `exportar` for bundles, cases and
  the index as printable HTML/Markdown/CSV/JSON with TLP marking.
  Local-first: no downloads, missing checkouts are a clear error.

### Changed

- All six pinned tool tags are now published (InfoHunter v0.2.0,
  APTHunter v0.2.0, DetectionHunter v1.1.0, WatchHunter v1.1.0,
  CaseHunter v1.1.0, ReverseHunter v0.2.0, released 2026-12-17), so
  `suite_versions.json` flips every entry to `tag_published: true`
  after re-running the end-to-end demo against the pinned
  combination. Installs now clone the pinned tag or fail; the
  default-branch fallback no longer applies to these pins.

## [0.2.0] - 2026-12-17

### Added

- Pinned known-good suite combination: `suite_versions.json` pins one
  version per tool (each repository's current `VERSION` baseline) and the
  installer clones that `v<version>` tag instead of the moving default
  branch, verifying the checkout's `VERSION` against the pin. No pinned
  tag is published yet (`tag_published: false` for all six), so installs
  currently fall back to the default branch with an explicit warning and
  a `.hunter-install.json` record in the checkout; that fallback is
  labelled as not the pinned/tested combination in the panel. Once a tag
  is marked published, a failed pinned clone is an error, never a silent
  fallback. Existing folders are still preserved and never upgraded.
- Demo case report re-exported with CaseHunter's real code after importing
  all five demo bundles, so `examples/demo/05-casehunter-report.html` now
  shows the final 16 findings including the ReverseHunter step (it
  previously stopped at 9). Importing that bundle needs the CaseHunter
  entity-type fix for `hash_*`/`registry_key`/`mutex`.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- ReverseHunter integrated into the launcher, shared search, backup and the end-to-end demo.
- End-to-end demo updated to show scoring, ATT&CK diff, cross-enrichment, Sigma drafts and the printable case report (synthetic data, no network).
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

### Changed

- Dependencies updated through Dependabot's python-minor-and-patch
  group (PR #8), including streamlit 1.50 -> 1.68.
- Pinned suite combination in `suite_versions.json` updated to the
  tools' release versions, already merged to each repository's `main`:
  InfoHunter 0.2.0, APTHunter 0.2.0, DetectionHunter 1.1.0,
  WatchHunter 1.1.0, CaseHunter 1.1.0 and ReverseHunter 0.2.0. Their
  `v<version>` tags are not published yet, so `tag_published` stays
  `false` for all six and installs keep falling back to the default
  branch with an explicit warning (not the pinned/tested combination)
  until the tags and GitHub Releases are created in the GitHub web UI;
  only then flip `tag_published` to `true` and re-run the end-to-end
  demo against the combination.

## [0.1.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
