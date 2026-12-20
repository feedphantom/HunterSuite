# HunterSuite

<img src="assets/huntersuite-icon.svg" width="72" alt="HunterSuite icon">

[![Tests](https://github.com/feedphantom/HunterSuite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/HunterSuite/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Local control panel for APTHunter, InfoHunter, WatchHunter, DetectionHunter, ReverseHunter, and CaseHunter. Includes a launcher, shared search, collector monitoring, a delivery inbox, and restorable backups. Spanish/English interface.

![HunterSuite control panel](assets/huntersuite-overview.png)![HunterSuite second view](assets/huntersuite-second-view.png)

## Part of the Hunter suite

HunterSuite is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8500`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Command line

`python hunter.py estado|update|buscar|indice|analizar|exportar ...`
scripts the suite without the panel (status as JSON, installed vs
pinned versions with an explicit `--check` for the latest GitHub
releases and opt-in pin refresh, faceted global search with filters
and index refresh/prune, per-tool analysis reusing each tool's CLI,
TLP-marked HTML/Markdown/CSV exports). See
[`docs/cli.md`](docs/cli.md).

## Startup

From this folder in PowerShell:

```powershell
.\run.ps1
```

You can also start Streamlit directly from this folder, with your virtual environment activated and the dependencies from `requirements.txt` installed:

```shell
streamlit run app.py --server.address 127.0.0.1 --server.port 8500
```

If the `streamlit` command is unavailable, use `python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8500`. To install dependencies in the active environment: `python -m pip install -r requirements.txt`.

Open http://127.0.0.1:8500. The launcher installs its own dependencies into `.venv` if needed. Requires Python 3.11 or later; the panel has been checked on Windows with Python 3.14. You can download only HunterSuite: the panel can download and prepare the other applications when you click their launch buttons. The panel recognizes existing `.venv` and `venv` environments. `HunterSuite.code-workspace`, included in the full package, lets you open all seven projects in VS Code.

## Install the whole suite on a clean machine

With only Python 3.11+ and Git installed, one stdlib-only script clones
all seven tools at the tags pinned in `suite_versions.json` (never the
default branch), creates a `.venv` per tool, installs each tool's
dependencies (including InfoHunter's optional OSINT/PDF extras), leaves a
`hunter` launcher in the destination folder and verifies the result
offline (`VERSION` against every pin, `hunter estado --json`, and
`hunter update` when the pinned HunterSuite provides it):

```bash
curl -O https://raw.githubusercontent.com/feedphantom/HunterSuite/main/install.py
python3 install.py --dry-run                 # print the plan, touch nothing
python3 install.py --dest ~/hunter-suite     # clone + venvs + verify
~/hunter-suite/hunter estado                 # unified CLI (add ~/hunter-suite to PATH for `hunter`)
cd ~/hunter-suite/HunterSuite && bash run.sh # panel (run.ps1 on Windows)
```

On Windows use `py install.py --dest %USERPROFILE%\hunter-suite` and
`hunter.cmd`. No sudo; nothing is written outside `--dest`. Re-running is
idempotent/resumable: ready tools are reused and pip only runs again when
a tool's requirement files changed. An existing checkout that is dirty,
declares a different `VERSION` or does not look like the tool is reported
as a conflict and left exactly as found — it is never overwritten, pulled
or checked out over; fix it by hand and re-run. Run from a HunterSuite
checkout, the script reads that checkout's `suite_versions.json`; the
single-file download uses the same pinned combination embedded in
`install.py` (a test keeps both in sync). `--only HunterSuite,InfoHunter`
installs a subset, `--python` picks the interpreter for the venvs and
`--skip-verify` skips the final offline check. This complements the panel
installer below, which prepares the six applications from an already
running HunterSuite.

## Downloading and preparing the applications

To download applications from the panel, install **Git**, keep it available on your `PATH`, and use an Internet connection. Each application is downloaded from its public repository:

| Application | Pinned version | Repository | Release |
|---|---|---|---|
| APTHunter | 0.3.0 (`v0.3.0`) | https://github.com/feedphantom/APTHunter | https://github.com/feedphantom/APTHunter/releases/tag/v0.3.0 |
| InfoHunter | 0.3.0 (`v0.3.0`) | https://github.com/feedphantom/InfoHunter | https://github.com/feedphantom/InfoHunter/releases/tag/v0.3.0 |
| WatchHunter | 1.2.0 (`v1.2.0`) | https://github.com/feedphantom/WatchHunter | https://github.com/feedphantom/WatchHunter/releases/tag/v1.2.0 |
| DetectionHunter | 1.2.0 (`v1.2.0`) | https://github.com/feedphantom/DetectionHunter | https://github.com/feedphantom/DetectionHunter/releases/tag/v1.2.0 |
| ReverseHunter | 0.3.0 (`v0.3.0`) | https://github.com/feedphantom/ReverseHunter | https://github.com/feedphantom/ReverseHunter/releases/tag/v0.3.0 |
| CaseHunter | 1.2.0 (`v1.2.0`) | https://github.com/feedphantom/CaseHunter | https://github.com/feedphantom/CaseHunter/releases/tag/v1.2.0 |

This table mirrors `suite_versions.json` (the source of truth the panel installs from); update both together. HunterSuite itself is 0.3.0: https://github.com/feedphantom/HunterSuite/releases/tag/v0.3.0

Under **Applications**, the panel shows whether each tool is ready, not downloaded, or needs an environment. **Download and launch** fetches a missing application; **Prepare and launch** creates a missing environment; **Launch** uses the environment that is already prepared. Each of these buttons first checks whether the application is open or its port is occupied.

**Prepare all applications** downloads and prepares all six without opening them. **Prepare and launch all** performs those steps and starts them. Checking status or opening the panel does not trigger downloads. The steps and any errors for each application are shown during preparation.

Downloads install the **pinned known-good combination** in `suite_versions.json`: each application is cloned by its `v<version>` tag (the version in that repository's `VERSION` file), not by whatever its default branch holds today, and the folder is published only after checking for `app.py`, `requirements.txt` and, for a pinned clone, that its `VERSION` matches the pin. The panel shows the pinned and installed version for each tool.

**Pinned combination updated 2026-12-19:** InfoHunter v0.3.0, APTHunter v0.3.0, DetectionHunter v1.2.0, WatchHunter v1.2.0, CaseHunter v1.2.0, ReverseHunter v0.3.0. All seven releases were published and verified on GitHub on 2026-12-20, so every entry in `suite_versions.json` records `tag_published: true`. A failed pinned clone is an error, never a silent fallback to the default branch. Existing folders are preserved either way: the panel does not run `git pull`, upgrade, or replace their files (`hunter update` reports installed vs pinned vs latest published versions and prints the exact by-hand commands; it never downloads or installs, and only `--check --write-pins` refreshes `suite_versions.json` to verified release tags), and a pre-existing checkout's provenance is shown as unverified rather than assumed pinned. A folder with an application's name but without its expected structure is reported as a conflict. Applications are stored alongside HunterSuite or under the root specified by `HUNTER_SUITE_APPS_ROOT`.

Each new environment is created in `.venv` using the Python version running HunterSuite, and installs only that application’s `requirements.txt`. For InfoHunter to also install theHarvester, start HunterSuite with **Python 3.14**. API keys are configured later in the relevant application. Existing environments are reused; an installation interrupted by the installer is marked so it can be retried. Installation logs are in HunterSuite’s `data/logs/install-<application>.log`.

Repositories must be published and public for these unauthenticated downloads. The six applications are published under the names in the table. The installer does not create repositories or upload changes to GitHub.

On Linux/macOS, with Git and Python installed, you can start the panel from its folder with:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8500
```

| Component | Port |
|---|---:|
| HunterSuite, central panel | 8500 |
| APTHunter | 8501 |
| InfoHunter | 8504 |
| WatchHunter | 8510 |
| DetectionHunter | 8511 |
| ReverseHunter | 8513 |
| CaseHunter | 8512 |

The panel does not modify processes already using those ports. To manage them from here, stop their previous runs and click Launch. On Windows, each launched application belongs to its own randomly named Job Object: Stop terminates that group, never a process selected only by its PID. A small host process keeps the group available even if the panel restarts. The panel and tools listen on 127.0.0.1.

Each application and the collector controller receive their own runtime environment: that application’s Python `Scripts`/`bin` folder is prepended to `PATH`, `VIRTUAL_ENV` is set, and `PYTHONHOME` is removed only in the child process. This lets tools installed in InfoHunter resolve from its environment even if the panel uses another one. The panel’s environment and the terminal’s environment are not modified.

## Using the seven features

1. **Applications:** Launch, check, open, and stop available tools. Launches started by the panel are tracked. An application started from an external terminal can be opened through its link; its terminal still controls stopping it.
2. **Health:** A local, read-only snapshot of the whole suite — HunterSuite version, each tool's installed vs pinned version and whether it matches the pinned combination, installation and running/port state, database/dataset/report sizes with modification times, shared-index record and pending/failed delivery counts, and WatchHunter collector activity (last alert stored in its local database, not a live process check). Drift and other prompts-to-look are listed as warnings (not installed, environment missing, version drift, unverified provenance, busy port, missing/oversized data, MITRE dataset over 90 days old, pending/failed deliveries); a warning is not proof of breakage and nothing is started, stopped or repaired from this view. It makes no network requests except the explicit **Check for a newer HunterSuite release** button, which queries the GitHub releases API once and only reports — nothing is downloaded or installed automatically, and a failed check is shown as an error, never as "up to date".
3. **Global search:** Refresh the index from local data and search by name, domain, IP, alias, CVE, or text. Results published by the other six tools are also added to the index. ReverseHunter is stateless — it keeps no database or reports folder — so refreshing re-indexes the bundle copies stored with its case deliveries in the shared exchange database (newest 100); a bundle that was only downloaded, never sent to a case, is not indexed unless the analyst explicitly indexes that analysis from ReverseHunter (opt-in `rh-index:` rows, counted on refresh and never pruned by the panel — removal is explicit in ReverseHunter), and samples are never read or copied by the panel. Up to 200 results are shown per query, with an application filter and links to the source and case. When you search for a public IP, **Check this IP’s reputation in InfoHunter** appears; it opens the reputation section with the address and language filled in, without running the query automatically. Choose AbuseIPDB or RIPEstat there and click Query; start InfoHunter from Applications if it is stopped. Zero local matches means there is no data saved in the selected applications; it does not mean the IP is safe. PDFs are indexed by filename, without extracting their contents; InfoHunter's local query history, ATT&CK groups/techniques/software and the locally cached CISA KEV catalog are indexed from their local files (KEV needs one explicit prior load in APTHunter). Refresh/prune reports show indexed/pruned/skipped counts per producer and namespace, and pruning only removes a namespace whose source could be enumerated completely. The index is a searchable projection: it retains known observations until they are cleared or their scope is deleted; the original data remains in each tool.
4. **Add to case:** First create a case in CaseHunter. In any of the other six tools, select the case in the Add to case panel and send the result. A SQLite queue stores the bundle and its destination. CaseHunter imports pending items on startup and while its interface remains open, checking the inbox every five seconds. Closing CaseHunter leaves pending deliveries saved. Imports preserve IDs, dates, and provenance, skip duplicates, and start as unverified. Errors remain visible and can be retried from Deliveries.
5. **Investigation graph:** Open the Graph tab in CaseHunter to explore entities, findings, and links. Select nodes/edges to inspect confidence, source, and evidence. The graph runs locally, supports filtering/dragging/zooming, and displays up to 240 nodes for readability. Relationships are case data or documented matches, not automatic attributions.
6. **Monitoring:** Select sources and an interval, then click Start monitoring. WatchHunter uses an independent process, SQLite lease, token, and heartbeat; it can keep querying after the tab or interface is closed. The minimum interval is 60 seconds and the default is 1,800. Stop requests a cooperative shutdown: an in-progress query finishes before the worker exits. No service or task is created to run at Windows startup. After shutting down the computer, monitoring must be started again. The demo option tests the workflow offline.
7. **Backups:** Create a ZIP with SQLite snapshots and complete InfoHunter PDFs. ReverseHunter findings ride along only inside the shared exchange database (and CaseHunter once delivered); samples and downloaded-only bundles are excluded. SQLite’s backup API includes committed data in the WAL without deleting journal files. Databases are copied individually; this is not a global transaction across applications. Before restoring, stop all six applications, the scheduled collector, and any manually run CLI collector. Restoration validates paths, sizes, hashes, and databases before writing, uses SQLite for replacements, and prepares recovery in case a step fails. If recovery fails, `hunter-rollback-*` files are retained beside the databases and the error is displayed.
To manage monitoring, use the central panel’s Monitoring section when possible. It can also be started from WatchHunter: its worker is detached from the interface’s process group and continues even if the interface stops. If a Windows policy prevents this separation, an error is shown with instructions to start it from the central panel; monitoring is not reported as active while tied to the interface.

## Expanded OSINT sources

| Tool | New integrations | Scope |
|---|---|---|
| APTHunter | MISP Galaxy Ransomware; CERT-EU Threat Intelligence RSS | Family/group catalog and references; advisories queried on demand |
| InfoHunter | Google DNS-over-HTTPS; public GitHub user API; RIPEstat; AbuseIPDB | DNS, public profiles, and an IP reputation section |
| WatchHunter | CISA Advisories; CERT Polska; NCSC UK Reports; INCIBE-CERT; JPCERT/CC | Five additional official feeds, nine sources total |
| DetectionHunter | CIRCL Hashlookup; RIPEstat Network Info; AbuseIPDB | Hash metadata, prefix/ASN, and community IP reputation |
| ReverseHunter | No new external source: local static triage plus CAPE / ANY.RUN / Hybrid Analysis / VirusTotal Behaviour / Volatility JSON produced elsewhere | The sample is only read as bytes, never executed; capability leads are not a malware verdict or attribution |
| CaseHunter | CIRCL Hashlookup; RIPEstat Network Info; AbuseIPDB | Explicit queries from entities and evidence saved with source/date |

AbuseIPDB requires an API key: in InfoHunter, save it under **Settings**; in DetectionHunter and CaseHunter, enter it for the session or set `ABUSEIPDB_API_KEY` before starting them. The other integrations in this table work without a key. InfoHunter’s existing services retain their configuration. An indicator query sends only that value to the selected provider when you click the button. RIPEstat provides routing context and CIRCL provides metadata about known files; AbuseIPDB provides community reputation, not attribution. URLs contained in indicators are not visited, and record commands are not executed.

Each adapter applies response, timeout, and log limits, verifies TLS, and reports errors by source. Failures are shown and are not replaced with fictional data. RSS windows and Ransomwhere’s 100 recent records do not guarantee complete history. Primary references and formats are documented in each tool’s README.

## Data and backups

`HUNTER_SUITE_DIR` changes the shared folder; use an absolute path and the same value in all applications. The default is `HunterSuite/data` beside the six application folders. `HUNTER_SUITE_APPS_ROOT` changes the root folder the panel searches. The `WATCHHUNTER_DATA_DIR`, `DETECTIONHUNTER_DATA_DIR`, and `CASEHUNTER_DATA_DIR` variables can relocate the original databases. The panel resolves relative paths against the corresponding project; use absolute paths when running from different terminals.

The exchange and search index are in `data/exchange.sqlite3`; panel-launched processes are recorded in `data/processes.json`; launch logs are in `data/logs`. Databases, environments, logs, secrets, and data files are excluded from Git. The data backup includes:

- `CaseHunter/casehunter.db`: cases, entities, links, findings, and notes.
- `WatchHunter/watchhunter.db`: targets, observations, reviews, and query history.
- `DetectionHunter/history.sqlite3`: minimized finding history.
- `HunterSuite/exchange.sqlite3`: index, case directory, and deliveries.
- Up to 1,000 complete PDFs from `InfoHunter/reports`.
- ReverseHunter has no database of its own, so there is no `ReverseHunter/...` member: its findings are covered only through `HunterSuite/exchange.sqlite3` (search index and case deliveries) and `CaseHunter/casehunter.db` once delivered. Analysed samples and bundles that were only downloaded are **not** in the backup.

Backups exclude `.env` and API key configuration files, process configuration, collector leases/PIDs, source log files, and Python environments. Saved reports and evidence are retained in full. The ATT&CK catalog and code are kept with their repositories or the code package. Secret files and paths from another computer are not automatically restored. Maximums: 256 MiB for the ZIP, 512 MiB of contents, and 25 MiB per PDF. Only included members are replaced; other data remains unchanged. The archive must stay under the control of the person who conducted the investigation: checksums verify integrity but do not authenticate the sender.

## Development and validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
.\.venv\Scripts\python.exe -m pip check
```

Tests use temporary directories and mocks for external sources. They cover the queue, isolation and retries, indexes, Spanish/English UI, WAL snapshots, PDFs, restoration, rollback, and process control. A Windows test opens a demo instance on a free port and stops it through its Job Object, verifying that an unrelated PID remains untouched.

The six applications remain independent of the panel and do not import code from sibling repositories. The shared contract comes from the `hunter-shared` package (v0.3.0, pinned by full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`); the local `hunter_common.py` and `hunter_bridge.py` are thin compatibility shims re-exporting from `hunter_shared.*`, not vendored copies. The panel reads local snapshots to rebuild the index; result exchange uses `hunter.bundle/v1`.


## End-to-end demo

[`examples/demo/`](examples/demo/README.md) contains a synthetic, offline
case that walks through all seven tools (WatchHunter alert → APTHunter ATT&CK
context → InfoHunter OSINT → DetectionHunter log findings → CaseHunter case →
ReverseHunter static triage of the inert synthetic PE, sent to the same case),
with real `hunter.bundle/v1` artifacts and an English walkthrough. It also
shows the newer features: WatchHunter priority/scoring and cross-source
grouping, the APTHunter ATT&CK snapshot diff, InfoHunter prior-mention
cross-enrichment, DetectionHunter Sigma rule drafts, and the printable
CaseHunter case report.
Validate it with `python examples/demo/validate_demo.py`.

## Suite page

[`docs/index.html`](docs/index.html) is a static, dependency-free page
presenting the seven tools, the synthetic demo and the pinned releases
(English with a Spanish summary; no external resources). It is ready for
GitHub Pages: enable **Settings → Pages → Deploy from a branch → `main` /
`/docs`** in the repository settings, after which it is served at
`https://feedphantom.github.io/HunterSuite/`. Until Pages is enabled the
file can be opened directly in a browser.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules (local-first,
no automatic attribution, synthetic data only, ES/EN strings) and the PR
checklist. Security reports follow [SECURITY.md](SECURITY.md): private
first, synthetic reproducers only.
## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (64%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (64%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## License

MIT License. See [LICENSE](LICENSE).
