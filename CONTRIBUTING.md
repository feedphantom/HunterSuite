# Contributing to HunterSuite

HunterSuite is launcher, shared search, collector monitoring and backups for the suite, part of the [Hunter suite](https://github.com/feedphantom/HunterSuite):
seven local-first CTI tools that exchange findings as `hunter.bundle/v1`
bundles. The suite's ground rules apply here too:

- **Local-first.** No telemetry, no accounts, and no network calls except
  the documented, user-triggered source queries.
- **No automatic attribution.** Observations, scores and source labels are
  presented as unverified until an analyst assesses them.
- **Synthetic data only** in tests, screenshots, demos and issues
  (`example.test`, `192.0.2.0/24`, invented names). Never commit real
  indicators, case data, credentials or samples.
- **ES/EN interface.** New user-facing strings ship in Spanish and English.

## Development setup

Requires Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

Run the app locally with Streamlit on localhost only (the interface has no
authentication):

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

## Repository notes

- Pinned versions live in `suite_versions.json`; a failed pinned clone must stay an error, never a silent fallback.
- Validate demo changes with `python examples/demo/validate_demo.py`; demo data stays synthetic and offline.
- The suite page in `docs/` is static and dependency-free; keep it that way so GitHub Pages needs no build step.

`hunter_common.py` and `hunter_bridge.py` are thin local compatibility
shims over the shared `hunter-shared` package (v0.1.1, pinned by full
commit SHA `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in `requirements.txt`,
`requirements-lock.txt` and `pyproject.toml`, guarded by
`tests/test_hunter_shared_pin.py`). Do not add shared logic to the
shims: change `hunter-shared` instead and bump the pin here.

## Pull requests

- Keep each PR to one coherent change, based on `main`, with tests for new
  behaviour (synthetic, offline) and a `CHANGELOG.md` entry under
  *Unreleased*.
- Update the README when behaviour, limits or setup change; state limits
  plainly instead of implying coverage that does not exist.
- CI (Ubuntu + Windows) must be green. Dependabot minor/patch updates
  auto-merge after green CI; major updates are reviewed manually.
- Security fixes: see [SECURITY.md](SECURITY.md) — please do not open a
  public issue with exploit details or real data.

By contributing you agree that your contribution is licensed under the
project's MIT license.
