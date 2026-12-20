"""Pinned known-good suite combination (suite_versions.json).

HunterSuite installs each tool at the version pinned here, cloned by its
``v<version>`` tag, instead of whatever the default branch happens to hold.
Every current entry records ``tag_published: true`` (the seven v0.3.0 /
v1.2.0 releases were published and verified on 2026-12-20), so a failed
pinned clone is an error; the default-branch fallback in installer.py only
applies to a future pin whose tag is not published yet, and it says so out
loud. The manifest is the single place to update when a tool publishes a
release tag (``hunter update --check --write-pins`` refreshes it to
verified tags); RELEASING.md step 5 requires re-running the end-to-end
demo before calling a combination tested. Local files only: loading the
manifest never touches the network.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .config import APPS

MANIFEST_PATH = Path(__file__).resolve().parents[1] / "suite_versions.json"
SCHEMA = "hunter.suite-versions/v1"
_VERSION = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


class ManifestError(ValueError):
    """suite_versions.json is missing or does not describe a valid pin set."""


def _check_version(value, label: str) -> str:
    if not isinstance(value, str) or not _VERSION.match(value):
        raise ManifestError(f"{label}: expected a MAJOR.MINOR.PATCH version, got {value!r}")
    return value


def load_manifest(path: Path | None = None) -> dict:
    """Load and validate the pinned-version manifest (offline, read-only)."""
    source = Path(path) if path is not None else MANIFEST_PATH
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ManifestError(f"Cannot read pinned-version manifest {source}: {error}") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ManifestError(f"{source}: expected schema {SCHEMA!r}")
    _check_version(data.get("suite_version"), "suite_version")
    applications = data.get("applications")
    if not isinstance(applications, dict) or set(applications) != set(APPS):
        raise ManifestError(
            f"{source}: applications must pin exactly {sorted(APPS)}, "
            f"got {sorted(applications) if isinstance(applications, dict) else applications!r}")
    for name, entry in applications.items():
        if not isinstance(entry, dict):
            raise ManifestError(f"{name}: pin must be an object")
        version = _check_version(entry.get("version"), f"{name}.version")
        if entry.get("tag") != f"v{version}":
            raise ManifestError(f"{name}.tag must be 'v{version}', got {entry.get('tag')!r}")
        if not isinstance(entry.get("tag_published"), bool):
            raise ManifestError(f"{name}.tag_published must be true or false")
        expected_repo = f"https://github.com/feedphantom/{name}.git"
        if entry.get("repository") != expected_repo:
            raise ManifestError(f"{name}.repository must be {expected_repo!r}")
    return data


def pinned(name: str, path: Path | None = None) -> dict:
    """Return the pinned version entry for one installable application."""
    if name not in APPS:
        raise ManifestError(f"Unknown application {name!r}")
    return dict(load_manifest(path)["applications"][name])


def read_installed_version(target: Path) -> str | None:
    """Version a local checkout declares in its VERSION file, if valid."""
    try:
        value = (Path(target) / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value if _VERSION.match(value) else None
