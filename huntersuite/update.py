"""``hunter update``: installed vs pinned vs latest published versions.

Local-first, like the rest of the suite: by default this only reads
local files (each checkout's ``VERSION`` and ``suite_versions.json``)
and makes no network request. Only an explicit ``--check`` queries
the GitHub releases API (one read-only GET per repository, the same
pattern as the health view's release button), and only an explicit
``--check --write-pins`` writes anything -- and then only
``suite_versions.json`` itself, refreshing pins to release tags that
GitHub just confirmed exist. Pins are never downgraded and a partial
check (any repository erroring) refuses to write.

What this deliberately does not do: download, replace or upgrade any
checkout, create environments or run pip/git. Existing folders are
preserved by design (see installer.py / README), a checkout may hold
local data and modifications, and the pinned combination is only
"known-good" once the end-to-end demo passes against it
(RELEASING.md). So for anything outdated the report carries the exact
commands to run by hand (or the panel's prepare flow for a missing
tool), instead of pretending an in-place upgrade happened. The
``hunter-shared`` pin is reported for information only: bumping it is
a reviewed PR (requirements files, pyproject, tests), never a CLI
side effect.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.request
from datetime import date
from pathlib import Path

from .config import APPS, apps_root
from .versions import MANIFEST_PATH, load_manifest, read_installed_version

SUITE_ROOT = Path(__file__).resolve().parents[1]
RELEASE_API = "https://api.github.com/repos/feedphantom/{name}/releases/latest"
_TAG = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_SHARED_VERSION = re.compile(r"^# hunter-shared v(\d+\.\d+\.\d+)\b", re.MULTILINE)
_SHARED_SHA = re.compile(
    r"^hunter-shared @ git\+https://github\.com/feedphantom/"
    r"hunter-shared\.git@([0-9a-f]{40})$", re.MULTILINE)


class UpdateError(ValueError):
    """The requested update step cannot be done safely as asked."""


def version_tuple(value: str | None) -> tuple[int, int, int] | None:
    match = _TAG.match(f"v{value}") if value else None
    return tuple(int(part) for part in match.groups()) if match else None


def _status(installed: str | None, pinned_version: str | None,
            present: bool) -> str:
    if not present:
        return "missing"
    installed_tuple = version_tuple(installed)
    pinned_tuple = version_tuple(pinned_version)
    if installed_tuple is None or pinned_tuple is None:
        return "unknown"
    if installed_tuple < pinned_tuple:
        return "outdated"
    if installed_tuple > pinned_tuple:
        return "ahead"
    return "up_to_date"


def fetch_latest_release(name: str, fetcher=None) -> dict:
    """Latest published release of feedphantom/<name> (explicit network).

    ``fetcher(url) -> dict`` is injectable for tests; the default is
    one bounded HTTPS GET. Only a stable ``vMAJOR.MINOR.PATCH`` tag is
    accepted: anything else is an error, never a guessed version, so
    ``--write-pins`` can only ever pin tags that exist.
    """
    result = {"latest_version": None, "latest_tag": None,
              "latest_url": "", "check_error": ""}
    try:
        if fetcher is not None:
            payload = fetcher(RELEASE_API.format(name=name))
        else:
            request = urllib.request.Request(
                RELEASE_API.format(name=name),
                headers={"Accept": "application/vnd.github+json",
                         "User-Agent": "HunterSuite-update-check"})
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read(1_000_000).decode("utf-8"))
    except Exception as error:  # reported per repository, never hidden
        result["check_error"] = f"{type(error).__name__}: {error}"[:300]
        return result
    if not isinstance(payload, dict) or payload.get("draft") \
            or payload.get("prerelease"):
        result["check_error"] = "latest release is a draft/prerelease or malformed"
        return result
    tag = str(payload.get("tag_name") or "")
    if not _TAG.match(tag):
        result["check_error"] = f"latest release tag {tag!r} is not vMAJOR.MINOR.PATCH"
        return result
    result.update(latest_version=tag[1:], latest_tag=tag,
                  latest_url=str(payload.get("html_url") or ""))
    return result


def fetch_all_latest(fetcher=None) -> dict:
    """Latest release per suite repository, sequentially (7 + shared)."""
    return {name: fetch_latest_release(name, fetcher=fetcher)
            for name in [*sorted(APPS), "HunterSuite", "hunter-shared"]}


def parse_shared_pin(suite_root: Path | None = None) -> dict:
    """hunter-shared version/SHA pinned in requirements.txt, if readable."""
    root = Path(suite_root) if suite_root is not None else SUITE_ROOT
    try:
        text = (root / "requirements.txt").read_text(encoding="utf-8")
    except OSError:
        text = ""
    version = _SHARED_VERSION.search(text)
    sha = _SHARED_SHA.search(text)
    return {"pinned_version": version.group(1) if version else None,
            "pinned_sha": sha.group(1) if sha else None}


def _venv_python(root: Path) -> Path:
    suffix = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return root / ".venv" / suffix


def _commands(name: str, root: Path, target_version: str,
              repository: str, present: bool) -> list[str]:
    """Exact by-hand commands to reach target_version; nothing is run."""
    tag = f"v{target_version}"
    python = _venv_python(root)
    if not present:
        return [
            f'git clone --depth 1 --branch {tag} {repository} "{root}"',
            f'python -m venv "{root / ".venv"}"',
            f'"{python}" -m pip install -r "{root / "requirements.txt"}"',
        ]
    commands = [
        # Refuse to guess: the user checks for local changes first.
        f'git -C "{root}" status --porcelain',
        f'git -C "{root}" fetch --depth 1 origin tag {tag}',
        f'git -C "{root}" checkout {tag}',
    ]
    if not python.is_file():
        commands.append(f'python -m venv "{root / ".venv"}"')
    commands.append(
        f'"{python}" -m pip install -r "{root / "requirements.txt"}"')
    return commands


def _row(name: str, root: Path, pinned_version: str | None,
         repository: str, latest: dict | None) -> dict:
    present = (root / "app.py").is_file() if name != "HunterSuite" \
        else (root / "VERSION").is_file()
    installed = read_installed_version(root) if present else None
    status = _status(installed, pinned_version, present)
    row = {"name": name, "path": str(root), "present": present,
           "installed_version": installed,
           "pinned_version": pinned_version, "status": status,
           "latest_version": None, "latest_url": "", "check_error": "",
           "pin_outdated": False, "commands": [], "notes": []}
    if latest is not None:
        row.update(latest_version=latest["latest_version"],
                   latest_url=latest["latest_url"],
                   check_error=latest["check_error"])
        latest_tuple = version_tuple(latest["latest_version"])
        pinned_tuple = version_tuple(pinned_version)
        row["pin_outdated"] = bool(
            latest_tuple and pinned_tuple and latest_tuple > pinned_tuple)
        if latest_tuple and pinned_tuple and latest_tuple < pinned_tuple:
            row["notes"].append(
                "el pin va por delante de la última release publicada "
                "(¿tag sin release en GitHub?); no se degrada nada")
        if row["pin_outdated"]:
            row["notes"].append(
                f"hay una release más nueva que el pin "
                f"(v{latest['latest_version']}); refresca el pin con "
                f"`hunter update --check --write-pins` antes de "
                f"actualizar el checkout")
    if status in ("missing", "outdated") and pinned_version:
        # Commands target the pin (the known-good combination), never
        # an unpinned latest release.
        row["commands"] = _commands(name, root, pinned_version,
                                    repository, present)
        if status == "missing":
            row["notes"].append(
                "o descárgala desde el panel de HunterSuite, que "
                "también instala los extras opcionales si los hay")
        else:
            row["notes"].append(
                "ejecuta el checkout solo si `git status --porcelain` "
                "sale vacío; tus datos locales y .venv no se tocan")
    elif status == "ahead":
        row["notes"].append(
            "instalada por encima del pin: deriva a revisar a mano, "
            "la CLI no degrada versiones")
    elif status == "unknown":
        row["notes"].append(
            "checkout presente sin VERSION válido: procedencia no "
            "verificada, revísalo a mano")
    return row


def update_report(*, check: bool = False, fetcher=None,
                  latest: dict | None = None,
                  manifest_path: Path | None = None,
                  apps_root_path: Path | None = None,
                  suite_root: Path | None = None) -> dict:
    """Installed vs pinned (local) and, only with check=True, vs latest."""
    manifest = load_manifest(manifest_path)
    base = Path(apps_root_path) if apps_root_path is not None else apps_root()
    suite = Path(suite_root) if suite_root is not None else SUITE_ROOT
    if check and latest is None:
        latest = fetch_all_latest(fetcher=fetcher)
    if not check:
        latest = None

    def latest_for(name: str) -> dict | None:
        return latest.get(name) if latest is not None else None

    suite_row = _row("HunterSuite", suite, manifest["suite_version"],
                     "https://github.com/feedphantom/HunterSuite.git",
                     latest_for("HunterSuite"))
    if suite_row["pin_outdated"] and suite_row["latest_version"]:
        # suite_version mirrors this checkout's own VERSION, so the
        # only real target is the latest release, and only with --check.
        suite_row["commands"] = _commands(
            "HunterSuite", suite, suite_row["latest_version"],
            "https://github.com/feedphantom/HunterSuite.git", True)
        suite_row["notes"] = [
            "actualiza este checkout de HunterSuite a mano y reinstala "
            "requirements.txt; suite_version sigue a su VERSION"]
    tools = [
        _row(name, base / name,
             manifest["applications"][name]["version"],
             manifest["applications"][name]["repository"],
             latest_for(name))
        for name in sorted(APPS)
    ]
    shared = parse_shared_pin(suite)
    shared_latest = latest_for("hunter-shared")
    shared.update(latest_version=None, latest_url="", check_error="",
                  status="unknown", commands=[],
                  notes=["pin por SHA: subirlo es una PR revisada "
                         "(requirements, pyproject y tests), no un "
                         "efecto de la CLI"])
    if shared_latest is not None:
        shared.update(latest_version=shared_latest["latest_version"],
                      latest_url=shared_latest["latest_url"],
                      check_error=shared_latest["check_error"])
    latest_tuple = version_tuple(shared["latest_version"])
    pinned_tuple = version_tuple(shared["pinned_version"])
    if latest_tuple is None or pinned_tuple is None:
        shared["status"] = "unknown"
    elif latest_tuple > pinned_tuple:
        shared["status"] = "outdated"
    else:
        shared["status"] = "up_to_date"
        if latest_tuple < pinned_tuple:
            shared["notes"].append(
                "el pin va por delante de la última release publicada "
                "(¿tag sin release en GitHub?); no se degrada nada")

    rows = [suite_row, *tools]
    summary = {status: sum(1 for row in tools if row["status"] == status)
               for status in ("up_to_date", "outdated", "missing",
                              "ahead", "unknown")}
    summary["pin_outdated"] = sum(1 for row in rows if row["pin_outdated"])
    summary["check_errors"] = sum(
        1 for row in [*rows, shared] if row["check_error"])
    update_available = bool(
        summary["pin_outdated"] or summary["check_errors"]
        or shared["status"] == "outdated"
        or any(row["status"] != "up_to_date" for row in rows))
    return {"network": bool(check), "suite_version": manifest["suite_version"],
            "apps_root": str(base), "suite": suite_row, "tools": tools,
            "hunter_shared": shared, "summary": summary,
            "update_available": update_available}


def plan_pin_updates(report: dict) -> list[dict]:
    """Pin refreshes a --check report justifies; refuses partial data."""
    errors = [row["name"] for row in report["tools"] if row["check_error"]]
    if errors:
        raise UpdateError(
            "no se refrescan pins con una comprobación parcial; "
            f"falló la consulta de: {', '.join(errors)}")
    return [{"name": row["name"], "from": row["pinned_version"],
             "to": row["latest_version"]}
            for row in report["tools"] if row["pin_outdated"]]


def apply_pin_updates(changes: list[dict],
                      manifest_path: Path | None = None,
                      today: str | None = None) -> list[dict]:
    """Write verified pin upgrades to suite_versions.json, atomically.

    Only upgrades, only to the exact versions in ``changes`` (which
    come from release tags GitHub confirmed), validated as a whole
    manifest before the file is replaced. Existing checkouts, the
    README table and the known-good claim are untouched: the appended
    note says the combination still needs its end-to-end demo.
    """
    if not changes:
        return []
    path = Path(manifest_path) if manifest_path is not None else MANIFEST_PATH
    manifest = load_manifest(path)
    for change in changes:
        name, target = change["name"], change["to"]
        current = manifest["applications"][name]["version"] \
            if name in manifest["applications"] else None
        if current is None or version_tuple(target) is None \
                or version_tuple(target) <= version_tuple(current):
            raise UpdateError(
                f"{name}: {current} -> {target} no es una subida de pin "
                f"válida; no se ha escrito nada")
    for change in changes:
        entry = manifest["applications"][change["name"]]
        entry.update(version=change["to"], tag=f"v{change['to']}",
                     tag_published=True)
    stamp = today or date.today().isoformat()
    detail = ", ".join(f"{c['name']} v{c['from']} -> v{c['to']}"
                       for c in changes)
    manifest.setdefault("notes", []).append(
        f"Pins refreshed by `hunter update --check --write-pins` on "
        f"{stamp}: {detail}. Existing checkouts were not touched; "
        f"update the README table and re-run the end-to-end demo "
        f"before calling this combination tested.")
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".json", dir=path.parent, delete=False,
        encoding="utf-8")
    temporary = Path(handle.name)
    try:
        with handle:
            json.dump(manifest, handle, indent=4, sort_keys=True,
                      ensure_ascii=False)
            handle.write("\n")
        load_manifest(temporary)  # validate whole manifest pre-replace
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return changes
