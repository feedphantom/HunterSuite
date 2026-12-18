"""Suite health at a glance: versions, app state, data sizes, warnings.

Local and read-only by default: installed vs pinned versions, installation
state, running/port state, database and dataset sizes with modification
times, shared-index/delivery counts and WatchHunter collector activity
(last alert seen in its local database). Nothing here starts, stops or
repairs anything, and no network request is made except the explicit
latest-release check, which only runs when the user asks for it.

A warning means "worth a look before a demo", not that data is lost or an
app is broken: a stopped app, an unverified checkout or an old dataset
can all be perfectly intentional.
"""
from __future__ import annotations

import json
import sqlite3
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from hunter_bridge import suite_data_dir

from .config import APPS, DATABASES, app_root, data_root
from .versions import load_manifest, read_installed_version

RELEASE_API = ("https://api.github.com/repos/feedphantom/"
               "HunterSuite/releases/latest")
DATASET_STALE_DAYS = 90
DB_LARGE_BYTES = 500 * 1024 * 1024


def _file_info(path: Path) -> dict:
    try:
        stat = path.stat()
    except OSError:
        return {"path": str(path), "exists": False, "size_bytes": None,
                "modified_at": None, "age_days": None}
    modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
    return {"path": str(path), "exists": True, "size_bytes": stat.st_size,
            "modified_at": modified.isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "age_days": max(0, (datetime.now(timezone.utc) - modified).days)}


def _readonly_query(path: Path, query: str):
    """One read-only query; returns rows or None when unavailable."""
    if not path.is_file():
        return None
    try:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro",
                             uri=True, timeout=5)
        try:
            return db.execute(query).fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return None


def _exchange_info() -> dict:
    path = suite_data_dir() / "exchange.sqlite3"
    info = _file_info(path)
    info.update(index_records=None, pending_deliveries=None,
                error_deliveries=None, last_delivery_at=None)
    rows = _readonly_query(
        path, "SELECT count(*) FROM search_items")
    if rows:
        info["index_records"] = rows[0][0]
    rows = _readonly_query(
        path, "SELECT status, count(*), max(created_at) FROM deliveries"
              " GROUP BY status")
    if rows is not None:
        info["pending_deliveries"] = 0
        info["error_deliveries"] = 0
        for status, count, latest in rows:
            if status == "pending":
                info["pending_deliveries"] = count
            elif status == "error":
                info["error_deliveries"] = count
            if latest and (info["last_delivery_at"] is None
                           or latest > info["last_delivery_at"]):
                info["last_delivery_at"] = latest
    return info


def _collector_info() -> dict:
    """WatchHunter collector activity from its local database (read-only).

    This is last-observed activity, not a live process check: the
    Monitoring view remains the place that talks to the scheduler.
    """
    path = data_root("WatchHunter") / DATABASES["WatchHunter"]
    info = {"database": _file_info(path), "alerts": None,
            "last_alert_at": None}
    rows = _readonly_query(
        path, "SELECT count(*), max(last_seen) FROM alerts")
    if rows:
        info["alerts"], info["last_alert_at"] = rows[0]
    return info


def _app_data(name: str) -> dict:
    if name in DATABASES:
        return {"kind": "database",
                **_file_info(data_root(name) / DATABASES[name])}
    if name == "APTHunter":
        return {"kind": "dataset",
                **_file_info(app_root(name) / "data"
                             / "enterprise-attack.json")}
    if name == "InfoHunter":
        reports = app_root(name) / "reports"
        pdfs = [path for path in reports.glob("*.pdf")
                if path.is_file() and not path.is_symlink()] \
            if reports.is_dir() else []
        return {"kind": "reports", "path": str(reports),
                "exists": reports.is_dir(),
                "size_bytes": sum(path.stat().st_size for path in pdfs),
                "reports": len(pdfs), "modified_at": None,
                "age_days": None}
    # ReverseHunter is stateless: no database or reports folder of its own.
    return {"kind": "stateless", "path": "", "exists": True,
            "size_bytes": None, "modified_at": None, "age_days": None}


def suite_health(status_fn=None, installation_fn=None) -> dict:
    """Aggregate local health. Injectable probes keep tests synthetic."""
    if status_fn is None or installation_fn is None:
        from . import installer, manager
        status_fn = status_fn or manager.status
        installation_fn = installation_fn or installer.installation_status
    try:
        manifest = load_manifest()
    except Exception as error:  # ManifestError or unreadable file
        manifest = {"suite_version": None, "applications": {}}
        manifest_error = str(error)
    else:
        manifest_error = ""
    suite_version = read_installed_version(
        Path(__file__).resolve().parents[1])
    apps, warnings = [], []

    def warn(app: str, code: str, detail: str = "") -> None:
        warnings.append({"app": app, "code": code, "detail": detail})

    if manifest_error:
        warn("HunterSuite", "manifest_error", manifest_error)
    elif suite_version and manifest.get("suite_version") != suite_version:
        warn("HunterSuite", "suite_version_mismatch",
             f"VERSION {suite_version} vs manifest "
             f"{manifest.get('suite_version')}")
    for name, port in APPS.items():
        pin = manifest.get("applications", {}).get(name, {})
        try:
            installation = installation_fn(name)
        except Exception as error:
            installation = {"state": "unknown", "installed_version": None,
                            "matches_pin": None}
            warn(name, "installation_check_failed", str(error)[:200])
        try:
            state = status_fn(name)
        except Exception as error:
            state = {"running": False, "port_busy": False, "managed": False,
                     "started_at": ""}
            warn(name, "status_check_failed", str(error)[:200])
        data = _app_data(name)
        entry = {
            "app": name, "port": port,
            "pinned_version": pin.get("version"),
            "installed_version": installation.get("installed_version"),
            "matches_pin": installation.get("matches_pin"),
            "installation_state": installation.get("state"),
            "running": bool(state.get("running")),
            "port_busy": bool(state.get("port_busy")),
            "managed": bool(state.get("managed")),
            "started_at": state.get("started_at", ""),
            "data": data,
        }
        apps.append(entry)
        if entry["installation_state"] == "missing":
            warn(name, "not_installed")
        elif entry["installation_state"] == "needs_environment":
            warn(name, "needs_environment")
        elif entry["installation_state"] == "conflict":
            warn(name, "installation_conflict")
        if entry["matches_pin"] is False:
            warn(name, "version_drift",
                 f"installed {entry['installed_version']} vs pinned "
                 f"{entry['pinned_version']}")
        elif (entry["matches_pin"] is None
              and entry["installation_state"] not in (None, "missing")):
            warn(name, "provenance_unverified")
        if entry["port_busy"] and not entry["running"]:
            warn(name, "port_busy_not_running", f"127.0.0.1:{port}")
        if (data["kind"] in ("database", "dataset")
                and entry["installation_state"] == "ready"
                and not data["exists"]):
            warn(name, "data_missing", data["path"])
        if (data.get("size_bytes") or 0) > DB_LARGE_BYTES:
            warn(name, "data_large", f"{data['size_bytes']} bytes")
        if (name == "APTHunter" and data["exists"]
                and (data.get("age_days") or 0) > DATASET_STALE_DAYS):
            warn(name, "dataset_stale", f"{data['age_days']} days")
    exchange = _exchange_info()
    if exchange.get("pending_deliveries"):
        warn("HunterSuite", "pending_deliveries",
             str(exchange["pending_deliveries"]))
    if exchange.get("error_deliveries"):
        warn("HunterSuite", "delivery_errors",
             str(exchange["error_deliveries"]))
    return {
        "suite_version": suite_version,
        "manifest_suite_version": manifest.get("suite_version"),
        "apps": apps,
        "exchange": exchange,
        "collector": _collector_info(),
        "warnings": warnings,
        "checked_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds").replace("+00:00", "Z"),
        "note": ("Local read-only snapshot; a warning is a prompt to look, "
                 "not proof of breakage. No network request was made."),
    }


def _version_tuple(value: str) -> tuple | None:
    parts = str(value or "").strip().lstrip("v").split(".")
    try:
        return tuple(int(part) for part in parts)
    except ValueError:
        return None


def check_latest_release(current_version: str | None = None,
                         fetcher=None) -> dict:
    """Explicit, user-triggered check for a newer HunterSuite release.

    ``fetcher(url) -> dict`` is injectable for tests; the default performs
    one HTTPS GET to the GitHub releases API. Failures are reported, never
    hidden behind a stale "up to date".
    """
    current = current_version or read_installed_version(
        Path(__file__).resolve().parents[1])
    result = {"current": current, "latest": None,
              "update_available": False, "url": "", "error": ""}
    try:
        if fetcher is not None:
            payload = fetcher(RELEASE_API)
        else:
            request = urllib.request.Request(
                RELEASE_API,
                headers={"Accept": "application/vnd.github+json",
                         "User-Agent": "HunterSuite-health-check"})
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read(1_000_000)
                                     .decode("utf-8"))
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"[:300]
        return result
    tag = str(payload.get("tag_name") or "") if isinstance(payload, dict) \
        else ""
    latest = tag.lstrip("v")
    result["latest"] = latest or None
    result["url"] = str(payload.get("html_url") or "") \
        if isinstance(payload, dict) else ""
    current_tuple, latest_tuple = _version_tuple(current or ""), \
        _version_tuple(latest)
    if current_tuple and latest_tuple:
        result["update_available"] = latest_tuple > current_tuple
    elif not latest:
        result["error"] = "Release response carried no tag_name"
    return result
