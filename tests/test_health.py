import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from huntersuite.config import APPS
from huntersuite.health import check_latest_release, suite_health


def _status(running=()):
    return lambda name: {"running": name in running,
                         "port_busy": name in running,
                         "managed": name in running, "started_at": ""}


def _installation(state="ready", matches=True, version=None):
    def probe(name):
        return {"state": state, "matches_pin": matches,
                "installed_version": version}
    return probe


class SuiteHealthTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        env = patch.dict(os.environ, {
            "HUNTER_SUITE_APPS_ROOT": str(self.root / "apps"),
            "HUNTER_SUITE_DIR": str(self.root / "suite-data"),
        })
        env.start()
        self.addCleanup(env.stop)
        for name in APPS:
            (self.root / "apps" / name).mkdir(parents=True)

    def test_healthy_suite_has_no_warnings(self):
        # Data files present for the database/dataset apps.
        for name, filename in (("WatchHunter", "watchhunter.db"),
                               ("DetectionHunter", "history.sqlite3"),
                               ("CaseHunter", "casehunter.db")):
            folder = self.root / "apps" / name / "data"
            folder.mkdir()
            (folder / filename).write_bytes(b"synthetic")
        apt = self.root / "apps" / "APTHunter" / "data"
        apt.mkdir()
        (apt / "enterprise-attack.json").write_text("{}", encoding="utf-8")
        report = suite_health(status_fn=_status(),
                              installation_fn=_installation())
        self.assertEqual(report["warnings"], [])
        self.assertEqual(len(report["apps"]), len(APPS))
        self.assertTrue(report["suite_version"])
        self.assertIn("No network request", report["note"])

    def test_drift_missing_and_port_warnings(self):
        def installation(name):
            if name == "InfoHunter":
                return {"state": "missing", "matches_pin": None,
                        "installed_version": None}
            if name == "CaseHunter":
                return {"state": "ready", "matches_pin": False,
                        "installed_version": "9.9.9"}
            return {"state": "ready", "matches_pin": None,
                    "installed_version": "0.2.0"}

        def status(name):
            return {"running": False, "port_busy": name == "WatchHunter",
                    "managed": False, "started_at": ""}

        report = suite_health(status_fn=status, installation_fn=installation)
        codes = {(w["app"], w["code"]) for w in report["warnings"]}
        self.assertIn(("InfoHunter", "not_installed"), codes)
        self.assertIn(("CaseHunter", "version_drift"), codes)
        self.assertIn(("WatchHunter", "port_busy_not_running"), codes)
        self.assertIn(("APTHunter", "provenance_unverified"), codes)
        # Ready apps without their database/dataset are flagged too.
        self.assertIn(("CaseHunter", "data_missing"), codes)
        self.assertIn(("APTHunter", "data_missing"), codes)

    def test_exchange_and_collector_counts_are_read_only(self):
        suite_data = self.root / "suite-data"
        suite_data.mkdir()
        db = sqlite3.connect(suite_data / "exchange.sqlite3")
        db.execute("CREATE TABLE search_items (id TEXT)")
        db.execute("INSERT INTO search_items VALUES ('a'), ('b')")
        db.execute("CREATE TABLE deliveries (status TEXT, created_at TEXT)")
        db.execute("INSERT INTO deliveries VALUES"
                   " ('pending', '2026-12-18T00:00:00Z'),"
                   " ('error', '2026-12-17T00:00:00Z')")
        db.commit()
        db.close()
        watch = self.root / "apps" / "WatchHunter" / "data"
        watch.mkdir()
        db = sqlite3.connect(watch / "watchhunter.db")
        db.execute("CREATE TABLE alerts (id TEXT, last_seen TEXT)")
        db.execute("INSERT INTO alerts VALUES"
                   " ('1', '2026-12-18T08:00:00Z')")
        db.commit()
        db.close()
        report = suite_health(status_fn=_status(),
                              installation_fn=_installation())
        self.assertEqual(report["exchange"]["index_records"], 2)
        self.assertEqual(report["exchange"]["pending_deliveries"], 1)
        self.assertEqual(report["exchange"]["error_deliveries"], 1)
        self.assertEqual(report["collector"]["alerts"], 1)
        self.assertEqual(report["collector"]["last_alert_at"],
                         "2026-12-18T08:00:00Z")
        codes = {w["code"] for w in report["warnings"]}
        self.assertIn("pending_deliveries", codes)
        self.assertIn("delivery_errors", codes)

    def test_release_check_with_injected_fetcher(self):
        newer = check_latest_release(
            "0.2.0", fetcher=lambda url: {
                "tag_name": "v0.3.0",
                "html_url": "https://example.test/releases/v0.3.0"})
        self.assertTrue(newer["update_available"])
        self.assertEqual(newer["latest"], "0.3.0")
        same = check_latest_release(
            "0.2.0", fetcher=lambda url: {"tag_name": "v0.2.0"})
        self.assertFalse(same["update_available"])
        older = check_latest_release(
            "1.0.0", fetcher=lambda url: {"tag_name": "v0.2.0"})
        self.assertFalse(older["update_available"])

    def test_release_check_failure_is_reported_not_hidden(self):
        def broken(url):
            raise OSError("no network in tests")
        result = check_latest_release("0.2.0", fetcher=broken)
        self.assertFalse(result["update_available"])
        self.assertIn("no network", result["error"])
        empty = check_latest_release("0.2.0", fetcher=lambda url: {})
        self.assertTrue(empty["error"])


if __name__ == "__main__":
    unittest.main()
