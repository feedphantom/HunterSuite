"""hunter update: local pins vs installed, --check via fake fetcher only."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from huntersuite import cli
from huntersuite import update as update_module
from huntersuite.update import (
    UpdateError,
    apply_pin_updates,
    fetch_latest_release,
    parse_shared_pin,
    plan_pin_updates,
    update_report,
)
from huntersuite.versions import MANIFEST_PATH, load_manifest, pinned

ROOT = Path(__file__).resolve().parents[1]


def bump(version):
    major, minor, patch = (int(part) for part in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def release_payload(tag):
    return {"tag_name": tag, "html_url": f"https://example.test/{tag}",
            "draft": False, "prerelease": False}


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class UpdateReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apps = Path(self.tmp.name) / "apps"
        self.manifest = Path(self.tmp.name) / "suite_versions.json"
        shutil.copy(MANIFEST_PATH, self.manifest)

    def install(self, name, version):
        tool = self.apps / name
        tool.mkdir(parents=True)
        (tool / "app.py").write_text("# synthetic\n", encoding="utf-8")
        if version is not None:
            (tool / "VERSION").write_text(version + "\n", encoding="utf-8")
        return tool

    def report(self, **kwargs):
        kwargs.setdefault("manifest_path", self.manifest)
        kwargs.setdefault("apps_root_path", self.apps)
        return update_report(**kwargs)

    def test_local_report_never_touches_network(self):
        self.install("InfoHunter", pinned("InfoHunter")["version"])
        self.install("WatchHunter", "0.0.1")  # below any real pin
        self.install("CaseHunter", bump(pinned("CaseHunter")["version"]))
        self.install("APTHunter", None)  # present, no VERSION
        def forbidden(url):
            raise AssertionError(f"network used without --check: {url}")
        report = self.report(fetcher=forbidden)
        self.assertFalse(report["network"])
        rows = {row["name"]: row for row in report["tools"]}
        self.assertEqual(rows["InfoHunter"]["status"], "up_to_date")
        self.assertEqual(rows["InfoHunter"]["commands"], [])
        self.assertEqual(rows["WatchHunter"]["status"], "outdated")
        self.assertEqual(rows["CaseHunter"]["status"], "ahead")
        self.assertEqual(rows["CaseHunter"]["commands"], [])
        self.assertEqual(rows["APTHunter"]["status"], "unknown")
        self.assertEqual(rows["DetectionHunter"]["status"], "missing")
        self.assertTrue(report["update_available"])
        # Outdated/missing rows carry exact by-hand commands to the pin.
        watch = "\n".join(rows["WatchHunter"]["commands"])
        self.assertIn("git -C", watch)
        self.assertIn(f"tag v{pinned('WatchHunter')['version']}", watch)
        self.assertIn("pip install -r", watch)
        detection = "\n".join(rows["DetectionHunter"]["commands"])
        self.assertIn("git clone --depth 1 --branch "
                      f"v{pinned('DetectionHunter')['version']} "
                      "https://github.com/feedphantom/DetectionHunter.git",
                      detection)
        # hunter-shared pin is read locally; no latest without --check.
        self.assertEqual(report["hunter_shared"]["pinned_version"],
                         parse_shared_pin(ROOT)["pinned_version"])
        self.assertIsNone(report["hunter_shared"]["latest_version"])

    def test_all_at_pin_is_up_to_date(self):
        for name in ("APTHunter", "CaseHunter", "DetectionHunter",
                     "InfoHunter", "ReverseHunter", "WatchHunter"):
            self.install(name, pinned(name)["version"])
        report = self.report()
        self.assertFalse(report["update_available"])
        self.assertEqual(report["summary"]["up_to_date"], 6)

    def fake_fetcher(self, newer=(), failing=(), older=()):
        def fetch(url):
            name = url.rstrip("/").split("/")[-3]
            if name in failing:
                raise OSError("synthetic offline")
            pin = pinned(name)["version"] if name in (
                "APTHunter", "CaseHunter", "DetectionHunter", "InfoHunter",
                "ReverseHunter", "WatchHunter") else None
            if name == "HunterSuite":
                pin = load_manifest(self.manifest)["suite_version"]
            if name == "hunter-shared":
                pin = parse_shared_pin(ROOT)["pinned_version"]
            version = bump(pin) if name in newer else \
                "0.0.1" if name in older else pin
            return release_payload(f"v{version}")
        return fetch

    def test_check_reports_newer_release_and_errors_honestly(self):
        for name in ("APTHunter", "CaseHunter", "DetectionHunter",
                     "InfoHunter", "ReverseHunter", "WatchHunter"):
            self.install(name, pinned(name)["version"])
        report = self.report(
            check=True,
            fetcher=self.fake_fetcher(newer=("InfoHunter", "hunter-shared"),
                                      failing=("WatchHunter",)))
        rows = {row["name"]: row for row in report["tools"]}
        self.assertTrue(report["network"])
        self.assertTrue(rows["InfoHunter"]["pin_outdated"])
        self.assertEqual(rows["InfoHunter"]["latest_version"],
                         bump(pinned("InfoHunter")["version"]))
        # A failed check is an error, never "up to date".
        self.assertIn("synthetic offline", rows["WatchHunter"]["check_error"])
        self.assertIsNone(rows["WatchHunter"]["latest_version"])
        self.assertEqual(report["hunter_shared"]["status"], "outdated")
        self.assertEqual(report["hunter_shared"]["commands"], [])
        self.assertTrue(report["update_available"])
        # Partial data refuses to plan pin writes.
        with self.assertRaises(UpdateError):
            plan_pin_updates(report)
        # Pin ahead of the latest published release (tag without a
        # GitHub Release, as hunter-shared v0.3.0 is today): noted,
        # never treated as outdated or downgraded.
        report = self.report(check=True,
                             fetcher=self.fake_fetcher(older=("InfoHunter",)))
        row = {r["name"]: r for r in report["tools"]}["InfoHunter"]
        self.assertFalse(row["pin_outdated"])
        self.assertTrue(any("por delante" in note for note in row["notes"]))
        self.assertEqual(plan_pin_updates(report), [])

    def test_fetch_rejects_unstable_or_malformed_tags(self):
        for payload in ({"tag_name": "v1.2", "draft": False,
                         "prerelease": False},
                        {"tag_name": "release-1", "draft": False,
                         "prerelease": False},
                        {"tag_name": "v9.9.9", "draft": False,
                         "prerelease": True},
                        {"tag_name": "v9.9.9", "draft": True,
                         "prerelease": False},
                        {"draft": False, "prerelease": False}):
            result = fetch_latest_release(
                "InfoHunter", fetcher=lambda url, p=payload: p)
            self.assertIsNone(result["latest_version"])
            self.assertTrue(result["check_error"])

    def test_write_pins_only_upgrades_verified_tags(self):
        for name in ("APTHunter", "CaseHunter", "DetectionHunter",
                     "InfoHunter", "ReverseHunter", "WatchHunter"):
            self.install(name, pinned(name)["version"])
        report = self.report(check=True,
                             fetcher=self.fake_fetcher(newer=("InfoHunter",)))
        changes = plan_pin_updates(report)
        self.assertEqual(changes, [{
            "name": "InfoHunter", "from": pinned("InfoHunter")["version"],
            "to": bump(pinned("InfoHunter")["version"])}])
        before = load_manifest(self.manifest)
        applied = apply_pin_updates(changes, self.manifest,
                                    today="2026-12-20")
        self.assertEqual(applied, changes)
        after = load_manifest(self.manifest)
        entry = after["applications"]["InfoHunter"]
        self.assertEqual(entry["version"], changes[0]["to"])
        self.assertEqual(entry["tag"], f"v{changes[0]['to']}")
        self.assertTrue(entry["tag_published"])
        for name in before["applications"]:
            if name != "InfoHunter":
                self.assertEqual(after["applications"][name],
                                 before["applications"][name])
        self.assertTrue(any("hunter update --check --write-pins" in note
                            and "2026-12-20" in note
                            for note in after["notes"]))
        # Downgrades and no-op writes are refused / empty.
        with self.assertRaises(UpdateError):
            apply_pin_updates([{"name": "InfoHunter",
                                "from": entry["version"], "to": "0.0.1"}],
                              self.manifest)
        self.assertEqual(apply_pin_updates([], self.manifest), [])
        self.assertEqual(load_manifest(self.manifest), after)


class UpdateCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.apps = root / "apps"
        self.manifest = root / "suite_versions.json"
        shutil.copy(MANIFEST_PATH, self.manifest)
        for name in ("APTHunter", "CaseHunter", "DetectionHunter",
                     "InfoHunter", "ReverseHunter", "WatchHunter"):
            tool = self.apps / name
            tool.mkdir(parents=True)
            (tool / "app.py").write_text("# synthetic\n", encoding="utf-8")
            (tool / "VERSION").write_text(
                pinned(name)["version"] + "\n", encoding="utf-8")
        patcher = mock.patch.dict(os.environ, {
            "HUNTER_SUITE_APPS_ROOT": str(self.apps),
            "HUNTER_SUITE_DIR": str(root / "suite-data")})
        patcher.start()
        self.addCleanup(patcher.stop)
        manifest_patch = mock.patch.object(
            update_module, "MANIFEST_PATH", self.manifest)
        manifest_patch.start()
        self.addCleanup(manifest_patch.stop)
        # update_report/apply_pin_updates resolve MANIFEST_PATH in the
        # versions module; patch that binding too.
        versions_patch = mock.patch(
            "huntersuite.versions.MANIFEST_PATH", self.manifest)
        versions_patch.start()
        self.addCleanup(versions_patch.stop)

    def latest_map(self, newer=()):
        latest = {}
        for name in ("APTHunter", "CaseHunter", "DetectionHunter",
                     "InfoHunter", "ReverseHunter", "WatchHunter",
                     "HunterSuite", "hunter-shared"):
            if name == "HunterSuite":
                pin = load_manifest(self.manifest)["suite_version"]
            elif name == "hunter-shared":
                pin = parse_shared_pin(ROOT)["pinned_version"]
            else:
                pin = pinned(name)["version"]
            version = bump(pin) if name in newer else pin
            latest[name] = {"latest_version": version,
                            "latest_tag": f"v{version}",
                            "latest_url": f"https://example.test/v{version}",
                            "check_error": ""}
        return latest

    def test_update_local_json_exit_zero_when_at_pin(self):
        with mock.patch.object(cli, "fetch_all_latest",
                               side_effect=AssertionError("network")):
            code, out, _ = run(["update", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertFalse(report["network"])
        self.assertFalse(report["update_available"])

    def test_update_outdated_exit_one_with_commands(self):
        (self.apps / "WatchHunter" / "VERSION").write_text(
            "0.0.1\n", encoding="utf-8")
        code, out, _ = run(["actualizar"])
        self.assertEqual(code, 1)
        self.assertIn("DESACTUALIZADA", out)
        self.assertIn("La CLI no descarga ni instala nada", out)
        self.assertIn(f"tag v{pinned('WatchHunter')['version']}", out)

    def test_write_pins_requires_check(self):
        code, _, err = run(["update", "--write-pins"])
        self.assertEqual(code, 2)
        self.assertIn("--write-pins exige --check", err)
        code, _, err = run(["update", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("--dry-run", err)

    def test_check_write_pins_dry_run_then_real(self):
        latest = self.latest_map(newer=("InfoHunter",))
        with mock.patch.object(cli, "fetch_all_latest", return_value=latest):
            code, out, _ = run(["update", "--check", "--write-pins",
                                "--dry-run", "--json"])
        report = json.loads(out)
        self.assertEqual(len(report["pin_changes_planned"]), 1)
        self.assertEqual(report["pins_written"], [])
        self.assertEqual(load_manifest(self.manifest)["applications"]
                         ["InfoHunter"]["version"],
                         pinned("InfoHunter")["version"])
        new_version = bump(pinned("InfoHunter")["version"])
        with mock.patch.object(cli, "fetch_all_latest", return_value=latest):
            code, out, _ = run(["update", "--check", "--write-pins"])
        # Checkout is now behind the refreshed pin: still exit 1, and
        # the printed commands target the new pin.
        self.assertEqual(code, 1)
        self.assertIn("Pins refrescados", out)
        self.assertIn(f"tag v{new_version}", out)
        entry = load_manifest(self.manifest)["applications"]["InfoHunter"]
        self.assertEqual(entry["version"], new_version)
        self.assertTrue(entry["tag_published"])

    def test_help_lists_update(self):
        code, out, _ = run([])
        self.assertEqual(code, 2)
        self.assertIn("update", out)


if __name__ == "__main__":
    unittest.main()
