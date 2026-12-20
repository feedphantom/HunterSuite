"""Offline tests for install.py: plan/dry-run, dirty checkouts, manifest pins.

No network, no real git/pip: a fake runner simulates clone/venv/pip and the
verification commands, and records every command it was asked to run.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("bootstrap_install", ROOT / "install.py")
install = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = install
_spec.loader.exec_module(install)


def manifest_fixture(suite_version="9.9.9", **overrides):
    applications = {}
    for name in install.APPLICATIONS:
        version = overrides.get(name, "1.0.0")
        applications[name] = {
            "repository": f"https://github.com/feedphantom/{name}.git",
            "tag": f"v{version}", "tag_published": True, "version": version}
    return {"schema": install.SCHEMA, "suite_version": suite_version,
            "applications": applications}


class FakeRunner:
    """Simulates git clone/status, venv, pip and the hunter CLI offline."""

    def __init__(self, manifest, dirty=None, update_available=False):
        self.manifest = manifest
        self.dirty = dirty or {}  # tool name -> porcelain output
        self.update_available = update_available
        self.commands = []

    def versions(self):
        result = {"HunterSuite": self.manifest["suite_version"]}
        result.update({name: entry["version"]
                       for name, entry in self.manifest["applications"].items()})
        return result

    def __call__(self, command, *, cwd, env, capture=False):
        self.commands.append(command)
        joined = " ".join(command)
        if "status" in command and "--porcelain" in command:
            target = Path(command[command.index("-C") + 1])
            return subprocess.CompletedProcess(
                command, 0, stdout=self.dirty.get(target.name, ""), stderr="")
        if "clone" in command:
            checkout = Path(command[-1])
            repo = next(part for part in command if part.endswith(".git"))
            name = repo.rsplit("/", 1)[-1].removesuffix(".git")
            checkout.mkdir(parents=True)
            (checkout / "app.py").write_text("# fixture\n", encoding="utf-8")
            (checkout / "requirements.txt").write_text("# fixture\n", encoding="utf-8")
            if name == "InfoHunter":
                (checkout / "requirements-osint-tools.txt").write_text(
                    "# fixture\n", encoding="utf-8")
                (checkout / "requirements-pdf.txt").write_text(
                    "# fixture\n", encoding="utf-8")
            (checkout / "VERSION").write_text(self.versions()[name] + "\n",
                                              encoding="utf-8")
            if name == "HunterSuite":
                (checkout / "hunter.py").write_text("# fixture\n", encoding="utf-8")
                cli = checkout / "huntersuite"
                cli.mkdir()
                (cli / "cli.py").write_text(
                    'add_parser("update")\n' if self.update_available else "# no update\n",
                    encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if command[1:3] == ["-m", "venv"]:
            python = Path(command[-1]) / (
                "Scripts/python.exe" if os.name == "nt" else "bin/python")
            python.parent.mkdir(parents=True, exist_ok=True)
            python.write_bytes(b"fixture, not an executable")
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if "estado" in joined:
            return subprocess.CompletedProcess(command, 0, stdout="{}", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    def mutating(self):
        return [command for command in self.commands
                if "clone" in command or "venv" in command or "pip" in command]


class BootstrapInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.dest = self.base / "hunter-suite"
        self.manifest = manifest_fixture(InfoHunter="2.3.4")
        self.manifest_path = self.base / "suite_versions.json"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        self.lines = []

    def run_main(self, runner, *extra):
        return install.main(
            ["--dest", str(self.dest), "--manifest", str(self.manifest_path), *extra],
            runner=runner, script_dir=self.base, log=self.lines.append)

    def seed_checkout(self, name, version, git=True):
        target = self.dest / name
        target.mkdir(parents=True)
        (target / "app.py").write_text("# fixture\n", encoding="utf-8")
        (target / "requirements.txt").write_text("# fixture\n", encoding="utf-8")
        (target / "VERSION").write_text(version + "\n", encoding="utf-8")
        if git:
            (target / ".git").mkdir()
        return target

    def test_embedded_manifest_matches_repository_manifest(self):
        manifest, source = install.load_manifest(script_dir=ROOT)
        self.assertEqual(source, str(ROOT / "suite_versions.json"))
        self.assertEqual(install.EMBEDDED_MANIFEST["suite_version"],
                         manifest["suite_version"])
        self.assertEqual(install.EMBEDDED_MANIFEST["applications"],
                         manifest["applications"])
        version_file = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(manifest["suite_version"], version_file)

    def test_versions_come_from_manifest_fixture(self):
        plans = install.build_plans(self.manifest, self.dest)
        by_name = {plan.name: plan for plan in plans}
        self.assertEqual(len(plans), 7)
        self.assertEqual((by_name["HunterSuite"].version, by_name["HunterSuite"].tag),
                         ("9.9.9", "v9.9.9"))
        self.assertEqual((by_name["InfoHunter"].version, by_name["InfoHunter"].tag),
                         ("2.3.4", "v2.3.4"))
        self.assertEqual(by_name["InfoHunter"].target, self.dest / "InfoHunter")

    def test_invalid_manifests_are_rejected(self):
        bad = manifest_fixture()
        bad["applications"]["InfoHunter"]["tag"] = "main"
        with self.assertRaises(install.InstallError):
            install.validate_manifest(bad, "fixture")
        bad = manifest_fixture()
        del bad["applications"]["CaseHunter"]
        with self.assertRaises(install.InstallError):
            install.validate_manifest(bad, "fixture")

    def test_unpublished_pin_is_a_conflict_never_a_default_branch_clone(self):
        manifest = manifest_fixture()
        manifest["applications"]["WatchHunter"]["tag_published"] = False
        plans = install.build_plans(manifest, self.dest)
        watch = next(plan for plan in plans if plan.name == "WatchHunter")
        self.assertEqual(watch.action, "conflict")
        self.assertIn("default branch", watch.detail)

    def test_dry_run_prints_plan_and_touches_nothing(self):
        runner = FakeRunner(self.manifest)
        code = self.run_main(runner, "--dry-run")
        self.assertEqual(code, 0)
        self.assertFalse(self.dest.exists())
        self.assertEqual(runner.mutating(), [])
        output = "\n".join(self.lines)
        for name in ("HunterSuite", *install.APPLICATIONS):
            self.assertIn(name, output)
        self.assertIn("v2.3.4", output)
        self.assertIn("Dry run: nothing was written.", output)

    def test_dirty_checkout_is_reported_and_never_touched(self):
        target = self.seed_checkout("InfoHunter", "2.3.4")
        (target / "local.txt").write_text("mine\n", encoding="utf-8")
        runner = FakeRunner(self.manifest,
                            dirty={"InfoHunter": " M app.py\n?? local.txt\n"})
        code = self.run_main(runner)
        self.assertEqual(code, 1)
        self.assertEqual((target / "local.txt").read_text(encoding="utf-8"), "mine\n")
        self.assertFalse((target / ".venv").exists())
        self.assertFalse(any("InfoHunter" in " ".join(command) and "clone" in command
                             for command in runner.commands))
        self.assertIn("dirty", "\n".join(self.lines))

    def test_version_mismatch_checkout_is_a_conflict(self):
        self.seed_checkout("CaseHunter", "0.0.1")
        runner = FakeRunner(self.manifest)
        code = self.run_main(runner, "--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("VERSION='0.0.1'", "\n".join(self.lines))
        self.assertEqual(runner.mutating(), [])

    def test_full_install_then_idempotent_rerun(self):
        runner = FakeRunner(self.manifest, update_available=True)
        self.assertEqual(self.run_main(runner), 0)
        clones = [command for command in runner.commands if "clone" in command]
        self.assertEqual(len(clones), 7)
        for command in clones:  # every clone is by pinned tag, never a branch
            self.assertIn("--branch", command)
            self.assertTrue(command[command.index("--branch") + 1].startswith("v"))
        pip = [command for command in runner.commands if "pip" in command]
        info_pip = next(command for command in pip
                        if any("InfoHunter" in part for part in command))
        self.assertTrue(any(part.endswith("requirements-osint-tools.txt")
                            for part in info_pip))
        self.assertTrue(any(part.endswith("requirements-pdf.txt") for part in info_pip))
        launcher = self.dest / "hunter"
        self.assertIn("HunterSuite", launcher.read_text(encoding="utf-8"))
        self.assertTrue((self.dest / "hunter.cmd").is_file())
        record = json.loads((self.dest / "InfoHunter" / ".hunter-install.json")
                            .read_text(encoding="utf-8"))
        self.assertEqual(record["installed_ref"], "v2.3.4")
        self.assertFalse(record["fallback"])
        self.assertIn("`hunter update` (offline): exit 0", "\n".join(self.lines))
        # Re-run: everything reused, no clone and no pip (stamp matches).
        rerun = FakeRunner(self.manifest, update_available=True)
        self.lines.clear()
        self.assertEqual(self.run_main(rerun), 0)
        self.assertEqual(rerun.mutating(), [])
        self.assertIn("already installed", "\n".join(self.lines))

    def test_verify_notes_when_pinned_suite_has_no_update_command(self):
        runner = FakeRunner(self.manifest, update_available=False)
        self.assertEqual(self.run_main(runner), 0)
        self.assertIn("not in the pinned HunterSuite yet", "\n".join(self.lines))

    def test_foreign_launcher_is_not_overwritten(self):
        self.dest.mkdir(parents=True)
        (self.dest / "hunter").write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
        runner = FakeRunner(self.manifest)
        self.assertEqual(self.run_main(runner), 1)
        self.assertIn("echo mine", (self.dest / "hunter").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
