"""Offline installer checks: no repository downloads or package installations."""
import ctypes
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from huntersuite import installer
from huntersuite.config import APPS
from huntersuite.versions import pinned


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.temp = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.base = self.temp / "applications"
        self.stack.enter_context(patch.dict(os.environ, {
            "HUNTER_SUITE_APPS_ROOT": str(self.base),
            "HUNTER_SUITE_DIR": str(self.temp / "suite"),
        }))
        self.git = self.stack.enter_context(patch("huntersuite.installer.shutil.which", return_value="fixture-git"))
        self.run = self.stack.enter_context(patch("huntersuite.installer._run", side_effect=self.fake_run))

    def source(self, name="InfoHunter", ready=False):
        target = self.base / name
        target.mkdir(parents=True, exist_ok=True)
        (target / "app.py").write_text("# fixture only", encoding="utf-8")
        (target / "requirements.txt").write_text("# fixture only", encoding="utf-8")
        if ready:
            self.make_python(target / ".venv")
        return target

    def make_python(self, environment):
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python.parent.mkdir(parents=True, exist_ok=True)
        python.write_bytes(b"fixture, not an executable")
        return python

    def fake_run(self, command, **kwargs):
        if "clone" in command:
            checkout = Path(command[-1])
            checkout.mkdir(parents=True)
            (checkout / "app.py").write_text("# downloaded fixture", encoding="utf-8")
            (checkout / "requirements.txt").write_text("# fixture dependencies", encoding="utf-8")
            repo = next(part for part in command if part.endswith(".git"))
            name = repo.rsplit("/", 1)[-1].removesuffix(".git")
            (checkout / "VERSION").write_text(pinned(name)["version"] + "\n", encoding="utf-8")
        elif command[1:3] == ["-m", "venv"]:
            self.make_python(Path(command[-1]))

    def test_reversehunter_is_registered_for_download_and_launch(self):
        self.assertEqual(APPS['ReverseHunter'], 8513)
        self.assertEqual(len(set(APPS.values())), len(APPS), 'Suite ports must stay unique')
        self.assertEqual(installer.APP_REPOSITORIES['ReverseHunter'],
                         'https://github.com/feedphantom/ReverseHunter.git')
        state = installer.installation_status('ReverseHunter')
        self.assertEqual(state['state'], 'missing')
        self.assertTrue(state['path'].endswith('ReverseHunter'))

    def test_ready_local_checkout_never_downloads_or_runs_pip(self):
        target = self.source(ready=True)
        before = (target / "app.py").read_bytes()
        state = installer.prepare("InfoHunter")
        self.assertEqual(state["state"], "ready")
        self.assertTrue(state["ready"])
        self.assertEqual((target / "app.py").read_bytes(), before)
        self.run.assert_not_called()
        self.git.assert_not_called()

    def test_missing_source_downloads_pinned_tag_then_local_environment(self):
        progress = Mock()
        state = installer.prepare("InfoHunter", progress=progress)
        self.assertTrue(state["ready"])
        self.assertEqual(state["path"], str((self.base / "InfoHunter").resolve()))
        self.assertFalse((self.base / "InfoHunter" / ".venv" / installer.PENDING).exists())
        self.assertEqual(len(self.run.call_args_list), 3)
        clone, venv, pip = self.run.call_args_list
        self.assertIn("--depth", clone.args[0])
        self.assertIn("1", clone.args[0])
        self.assertEqual(clone.args[0][clone.args[0].index("--branch") + 1],
                         pinned("InfoHunter")["tag"])
        self.assertIn("https://github.com/feedphantom/InfoHunter.git", clone.args[0])
        self.assertIn("credential.helper=", clone.args[0])
        self.assertEqual(clone.kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(clone.kwargs["env"]["GCM_INTERACTIVE"], "Never")
        self.assertEqual(clone.kwargs["env"]["GIT_ASKPASS"], "")
        self.assertEqual(venv.args[0][1:3], ["-m", "venv"])
        python = (self.base / "InfoHunter" / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")).resolve()
        self.assertEqual(pip.args[0][:5], [str(python), "-m", "pip", "install", "-r"])
        self.assertEqual(pip.kwargs["env"]["VIRTUAL_ENV"], str(python.parent.parent))
        self.assertIsInstance(clone.kwargs["lock_fd"], int)
        self.assertEqual({call.kwargs["lock_fd"] for call in self.run.call_args_list}, {clone.kwargs["lock_fd"]})
        self.assertEqual(progress.call_count, 5)
        self.assertFalse(list(self.base.glob(".hunter-download-*")))
        self.assertEqual(state["pinned_version"], pinned("InfoHunter")["version"])
        self.assertEqual(state["installed_version"], pinned("InfoHunter")["version"])
        self.assertTrue(state["matches_pin"])
        self.assertFalse(state["install_record"]["fallback"])
        self.assertEqual(state["install_record"]["installed_ref"], pinned("InfoHunter")["tag"])

    def test_unpublished_pinned_tag_falls_back_honestly_to_default_branch(self):
        calls = []
        def fail_pinned(command, **kwargs):
            calls.append(command)
            if "clone" in command and "--branch" in command:
                raise installer.InstallError("fixture: remote branch not found")
            if "clone" in command:
                checkout = Path(command[-1])
                checkout.mkdir(parents=True)
                (checkout / "app.py").write_text("# fixture", encoding="utf-8")
                (checkout / "requirements.txt").write_text("# fixture", encoding="utf-8")
                # Same VERSION as the pin: still not the pinned code.
                (checkout / "VERSION").write_text(pinned("InfoHunter")["version"], encoding="utf-8")
                return
            self.fake_run(command, **kwargs)
        self.run.side_effect = fail_pinned
        progress = Mock()
        unpublished = {**pinned("InfoHunter"), "tag_published": False}
        with patch("huntersuite.installer.pinned", return_value=unpublished):
            state = installer.prepare("InfoHunter", progress=progress)
        self.assertTrue(state["ready"])
        clones = [c for c in calls if "clone" in c]
        self.assertEqual(len(clones), 2)
        self.assertIn("--branch", clones[0])
        self.assertNotIn("--branch", clones[1])
        self.assertTrue(state["install_record"]["fallback"])
        self.assertEqual(state["install_record"]["installed_ref"], "default-branch")
        self.assertIn("not published yet", state["install_record"]["fallback_reason"])
        self.assertFalse(state["matches_pin"])
        warnings = [call.args[1] for call in progress.call_args_list]
        self.assertTrue(any("not the pinned/tested combination" in w for w in warnings), warnings)

    def test_published_pinned_tag_failure_never_falls_back_silently(self):
        published = {**pinned("InfoHunter"), "tag_published": True}
        with patch("huntersuite.installer.pinned", return_value=published):
            self.run.side_effect = installer.InstallError("fixture clone failure")
            with self.assertRaisesRegex(installer.InstallError, "not silently replaced"):
                installer.prepare("InfoHunter")
        self.assertEqual(len(self.run.call_args_list), 1)
        self.assertFalse((self.base / "InfoHunter").exists())

    def test_pinned_tag_with_mismatched_version_file_is_not_published(self):
        def wrong_version(command, **kwargs):
            self.fake_run(command, **kwargs)
            if "clone" in command:
                (Path(command[-1]) / "VERSION").write_text("9.9.9", encoding="utf-8")
        self.run.side_effect = wrong_version
        with self.assertRaisesRegex(installer.InstallError, "VERSION='9.9.9'"):
            installer.prepare("InfoHunter")
        self.assertFalse((self.base / "InfoHunter").exists())
        self.assertFalse(list(self.base.glob(".hunter-download-*")))

    def test_preexisting_checkout_provenance_is_unknown_not_pinned(self):
        target = self.source(ready=True)
        (target / "VERSION").write_text(pinned("InfoHunter")["version"], encoding="utf-8")
        state = installer.installation_status("InfoHunter")
        self.assertIsNone(state["matches_pin"])
        self.assertIsNone(state["install_record"])
        (target / "VERSION").write_text("9.9.9", encoding="utf-8")
        self.assertFalse(installer.installation_status("InfoHunter")["matches_pin"])

    def test_existing_source_only_prepares_environment_and_preserves_local_data(self):
        target = self.source()
        (target / ".env").write_text("SYNTHETIC=keep", encoding="utf-8")
        source = (target / "app.py").read_bytes()
        installer.prepare("InfoHunter")
        self.assertEqual(len(self.run.call_args_list), 2)
        self.git.assert_not_called()
        self.assertEqual((target / "app.py").read_bytes(), source)
        self.assertEqual((target / ".env").read_text(), "SYNTHETIC=keep")

    def test_incompatible_existing_directory_is_never_replaced(self):
        target = self.base / "InfoHunter"
        target.mkdir(parents=True)
        (target / "notes.txt").write_text("keep", encoding="utf-8")
        self.assertEqual(installer.installation_status("InfoHunter")["state"], "conflict")
        with self.assertRaises(installer.InstallError):
            installer.prepare("InfoHunter")
        self.assertEqual((target / "notes.txt").read_text(), "keep")
        self.run.assert_not_called()

    def test_missing_git_and_unknown_application_do_not_run_commands(self):
        self.git.return_value = None
        with self.assertRaisesRegex(installer.InstallError, "Git"):
            installer.prepare("InfoHunter")
        with self.assertRaises(installer.InstallError):
            installer.installation_status("../outside")
        self.run.assert_not_called()
        self.assertFalse((self.base / "InfoHunter").exists())

    def test_clone_failure_cleans_stage_without_publishing_partial_source(self):
        self.run.side_effect = installer.InstallError("fixture failure")
        with self.assertRaisesRegex(installer.InstallError, "published"):
            installer.prepare("InfoHunter")
        self.assertFalse((self.base / "InfoHunter").exists())
        self.assertFalse(list(self.base.glob(".hunter-download-*")))

    def test_invalid_download_and_concurrent_destination_are_preserved(self):
        self.run.side_effect = lambda command, **kwargs: Path(command[-1]).mkdir(parents=True)
        with self.assertRaises(installer.InstallError):
            installer.prepare("InfoHunter")
        self.assertFalse((self.base / "InfoHunter").exists())
        def race(command, **kwargs):
            self.fake_run(command, **kwargs)
            target = self.base / "InfoHunter"
            target.mkdir()
            (target / "keep.txt").write_text("user directory", encoding="utf-8")
        self.run.side_effect = race
        with self.assertRaisesRegex(installer.InstallError, "preserved"):
            installer.prepare("InfoHunter")
        self.assertEqual((self.base / "InfoHunter" / "keep.txt").read_text(), "user directory")
        self.assertFalse(list(self.base.glob(".hunter-download-*")))

    def test_pip_failure_remains_pending_and_next_prepare_retries(self):
        target = self.source()
        failed_once = False
        def fail_pip(command, **kwargs):
            nonlocal failed_once
            self.fake_run(command, **kwargs)
            if command[1:3] == ["-m", "pip"] and not failed_once:
                failed_once = True
                raise installer.InstallError("fixture install failure")
        self.run.side_effect = fail_pip
        with self.assertRaises(installer.InstallError):
            installer.prepare("InfoHunter")
        self.assertTrue((target / ".venv" / installer.PENDING).is_file())
        self.assertEqual(installer.installation_status("InfoHunter")["state"], "needs_environment")
        self.assertTrue(installer.prepare("InfoHunter")["ready"])
        self.assertFalse((target / ".venv" / installer.PENDING).exists())
        self.assertEqual([call.args[0][2] for call in self.run.call_args_list], ["venv", "pip", "pip"])

    def test_inspection_is_offline_and_environment_does_not_change_parent(self):
        self.assertEqual(installer.installation_status("InfoHunter")["state"], "missing")
        self.run.assert_not_called()
        self.git.assert_not_called()
        with patch.dict(os.environ, {"PATH": "fixture-parent-path", "PYTHONHOME": "fixture-home", "VIRTUAL_ENV": "fixture-parent-venv", "HTTPS_PROXY": "http://proxy.example:8080"}):
            python = self.temp / "app" / ".venv" / "bin" / "python"
            env = installer._environment(python)
            self.assertTrue(env["PATH"].startswith(str(python.parent) + os.pathsep))
            self.assertNotIn("PYTHONHOME", env)
            self.assertEqual(env["HTTPS_PROXY"], "http://proxy.example:8080")
            self.assertEqual(os.environ["PATH"], "fixture-parent-path")
            self.assertEqual(os.environ["VIRTUAL_ENV"], "fixture-parent-venv")

    def test_lock_is_per_application_and_released_after_exit(self):
        with installer._installation_lock("InfoHunter"):
            with self.assertRaises(installer.InstallError):
                with installer._installation_lock("InfoHunter"):
                    self.fail("same app was concurrently unlocked")
            with installer._installation_lock("CaseHunter"):
                pass
        with installer._installation_lock("InfoHunter"):
            pass

    def test_cleanup_refuses_computed_path_outside_installation_root(self):
        outside = self.temp / ".hunter-download-InfoHunter-outside"
        outside.mkdir()
        with self.assertRaises(installer.InstallError):
            installer._cleanup_stage(outside, self.base, "InfoHunter")
        self.assertTrue(outside.is_dir())


@unittest.skipUnless(os.name == "nt", "Windows owned installer job")
class InstallerProcessTests(unittest.TestCase):
    def test_timeout_terminates_only_the_owned_job_and_reaps_its_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process = Mock(pid=123456, returncode=None)
            process.wait.side_effect = [subprocess.TimeoutExpired(["fixture"], 1), 0]
            process.poll.return_value = None
            job = Mock()
            with patch("huntersuite.installer.subprocess.Popen", return_value=process) as popen, patch("huntersuite.installer.winjob.Job.create", return_value=job) as create, patch("huntersuite.installer.suite_data_dir", return_value=root):
                with self.assertRaisesRegex(installer.InstallError, "timed out"):
                    installer._run(["fixture"], cwd=root, env={}, timeout=1, log_path=root / "install.log", label="fixture")
            create.assert_called_once_with(root, allow_breakaway=False, kill_on_close=True)
            job.assign_suspended.assert_called_once_with(process)
            job.resume_suspended.assert_called_once_with(process)
            job.terminate.assert_called_once()
            job.close.assert_called_once()
            process.kill.assert_called_once()
            self.assertTrue(popen.call_args.kwargs["creationflags"] & installer.winjob.CREATE_SUSPENDED)
            self.assertFalse(popen.call_args.kwargs.get("shell", False))

    def test_cleanup_timeout_is_a_readable_install_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process = Mock(pid=123456, returncode=None)
            process.wait.side_effect = subprocess.TimeoutExpired(["fixture"], 1)
            process.poll.return_value = None
            job = Mock()
            with patch("huntersuite.installer.subprocess.Popen", return_value=process), patch("huntersuite.installer.winjob.Job.create", return_value=job), patch("huntersuite.installer.suite_data_dir", return_value=root):
                with self.assertRaisesRegex(installer.InstallError, "cleanup"):
                    installer._run(["fixture"], cwd=root, env={}, timeout=1, log_path=root / "install.log", label="fixture")
            job.close.assert_called_once()

    def test_job_defaults_preserve_breakaway_and_installer_opts_into_kill_on_close(self):
        kernel = Mock()
        kernel.CreateJobObjectW.return_value = 123456
        flags = []
        def capture(handle, kind, pointer, size):
            limits = ctypes.cast(pointer, ctypes.POINTER(installer.winjob._ExtendedLimits)).contents
            flags.append(limits.basic.flags)
            return 1
        kernel.SetInformationJobObject.side_effect = capture
        with tempfile.TemporaryDirectory() as temporary, patch("huntersuite.winjob._api", return_value=kernel), patch("huntersuite.winjob.ctypes.get_last_error", return_value=0):
            root = Path(temporary)
            default = installer.winjob.Job.create(root)
            default.close()
            transient = installer.winjob.Job.create(root, allow_breakaway=False, kill_on_close=True)
            transient.close()
        self.assertEqual(flags, [0x800, 0x2000])


@unittest.skipIf(os.name == "nt", "POSIX flock inheritance")
class InstallerPosixProcessTests(unittest.TestCase):
    def test_command_inherits_only_the_installation_lock_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process = Mock(pid=123456, returncode=0)
            process.wait.return_value = 0
            with patch("huntersuite.installer.subprocess.Popen", return_value=process) as popen, patch("huntersuite.installer.os.killpg") as kill:
                installer._run(["fixture"], cwd=root, env={}, timeout=1, log_path=root / "install.log", label="fixture", lock_fd=19)
            self.assertEqual(popen.call_args.kwargs["pass_fds"], (19,))
            self.assertTrue(popen.call_args.kwargs["close_fds"])
            self.assertTrue(popen.call_args.kwargs["start_new_session"])
            kill.assert_not_called()  # Successful wait reaped the leader.


class RequirementFilesTests(unittest.TestCase):
    def test_optional_extras_installed_but_never_dev(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("requirements.txt", "requirements-osint-tools.txt",
                         "requirements-pdf.txt", "requirements-dev.txt"):
                (root / name).write_text("# fixture\n", encoding="utf-8")
            names = [path.name for path in installer._requirement_files(root)]
            self.assertEqual(names, ["requirements.txt",
                                     "requirements-osint-tools.txt",
                                     "requirements-pdf.txt"])

    def test_core_only_when_no_optional_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "requirements.txt").write_text("# fixture\n", encoding="utf-8")
            self.assertEqual(
                [path.name for path in installer._requirement_files(root)],
                ["requirements.txt"])


if __name__ == "__main__":
    unittest.main()
