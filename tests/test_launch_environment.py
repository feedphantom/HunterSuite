"""Each managed child finds CLI tools from its own selected virtual environment."""
import os
from contextlib import ExitStack, nullcontext
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from huntersuite import manager


class LaunchEnvironmentTests(unittest.TestCase):
    def test_selected_environment_precedes_parent_tools_without_changing_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent_path = str(root / "hub-tools") + os.pathsep + str(root / "system-tools")
            parent = {
                "PATH": parent_path,
                "VIRTUAL_ENV": str(root / "hub-environment"),
                "PYTHONHOME": str(root / "parent-python-home"),
                "HTTPS_PROXY": "http://proxy.fixture.invalid:8080",
                "HUNTER_SUITE_DIR": str(root / "suite"),
            }
            with patch.dict(os.environ, parent):
                for directory, executable in (("Scripts", "python.exe"), ("bin", "python")):
                    with self.subTest(directory=directory):
                        python = root / "selected environment" / directory / executable
                        child = manager._child_environment(python)
                        self.assertEqual(child["PATH"], str(python.parent) + os.pathsep + parent_path)
                        self.assertEqual(child["VIRTUAL_ENV"], str(python.parent.parent))
                        self.assertNotIn("PYTHONHOME", child)
                        self.assertEqual(child["PYTHONUTF8"], "1")
                        self.assertEqual(child["HTTPS_PROXY"], parent["HTTPS_PROXY"])
                        self.assertEqual(child["HUNTER_SUITE_DIR"], str((root / "suite").resolve()))
                        # Check only synthetic values, never dump the real environment.
                        for name, value in parent.items():
                            self.assertEqual(os.environ[name], value)

    def test_empty_parent_path_does_not_add_a_current_directory_search_entry(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {"PATH": ""}):
            python = Path(temporary) / ".venv" / "bin" / "python"
            child = manager._child_environment(python)
            self.assertEqual(child["PATH"], str(python.parent))
            self.assertEqual(os.environ["PATH"], "")

    def test_start_passes_selected_environment_to_its_owned_child(self):
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary) / "InfoHunter"
            root.mkdir()
            (root / "app.py").write_text("# Synthetic fixture; never executed\n", encoding="utf-8")
            python = root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            parent_path = str(Path(temporary) / "hub-tools")
            stack.enter_context(patch.dict(os.environ, {
                "HUNTER_SUITE_DIR": str(Path(temporary) / "suite"),
                "PATH": parent_path,
                "VIRTUAL_ENV": str(Path(temporary) / "hub-environment"),
            }))
            stack.enter_context(patch.object(manager, "_registry_lock", side_effect=nullcontext))
            stack.enter_context(patch.object(manager, "_read", return_value={}))
            stack.enter_context(patch.object(manager, "_write"))
            stack.enter_context(patch.object(manager, "app_root", return_value=root))
            stack.enter_context(patch.object(manager, "interpreter", return_value=python))
            stack.enter_context(patch.object(manager, "port_busy", return_value=False))
            stack.enter_context(patch.object(manager, "health", return_value=True))
            stack.enter_context(patch.object(manager, "identity", return_value={"pid": 54321, "created": "fixture", "command": "fixture"}))
            stack.enter_context(patch.object(manager, "status", return_value={"app": "InfoHunter", "managed": True}))
            stack.enter_context(patch.object(manager.threading, "Thread"))
            child = Mock(pid=54321)
            child.poll.return_value = None
            launch = stack.enter_context(patch.object(manager.subprocess, "Popen", return_value=child))
            job = Mock()
            job.name = "fixture-owned-job"
            stack.enter_context(patch.object(manager.winjob.Job, "create", return_value=job))

            self.assertEqual(manager.start("InfoHunter"), {"app": "InfoHunter", "managed": True})

            arguments, options = launch.call_args.args, launch.call_args.kwargs
            self.assertEqual(arguments[0][0], str(python))
            self.assertIn("streamlit", arguments[0])
            self.assertEqual(options["cwd"], root)
            self.assertEqual(options["env"]["PATH"], str(python.parent) + os.pathsep + parent_path)
            self.assertEqual(options["env"]["VIRTUAL_ENV"], str(python.parent.parent))
            self.assertEqual(os.environ["PATH"], parent_path)
            self.assertEqual(os.environ["VIRTUAL_ENV"], str(Path(temporary) / "hub-environment"))
            child.kill.assert_not_called()
            if os.name == "nt":
                job.assign_suspended.assert_called_once_with(child)
                job.resume_suspended.assert_called_once_with(child)
                job.close.assert_called_once()

    def test_watcher_control_uses_its_own_environment_too(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "WatchHunter"
            python = root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            parent_path = str(Path(temporary) / "hub-tools")
            response = subprocess.CompletedProcess([], 0, stdout=b'{"state":"stopped"}', stderr=b"")
            with patch.dict(os.environ, {"PATH": parent_path}), patch.object(manager, "interpreter", return_value=python), patch.object(manager, "app_root", return_value=root), patch.object(manager.subprocess, "run", return_value=response) as run:
                self.assertEqual(manager.watcher("status"), {"state": "stopped"})
                self.assertEqual(run.call_args.args[0][:4], [str(python), "-m", "watchhunter.scheduler", "status"])
                self.assertEqual(run.call_args.kwargs["cwd"], root)
                self.assertEqual(run.call_args.kwargs["env"]["PATH"], str(python.parent) + os.pathsep + parent_path)
                self.assertEqual(run.call_args.kwargs["env"]["VIRTUAL_ENV"], str(python.parent.parent))
                self.assertEqual(os.environ["PATH"], parent_path)


if __name__ == "__main__":
    unittest.main()
