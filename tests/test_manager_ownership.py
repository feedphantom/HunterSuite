"""Owned Windows jobs, startup cleanup, restore-writer detection and real lifecycle."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from huntersuite import manager, winjob


@unittest.skipUnless(os.name == "nt", "Windows process ownership")
class ManagerOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.scope = Path(self.temp.name)
        self.env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(self.scope), "WATCHHUNTER_DATA_DIR": str(self.scope / "watch")})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def _failed_start(self, failure):
        root = self.scope / "app"
        root.mkdir()
        (root / "app.py").write_text("# no execution", encoding="utf-8")
        process = Mock(pid=123456, poll=Mock(return_value=None))
        job = Mock(name="owned job")
        job.name = winjob._prefix(self.scope) + "a" * 32
        if failure == "assign":
            job.assign_suspended.side_effect = OSError("job assignment failed")
        if failure == "resume":
            job.resume_suspended.side_effect = OSError("resume failed")
        identity = Mock(side_effect=ValueError("CIM unavailable")) if failure == "identity" else Mock(return_value={"pid": process.pid, "created": "test", "command": "owned"})
        with patch.object(manager, "port_busy", return_value=False), patch.object(manager, "app_root", return_value=root), patch.object(manager, "interpreter", return_value=Path(sys.executable)), patch.object(manager.subprocess, "Popen", return_value=process), patch.object(manager.winjob.Job, "create", return_value=job), patch.object(manager, "identity", identity):
            if failure == "write":
                with patch.object(manager, "_write", side_effect=OSError("registry read-only")):
                    with self.assertRaises((ValueError, OSError)):
                        manager.start("WatchHunter")
            else:
                with self.assertRaises((ValueError, OSError)):
                    manager.start("WatchHunter")
        job.terminate.assert_called_once()
        job.close.assert_called_once()
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        self.assertNotIn("WatchHunter", manager._read())
        if failure != "resume":
            job.resume_suspended.assert_not_called()

    def test_identity_failure_reaps_its_suspended_child(self):
        self._failed_start("identity")

    def test_job_assignment_failure_reaps_its_suspended_child(self):
        self._failed_start("assign")

    def test_registry_write_failure_never_resumes_child(self):
        self._failed_start("write")

    def test_resume_failure_removes_saved_record_and_reaps_child(self):
        self._failed_start("resume")

    def test_invalid_or_legacy_record_cannot_authorize_pid_termination(self):
        with self.assertRaises(ValueError):
            manager._terminate({"pid": os.getpid(), "identity": {}})
        with self.assertRaises(ValueError):
            manager._terminate({"pid": os.getpid(), "job_name": "Local\\UnrelatedJob"})

    def test_restore_guard_identifies_manual_and_custom_port_writers(self):
        root = str(manager.app_root("WatchHunter"))
        rows = [
            {"pid": 1, "command": f'python "{root}\\collector.py" --loop --interval 60'},
            {"pid": 2, "command": f'python -m streamlit run "{root}\\app.py" --server.port=29999'},
            {"pid": 3, "command": "python -m watchhunter.scheduler worker --token hidden"},
            {"pid": 4, "command": "python -m watchhunter.scheduler status"},
            {"pid": 5, "command": 'python -m streamlit run "C:\\Other\\app.py"'},
        ]
        with patch.object(manager, "_process_commands", return_value=rows):
            result = manager.active_writers()
        self.assertEqual({row["pid"] for row in result}, {1, 2, 3})
        self.assertTrue(all(set(row) == {"pid", "name"} for row in result))

    def test_health_is_direct_loopback_and_does_not_follow_redirects(self):
        connection = Mock()
        connection.getresponse.return_value.status = 302
        with patch.object(manager, "HTTPConnection", return_value=connection) as client:
            self.assertFalse(manager.health("WatchHunter"))
        client.assert_called_once_with("127.0.0.1", manager.APPS["WatchHunter"], timeout=.7)
        connection.request.assert_called_once_with("GET", "/_stcore/health")
        connection.close.assert_called_once()

    def test_empty_source_selection_cannot_start_all_sources_by_default(self):
        with patch.object(manager.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                manager.watcher("start", sources=[])
        run.assert_not_called()

    def test_scheduler_control_timeout_becomes_visible_error(self):
        with patch.object(manager, "interpreter", return_value=Path(sys.executable)), patch.object(manager.subprocess, "run", side_effect=subprocess.TimeoutExpired("scheduler", 30)):
            with self.assertRaisesRegex(ValueError, "actualiza el estado"):
                manager.watcher("status")

    def test_real_job_survives_start_command_and_stop_ignores_stored_pid(self):
        try:
            manager.interpreter("WatchHunter")
        except ValueError:
            self.skipTest("WatchHunter environment is not installed beside HunterSuite")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        code = "import json; from unittest.mock import patch; from huntersuite import manager; " + f"manager.APPS['WatchHunter']={port}; print(json.dumps(manager.start('WatchHunter')))"
        outsider = subprocess.Popen([sys._base_executable, "-c", "import time; time.sleep(60)"], creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            started = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30, check=True, text=True)
            self.assertTrue(json.loads(started.stdout)["managed"])
            record = manager._read()["WatchHunter"]
            self.assertTrue(winjob.active(record["job_name"], self.scope))
            # A tampered/stale informational PID must never authorize its termination.
            record["pid"] = outsider.pid
            manager._write({"WatchHunter": record})
            with patch.dict(manager.APPS, {"WatchHunter": port}):
                self.assertTrue(manager.status("WatchHunter")["running"])
                self.assertEqual(manager.stop("WatchHunter"), {"app": "WatchHunter", "stopped": True})
                self.assertFalse(manager.status("WatchHunter")["running"])
                self.assertFalse(manager.port_busy(port))
            self.assertIsNone(outsider.poll(), "Unrelated child was terminated through an informational PID")
            self.assertFalse(winjob.active(record["job_name"], self.scope))
        finally:
            saved = manager._read().get("WatchHunter")
            if saved:
                manager.stop("WatchHunter")
            if outsider.poll() is None:
                outsider.kill()
            outsider.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
