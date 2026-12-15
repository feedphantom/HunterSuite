"""Cross-installation real Windows integration: UI Job != collector lifetime."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from huntersuite.config import app_root, interpreter
from huntersuite import winjob


@unittest.skipUnless(os.name == "nt", "Windows Job Object integration")
class SchedulerJobIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.scope = Path(self.temp.name)
        self.watch = app_root("WatchHunter")
        try:
            self.python = interpreter("WatchHunter")
        except ValueError:
            self.skipTest("WatchHunter environment is not installed beside HunterSuite")
        self.env = {**os.environ, "HUNTER_SUITE_DIR": str(self.scope / "suite"), "WATCHHUNTER_DATA_DIR": str(self.scope / "watch"), "PYTHONUTF8": "1"}
        self.env.pop("HUNTER_SUITE_MANAGED_JOB_NAME", None)
        self.job = None
        self.dummy = None
        self.worker_pid = None

    def tearDown(self):
        try:
            self._cli("stop")
            if self.worker_pid:
                self._wait_gone(self.worker_pid)
        finally:
            try:
                if self.job:
                    self.job.terminate()
                if self.dummy:
                    self.dummy.wait(timeout=5)
            finally:
                if self.job:
                    self.job.close()
                self.temp.cleanup()

    def _cli(self, action):
        result = subprocess.run([str(self.python), "-m", "watchhunter.scheduler", action], cwd=self.watch, env=self.env, capture_output=True, timeout=15, text=True)
        if result.returncode not in (0, 1):
            self.fail(result.stderr)
        return json.loads(result.stdout)

    def _wait_gone(self, pid):
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(0x00100000, False, pid)
        if handle:
            try:
                self.assertEqual(kernel.WaitForSingleObject(handle, 5000), 0, "Owned test process did not exit")
            finally:
                kernel.CloseHandle(handle)

    def _launch_in_job(self, allow_breakaway):
        self.job = winjob.Job.create(self.scope, allow_breakaway=allow_breakaway)
        result_file = self.scope / "started.json"
        # A normal child must stay managed. Only scheduler.start requests breakaway.
        code = (
            "import json,subprocess,sys,time; from pathlib import Path; "
            "from watchhunter import scheduler; "
            "ordinary=subprocess.Popen([sys._base_executable,'-c','import time; time.sleep(120)']); "
            "result=scheduler.start(60,[],demo=True); "
            f"path=Path({str(result_file)!r}); "
            "stage=path.with_suffix('.tmp'); "
            "stage.write_text(json.dumps({'result':result,'ordinary_pid':ordinary.pid}),encoding='utf-8'); "
            "stage.replace(path); time.sleep(120)"
        )
        env = {**self.env, "HUNTER_SUITE_MANAGED_JOB_NAME": self.job.name}
        self.dummy = subprocess.Popen([str(self.python), "-c", code], cwd=self.watch, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW | winjob.CREATE_SUSPENDED, close_fds=True)
        self.job.assign_suspended(self.dummy)
        self.job.resume_suspended(self.dummy)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if result_file.exists():
                return json.loads(result_file.read_text(encoding="utf-8"))
            if self.dummy.poll() is not None:
                self.fail("The owned dummy UI exited before reporting scheduler startup")
            time.sleep(.1)
        self.fail("Timed out waiting for scheduler startup inside the UI job")

    def test_worker_survives_ui_job_and_normal_child_does_not_escape(self):
        started = self._launch_in_job(allow_breakaway=True)
        state = started["result"]
        self.assertTrue(state["active"], state)
        self.worker_pid = state["pid"]
        self.assertTrue(self.job.contains_pid(self.dummy.pid))
        self.assertTrue(self.job.contains_pid(started["ordinary_pid"]))
        self.assertFalse(self.job.contains_pid(self.worker_pid))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not state.get("last_result"):
            state = self._cli("status")
            time.sleep(.1)
        self.assertTrue(state["last_result"]["ok"])
        before = state["heartbeat"]
        self.job.terminate()
        self.dummy.wait(timeout=5)
        self._wait_gone(started["ordinary_pid"])
        time.sleep(.8)
        after = self._cli("status")
        self.assertTrue(after["active"])
        self.assertEqual(after["pid"], self.worker_pid)
        self.assertGreater(after["heartbeat"], before, "Worker must remain alive after the UI job is gone")
        stopped = self._cli("stop")
        self.assertEqual(stopped["state"], "stopped")
        self.assertFalse(stopped["active"])
        self._wait_gone(self.worker_pid)

    def test_restricted_job_reports_failed_lease_without_silent_fallback(self):
        started = self._launch_in_job(allow_breakaway=False)
        state = started["result"]
        self.assertFalse(state["active"])
        self.assertEqual(state["state"], "failed")
        self.assertEqual(state["pid"], 0)
        self.assertIn("Vigilancia del Hub", state["error"])
        self.assertFalse((self.scope / "watch" / "watchhunter.db").exists())
        self.assertTrue(self.job.contains_pid(started["ordinary_pid"]))
        self.job.terminate()
        self.dummy.wait(timeout=5)
        self._wait_gone(started["ordinary_pid"])


if __name__ == "__main__":
    unittest.main()
