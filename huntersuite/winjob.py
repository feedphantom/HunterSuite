"""Windows process-tree ownership through named kernel Job Objects.

Application jobs have random installation-scoped names and no kill-on-close.
Short-lived installers may opt into kill-on-close. Explicit
breakaway is enabled only so WatchHunter's independent scheduler can request it;
ordinary app children keep inheriting membership (no silent breakaway).
A small launch wrapper keeps a job HANDLE open while Streamlit runs, preserving
the name across Hub restarts. All descendants inherit job membership.
Only a job handle authorizes stopping; a stored PID never does.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

CREATE_SUSPENDED = 0x00000004


def _prefix(scope: Path) -> str:
    installation = hashlib.sha256(str(scope.resolve()).casefold().encode("utf-8")).hexdigest()[:16]
    return "Local\\HunterSuite-" + installation + "-"


def valid_name(name: object, scope: Path) -> bool:
    return isinstance(name, str) and re.fullmatch(re.escape(_prefix(scope)) + "[0-9a-f]{32}", name) is not None


@lru_cache(maxsize=1)
def _api():
    if os.name != "nt":
        raise OSError("Windows Job Objects require Windows")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateJobObjectW": ([ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE),
        "OpenJobObjectW": ([wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR], wintypes.HANDLE),
        "CloseHandle": ([wintypes.HANDLE], wintypes.BOOL),
        "OpenProcess": ([wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        "AssignProcessToJobObject": ([wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL),
        "TerminateJobObject": ([wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
        "QueryInformationJobObject": ([wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p], wintypes.BOOL),
        "SetInformationJobObject": ([wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
        "IsProcessInJob": ([wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)], wintypes.BOOL),
        "CreateToolhelp32Snapshot": ([wintypes.DWORD, wintypes.DWORD], wintypes.HANDLE),
        "Thread32First": ([wintypes.HANDLE, ctypes.c_void_p], wintypes.BOOL),
        "Thread32Next": ([wintypes.HANDLE, ctypes.c_void_p], wintypes.BOOL),
        "OpenThread": ([wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        "ResumeThread": ([wintypes.HANDLE], wintypes.DWORD),
    }
    for name, (arguments, result) in signatures.items():
        method = getattr(kernel, name)
        method.argtypes, method.restype = arguments, result
    return kernel


class _Accounting(ctypes.Structure):
    _fields_ = [(name, ctypes.c_longlong) for name in ("user", "kernel", "period_user", "period_kernel")] + [(name, wintypes.DWORD) for name in ("faults", "total", "active", "terminated")]


class _ThreadEntry(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("tid", wintypes.DWORD), ("pid", wintypes.DWORD), ("base_priority", wintypes.LONG), ("delta_priority", wintypes.LONG), ("flags", wintypes.DWORD)]


class _BasicLimits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong),
                ("flags", wintypes.DWORD), ("minimum_working_set", ctypes.c_size_t),
                ("maximum_working_set", ctypes.c_size_t), ("active_limit", wintypes.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD)]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [("basic", _BasicLimits), ("io", ctypes.c_ulonglong * 6),
                ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]


class Job:
    def __init__(self, handle, name: str):
        self.handle, self.name = handle, name

    @classmethod
    def create(cls, scope: Path, allow_breakaway: bool = True, kill_on_close: bool = False):
        name = _prefix(scope) + uuid.uuid4().hex
        kernel = _api()
        handle = kernel.CreateJobObjectW(None, name)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == 183:
            kernel.CloseHandle(handle)
            raise ValueError("El nombre del Job Object ya existe; no se reutilizará.")
        job = cls(handle, name)
        try:
            if allow_breakaway or kill_on_close:
                limits = _ExtendedLimits()
                # App workers may request breakaway; installation subprocesses
                # instead die if their owner's final job handle closes.
                limits.basic.flags = (0x00000800 if allow_breakaway else 0) | (0x00002000 if kill_on_close else 0)
                if not kernel.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                    raise ctypes.WinError(ctypes.get_last_error())
            return job
        except Exception:
            job.close()
            raise

    @classmethod
    def open(cls, name: str, scope: Path):
        if not valid_name(name, scope):
            raise ValueError("Registro de Job Object no válido; se ha conservado el proceso.")
        handle = _api().OpenJobObjectW(0x0004 | 0x0008, False, name)
        if not handle:
            error = ctypes.get_last_error()
            if error == 2:
                return None
            raise ctypes.WinError(error)
        return cls(handle, name)

    def assign_suspended(self, process):
        """The caller holds its Popen process handle until this returns."""
        kernel = _api()
        handle = kernel.OpenProcess(0x0100 | 0x0001, False, process.pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not kernel.AssignProcessToJobObject(self.handle, handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)

    def resume_suspended(self, process):
        """Resume the sole initial thread after membership and registry are saved."""
        kernel = _api()
        snapshot = kernel.CreateToolhelp32Snapshot(0x00000004, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = _ThreadEntry()
            entry.size = ctypes.sizeof(entry)
            available = kernel.Thread32First(snapshot, ctypes.byref(entry))
            while available:
                if entry.pid == process.pid:
                    thread = kernel.OpenThread(0x0002, False, entry.tid)
                    if not thread:
                        raise ctypes.WinError(ctypes.get_last_error())
                    try:
                        if kernel.ResumeThread(thread) == 0xFFFFFFFF:
                            raise ctypes.WinError(ctypes.get_last_error())
                        return
                    finally:
                        kernel.CloseHandle(thread)
                available = kernel.Thread32Next(snapshot, ctypes.byref(entry))
            raise ValueError("El proceso suspendido terminó antes de poder iniciarse.")
        finally:
            kernel.CloseHandle(snapshot)

    def active_count(self) -> int:
        data = _Accounting()
        if not _api().QueryInformationJobObject(self.handle, 1, ctypes.byref(data), ctypes.sizeof(data), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(data.active)

    def contains_pid(self, pid: int) -> bool:
        """Read membership for diagnostics/tests; never authorizes termination."""
        kernel = _api()
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            error = ctypes.get_last_error()
            if error == 87:
                return False
            raise ctypes.WinError(error)
        try:
            result = wintypes.BOOL()
            if not kernel.IsProcessInJob(handle, self.handle, ctypes.byref(result)):
                raise ctypes.WinError(ctypes.get_last_error())
            return bool(result.value)
        finally:
            kernel.CloseHandle(handle)

    def terminate(self, timeout=10):
        if not _api().TerminateJobObject(self.handle, 1):
            raise ctypes.WinError(ctypes.get_last_error())
        deadline = time.monotonic() + timeout
        while self.active_count():
            if time.monotonic() >= deadline:
                raise ValueError("El Job Object todavía contiene procesos; se conserva el registro.")
            time.sleep(.05)

    def close(self):
        if self.handle:
            _api().CloseHandle(self.handle)
            self.handle = None


def active(name: str, scope: Path) -> bool:
    job = Job.open(name, scope)
    if job is None:
        return False
    try:
        return job.active_count() > 0
    finally:
        job.close()


def terminate(name: str, scope: Path):
    job = Job.open(name, scope)
    if job is not None:
        try:
            job.terminate()
        finally:
            job.close()


def _hold_job(name: str, scope: Path, command: list[str]) -> int:
    """Keep the kernel name alive independently of the Hub, then reap the tree."""
    job = Job.open(name, scope)
    if job is None:
        raise ValueError("El Job Object de lanzamiento ya no existe.")
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True)
        try:
            return child.wait()
        finally:
            # Killing our own job also ends this wrapper and all app descendants.
            job.terminate()
    finally:
        job.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Internal HunterSuite owned-job launch wrapper")
    parser.add_argument("--hold-job", required=True)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("Missing owned child command")
    raise SystemExit(_hold_job(args.hold_job, args.scope, command))
