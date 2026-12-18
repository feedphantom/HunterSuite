"""Start/stop only registered child processes; never terminate by port or name."""
from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from hunter_bridge import suite_data_dir
from hunter_common import utc_now

from . import winjob
from .config import APPS, app_root, interpreter

_LOCK = threading.RLock()


@contextmanager
def _registry_lock():
    """Serialize mutations across Hub processes as well as Streamlit sessions."""
    root = suite_data_dir()
    root.mkdir(parents=True, exist_ok=True)
    with (root / "processes.lock").open("a+b") as lock:
        if lock.seek(0, 2) == 0:
            lock.write(b"0")
            lock.flush()
        deadline = time.monotonic() + 30
        while True:
            try:
                lock.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise ValueError("Otro panel está cambiando los procesos; vuelve a intentarlo.") from None
                time.sleep(.05)
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _read() -> dict:
    path = suite_data_dir()/"processes.json"
    if not path.exists(): return {}
    try:
        if path.stat().st_size > 1024 * 1024:
            raise ValueError("Oversized process registry")
        data=json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data,dict) or any(not isinstance(record,dict) for record in data.values()):
            raise ValueError("Invalid process registry")
        return data
    except (ValueError,OSError):
        raise ValueError("El registro de procesos no es válido; no se detendrá ningún proceso.") from None


def _write(data: dict):
    root=suite_data_dir(); root.mkdir(parents=True,exist_ok=True)
    temp=root/("processes-"+uuid.uuid4().hex+".tmp")
    temp.write_text(json.dumps(data,ensure_ascii=False),encoding="utf-8")
    os.replace(temp,root/"processes.json")


def identity(pid: int) -> dict | None:
    pid=int(pid)
    if pid<=0: return None
    if os.name=="nt":
        command=f"Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}' | Select-Object ProcessId,CreationDate,CommandLine | ConvertTo-Json -Compress"
        result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],capture_output=True,timeout=10,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode: raise ValueError("No se pudo verificar la identidad del proceso.")
        text=result.stdout.decode("utf-8-sig",errors="replace").strip()
        if not text: return None
        data=json.loads(text)
        return {"pid":int(data["ProcessId"]),"created":str(data["CreationDate"]),"command":str(data.get("CommandLine") or "")}
    try:
        stat=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        return {"pid":pid,"created":stat[19],"command":Path(f"/proc/{pid}/cmdline").read_bytes().decode().replace("\0"," ")}
    except FileNotFoundError: return None


def port_busy(port: int) -> bool:
    with socket.socket() as sock:
        try: sock.bind(("127.0.0.1",port)); return False
        except OSError: return True


def health(name: str) -> bool:
    port=APPS[name]
    connection = HTTPConnection("127.0.0.1", port, timeout=.7)
    try:
        # Direct loopback only: no proxy environment or redirects to outside URLs.
        connection.request("GET", "/_stcore/health")
        response = connection.getresponse()
        return response.status == 200 and response.read(64) == b"ok"
    except (OSError, HTTPException):
        return False
    finally:
        connection.close()


def status(name: str) -> dict:
    if name not in APPS: raise ValueError("Unknown Hunter application")
    record=_read().get(name,{})
    managed = winjob.active(record["job_name"], suite_data_dir()) if os.name == "nt" and record.get("job_name") else bool(record) if os.name != "nt" else False
    return {"app":name,"port":APPS[name],"running":health(name),"port_busy":port_busy(APPS[name]),
            "managed":managed,"pid":record.get("pid"),"started_at":record.get("started_at","")}


def _terminate(record: dict):
    if os.name == "nt":
        if not record.get("job_name"):
            raise ValueError("Registro anterior sin Job Object; detén su terminal original. No se terminará por PID.")
        winjob.terminate(record["job_name"], suite_data_dir())
        return
    current=identity(record["pid"])
    if current is None: return
    if current!=record["identity"]:
        raise ValueError("El PID ya no corresponde al proceso iniciado por la suite; se ha conservado.")
    os.killpg(record["pid"],signal.SIGTERM)


def _child_environment(python: Path) -> dict[str, str]:
    """Activate the selected app's environment only for its child process."""
    # Keep the venv path: resolving a Unix interpreter symlink would select the
    # base Python's bin directory instead of this application's console scripts.
    scripts = Path(python).parent
    env = dict(os.environ)
    inherited_path = env.get("PATH", "")
    env["PATH"] = str(scripts) + (os.pathsep + inherited_path if inherited_path else "")
    env["VIRTUAL_ENV"] = str(scripts.parent)
    env.pop("PYTHONHOME", None)
    env["PYTHONUTF8"] = "1"
    env["HUNTER_SUITE_DIR"] = str(suite_data_dir())
    return env


def start(name: str) -> dict:
    with _LOCK, _registry_lock():
        if name not in APPS: raise ValueError("Unknown Hunter application")
        state=_read()
        existing = state.get(name, {})
        if os.name == "nt" and existing.get("job_name") and winjob.active(existing["job_name"], suite_data_dir()):
            raise ValueError("La aplicación ya tiene un Job Object activo; espera o detén esa instancia.")
        if port_busy(APPS[name]):
            raise ValueError(f"El puerto {APPS[name]} está ocupado. La suite conserva el proceso existente.")
        root=app_root(name)
        if not (root/"app.py").is_file(): raise ValueError(f"No se encuentra {name}/app.py")
        python=interpreter(name)
        logs=suite_data_dir()/"logs"; logs.mkdir(parents=True,exist_ok=True)
        env=_child_environment(python)
        kwargs={"creationflags":subprocess.CREATE_NO_WINDOW | winjob.CREATE_SUSPENDED} if os.name=="nt" else {"start_new_session":True}
        process, job, registered = None, None, False
        previous = state.get(name)
        try:
            if os.name == "nt":
                job = winjob.Job.create(suite_data_dir())
            command = [str(python),"-m","streamlit","run",str(root/"app.py"),
                       "--server.address=127.0.0.1",f"--server.port={APPS[name]}","--server.headless=true"]
            if job:
                env["HUNTER_SUITE_MANAGED_JOB_NAME"] = job.name
                command = [str(python), str(Path(winjob.__file__).resolve()), "--hold-job", job.name, "--scope", str(suite_data_dir()), "--", *command]
            with (logs/(name+".log")).open("ab") as log:
                process=subprocess.Popen(command,
                    cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,close_fds=True,**kwargs)
            if job:
                job.assign_suspended(process)
            own=identity(process.pid)
            if own is None:
                raise ValueError(f"{name} no pudo arrancar. Revisa su registro local.")
            record={"pid":process.pid,"identity":own,"started_at":utc_now(),"root":str(root)}
            if job:
                record["job_name"] = job.name
            state[name]=record
            _write(state)
            registered = True
            if job:
                job.resume_suspended(process)
            until=time.monotonic()+20
            while time.monotonic()<until:
                if process.poll() is not None:
                    break
                if health(name):
                    threading.Thread(target=process.wait, daemon=True).start()
                    return status(name)
                time.sleep(.25)
            raise ValueError(f"{name} no respondió. Consulta data/logs/{name}.log")
        except BaseException as error:
            cleanup_error = None
            try:
                if job:
                    job.terminate()
            except (OSError, ValueError, subprocess.SubprocessError) as failed:
                cleanup_error = failed
            try:
                if process is not None:
                    if process.poll() is None:
                        # Popen.kill uses the original Windows process HANDLE.
                        # An unassigned child is still suspended and has no children.
                        process.kill()
                    process.wait(timeout=5)
            except (OSError, ValueError, subprocess.SubprocessError) as failed:
                cleanup_error = failed
            if registered and cleanup_error is None:
                if previous is None:
                    state.pop(name,None)
                else:
                    state[name] = previous
                _write(state)
            if cleanup_error:
                raise ValueError(f"Falló el arranque y su limpieza: {cleanup_error}. Se conserva el registro de recuperación.") from error
            if isinstance(error, subprocess.SubprocessError):
                raise ValueError(f"No se pudo verificar o iniciar {name}: {error}") from error
            raise
        finally:
            if job:
                job.close()


def stop(name: str) -> dict:
    with _LOCK, _registry_lock():
        if name not in APPS: raise ValueError("Unknown Hunter application")
        state=_read(); record=state.get(name)
        if not record: raise ValueError("Este proceso no fue iniciado por la suite. Detén su terminal original.")
        _terminate(record)
        state.pop(name,None); _write(state)
        return {"app":name,"stopped":True}


def _process_commands() -> list[dict]:
    """Read only the small Python/Streamlit process subset; never execute its text."""
    if os.name == "nt":
        command = "Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(python|pythonw|streamlit)([.]exe)?$' -and $_.CommandLine -match '(?i)(collector[.]py|watchhunter[.]scheduler|streamlit|app[.]py)' } | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"
        try:
            result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        except subprocess.TimeoutExpired as error:
            raise ValueError("No se pudieron comprobar los escritores activos; no restaures todavía.") from error
        if result.returncode or len(result.stdout) > 8 * 1024 * 1024:
            raise ValueError("No se pudieron comprobar los escritores activos.")
        try:
            data = json.loads(result.stdout.decode("utf-8-sig", errors="replace") or "[]")
        except ValueError as error:
            raise ValueError("Windows no devolvió un inventario de procesos válido.") from error
        data = [data] if isinstance(data, dict) else data
        if not isinstance(data, list):
            raise ValueError("Inventario de procesos no válido.")
        return [{"pid": int(row["ProcessId"]), "command": str(row.get("CommandLine") or "")} for row in data if isinstance(row, dict) and "ProcessId" in row]
    result = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            command = path.read_bytes()[:65536].decode("utf-8", errors="replace").replace("\0", " ")
            result.append({"pid": int(path.parent.name), "command": command})
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return result


def active_writers() -> list[dict]:
    """Conservative restore guard; only PID/name metadata leaves this function.

    Includes manual collectors and app processes even on nonstandard ports.
    A collector named collector.py is conservatively considered a writer; this
    function never stops it or sends signals to any enumerated PID.
    """
    roots = {name: str(app_root(name)).casefold().replace("\\", "/") for name in APPS}
    found = []
    for row in _process_commands():
        command = row["command"].casefold().replace("\\", "/")
        name = None
        if re.search(r'(?:^|[\s"\x27/])collector[.]py(?:[\s"\x27]|$)', command):
            name = "WatchHunter collector (CLI)"
        elif "watchhunter.scheduler" in command and re.search(r"\bworker\b", command):
            name = "WatchHunter scheduler"
        elif "streamlit" in command or "app.py" in command:
            for app, root in roots.items():
                if root + "/" in command or '"' + root + '"' in command:
                    name = app
                    break
        if name:
            found.append({"pid": row["pid"], "name": name})
    return sorted(found, key=lambda item: (item["name"], item["pid"]))


def active_collectors() -> list[dict]:
    return [row for row in active_writers() if row["name"].startswith("WatchHunter")]


def watcher(action: str, interval: int=1800, sources: list[str] | None=None, demo: bool=False) -> dict:
    if action not in {"status","start","stop"}: raise ValueError("Unknown scheduler action")
    python=interpreter("WatchHunter")
    command=[str(python),"-m","watchhunter.scheduler",action]
    if action=="start":
        if int(interval)<60: raise ValueError("Interval must be at least 60 seconds")
        if sources is not None and (not isinstance(sources, list) or not all(isinstance(item, str) for item in sources) or (not sources and not demo)):
            raise ValueError("Selecciona una o más fuentes antes de iniciar la vigilancia.")
        command += ["--interval",str(int(interval))]
        if sources: command += ["--sources",*sources]
        if demo: command += ["--demo"]
    kwargs={"creationflags":subprocess.CREATE_NO_WINDOW} if os.name=="nt" else {}
    try:
        result=subprocess.run(command,cwd=app_root("WatchHunter"),env=_child_environment(python),capture_output=True,timeout=30,**kwargs)
    except subprocess.TimeoutExpired as error:
        raise ValueError("El control del recolector agotó su tiempo; actualiza el estado antes de reintentar.") from error
    output=result.stdout.decode("utf-8-sig",errors="replace").strip()
    try: payload=json.loads(output)
    except ValueError: raise ValueError("El recolector no devolvió un estado JSON válido.") from None
    if not isinstance(payload, dict):
        raise ValueError("El recolector no devolvió un objeto de estado válido.")
    if result.returncode: raise ValueError(str(payload.get("error",payload))[:500])
    return payload
