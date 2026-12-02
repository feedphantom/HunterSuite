"""Explicit, local-first preparation of the five fixed Hunter repositories."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from hunter_bridge import suite_data_dir
from .config import APPS, app_root, apps_root, interpreter
from . import winjob


APP_REPOSITORIES = {name: f"https://github.com/feedphantom/{name}.git" for name in APPS}
PENDING = ".hunter-install-pending"
CLONE_TIMEOUT, VENV_TIMEOUT, PIP_TIMEOUT = 180, 120, 1200


class InstallError(ValueError):
    """Preparation failed without making an application appear ready."""


def _paths(name: str) -> tuple[Path, Path]:
    if name not in APP_REPOSITORIES:
        raise InstallError("Aplicación desconocida / Unknown application")
    base = apps_root()
    target = app_root(name)
    if target.parent.resolve() != base.resolve():
        raise InstallError("Carpeta de aplicación no válida / Invalid application directory")
    return base, target


def installation_status(name: str) -> dict:
    """Inspect local files only. Neither Git nor pip runs during this check."""
    _, target = _paths(name)
    downloaded = (target / "app.py").is_file()
    result = {"state": "missing", "downloaded": downloaded, "ready": False,
              "path": str(target), "repository": APP_REPOSITORIES[name]}
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        result["state"] = "conflict"
    elif not target.exists():
        pass
    elif not downloaded or not (target / "requirements.txt").is_file():
        result["state"] = "conflict"
    elif (target / ".venv").is_symlink():
        result["state"] = "conflict"
    elif (target / ".venv" / PENDING).exists():
        result["state"] = "needs_environment"
    else:
        try:
            interpreter(name)
        except ValueError:
            result["state"] = "needs_environment"
        else:
            result.update(state="ready", ready=True)
    return result


@contextmanager
def _installation_lock(name: str):
    folder = suite_data_dir() / "locks"
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / f"install-{name}.lock").open("a+b") as lock:
        if lock.seek(0, 2) == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise InstallError("Ya hay una preparación en curso para esta aplicación / This application is already being prepared") from None
        try:
            yield lock.fileno()
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _environment(python: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONHOME", None)
    env.pop("VIRTUAL_ENV", None)
    env.update(PYTHONUTF8="1", PIP_NO_INPUT="1", PIP_DISABLE_PIP_VERSION_CHECK="1",
               GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Never", GIT_ASKPASS="", SSH_ASKPASS="")
    if python is not None:
        scripts = str(python.parent)
        inherited = env.get("PATH", "")
        env["PATH"] = scripts + (os.pathsep + inherited if inherited else "")
        env["VIRTUAL_ENV"] = str(python.parent.parent)
    return env


def _run(command: list[str], *, cwd: Path, env: dict, timeout: int, log_path: Path, label: str, lock_fd: int | None = None):
    """Run one bounded command; all descendants belong to the owned job/group."""
    process, job = None, None
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with log_path.open("ab") as log:
            log.write(("\n--- " + label + " ---\n").encode("utf-8"))
            log.flush()
            if os.name == "nt":
                job = winjob.Job.create(suite_data_dir(), allow_breakaway=False, kill_on_close=True)
                options = {"creationflags": subprocess.CREATE_NO_WINDOW | winjob.CREATE_SUSPENDED}
            else:
                options = {"start_new_session": True}
                # flock ownership follows the inherited open-file-description.
                # If the Hub crashes, the command keeps the installation locked
                # until it exits; a second Hub cannot write the same environment.
                if lock_fd is not None:
                    options["pass_fds"] = (lock_fd,)
            process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT, close_fds=True, **options)
            if job:
                job.assign_suspended(process)
                job.resume_suspended(process)
            code = process.wait(timeout=timeout)
            if code:
                raise InstallError(f"{label}: terminó con código {code} / exited with code {code}. Registro / Log: {log_path}")
    except subprocess.TimeoutExpired:
        raise InstallError(f"{label}: tiempo agotado / timed out. Registro / Log: {log_path}") from None
    except (OSError, subprocess.SubprocessError):
        raise InstallError(f"{label}: no se pudo ejecutar / could not run. Registro / Log: {log_path}") from None
    finally:
        # A Windows job remains an ownership token even after its leader exits.
        # On POSIX, only kill a group while its unreaped leader still reserves
        # the PID; never signal a group ID after a successful wait reaped it.
        cleanup_failed = False
        try:
            if job:
                job.terminate()
            elif process is not None and os.name != "nt" and process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        except (OSError, ValueError, subprocess.SubprocessError):
            cleanup_failed = True
        finally:
            try:
                if process is not None:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=10)
            except (OSError, ValueError, subprocess.SubprocessError):
                cleanup_failed = True
            finally:
                if job:
                    try:
                        job.close()
                    except (OSError, ValueError):
                        cleanup_failed = True
        if cleanup_failed:
            raise InstallError(f"{label}: no se pudo completar la limpieza del proceso / process cleanup could not be completed. Registro / Log: {log_path}") from None


def _cleanup_stage(stage: Path, base: Path, name: str):
    # Never recursively remove a computed path without checking its final target.
    if stage.resolve().parent != base.resolve() or stage.is_symlink() or not stage.name.startswith(f".hunter-download-{name}-"):
        raise InstallError("No se pudo validar la carpeta temporal / Could not validate the temporary directory")
    def writable(function, path, error):
        if Path(path).is_symlink():
            raise error[1]
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        function(path)
    if stage.exists():
        shutil.rmtree(stage, onerror=writable)


def _download(name: str, base: Path, target: Path, log_path: Path, *, lock_fd: int | None = None):
    git = shutil.which("git")
    if git is None:
        raise InstallError("Instala Git y reinicia HunterSuite para descargar las aplicaciones / Install Git and restart HunterSuite to download applications")
    base.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".hunter-download-{name}-", dir=base))
    try:
        checkout = stage / "repository"
        command = [git, "-c", "credential.helper=", "-c", "core.askPass=", "clone", "--depth", "1", "--", APP_REPOSITORIES[name], str(checkout)]
        try:
            _run(command, cwd=base, env=_environment(), timeout=CLONE_TIMEOUT, log_path=log_path, label=f"Descargar / Download {name}", lock_fd=lock_fd)
        except InstallError as error:
            raise InstallError(f"{error}. Comprueba que {APP_REPOSITORIES[name]} esté publicado y accesible / Check that this repository is published and accessible") from None
        if not (checkout / "app.py").is_file() or not (checkout / "requirements.txt").is_file():
            raise InstallError(f"{name}: el repositorio no contiene app.py y requirements.txt; publica el código completo / repository is missing app.py or requirements.txt; publish the complete source")
        if target.exists() or target.is_symlink():
            raise InstallError("La carpeta de destino apareció durante la descarga; se ha conservado / The target directory appeared during download and was preserved")
        try:
            checkout.rename(target)
        except FileExistsError:
            raise InstallError("La carpeta de destino ya existe; se ha conservado / The target directory already exists and was preserved") from None
    finally:
        _cleanup_stage(stage, base, name)


def prepare(name: str, *, progress=None) -> dict:
    """Download a missing source and prepare only absent/incomplete environments."""
    base, target = _paths(name)
    def announce(es: str, en: str):
        if progress is not None:
            progress(es, en)
    with _installation_lock(name) as lock_fd:
        state = installation_status(name)
        if state["ready"]:
            return state
        if state["state"] == "conflict":
            raise InstallError(f"{target}: existe una carpeta sin un proyecto compatible; se ha conservado / an incompatible directory already exists and was preserved. Revisa app.py y requirements.txt / Check app.py and requirements.txt")
        log_path = suite_data_dir() / "logs" / f"install-{name}.log"
        if not state["downloaded"]:
            announce(f"Descargando {name} desde GitHub…", f"Downloading {name} from GitHub…")
            _download(name, base, target, log_path, lock_fd=lock_fd)
        environment = target / ".venv"
        # This marker is created only for an environment the installer owns.
        environment.mkdir(exist_ok=True)
        pending = environment / PENDING
        pending.touch(exist_ok=True)
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if not python.is_file():
            announce(f"Creando el entorno Python de {name}…", f"Creating the Python environment for {name}…")
            base_python = str(getattr(sys, "_base_executable", None) or sys.executable)
            _run([base_python, "-m", "venv", str(environment)], cwd=target, env=_environment(),
                 timeout=VENV_TIMEOUT, log_path=log_path, label=f"Crear entorno / Create environment {name}", lock_fd=lock_fd)
        if not python.is_file():
            raise InstallError(f"No se creó el Python de {name} / The Python environment was not created. Registro / Log: {log_path}")
        announce(f"Instalando dependencias de {name}; puede tardar varios minutos…", f"Installing {name} dependencies; this may take several minutes…")
        _run([str(python), "-m", "pip", "install", "-r", str(target / "requirements.txt")],
             cwd=target, env=_environment(python), timeout=PIP_TIMEOUT, log_path=log_path,
             label=f"Instalar dependencias / Install dependencies {name}", lock_fd=lock_fd)
        pending.unlink()
        result = installation_status(name)
        if not result["ready"]:
            raise InstallError("La preparación no dejó un entorno ejecutable / Preparation did not produce an executable environment")
        announce(f"{name} preparada.", f"{name} is ready.")
        return result
