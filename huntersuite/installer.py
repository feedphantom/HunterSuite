"""Explicit, local-first preparation of the six fixed Hunter repositories.

Downloads clone the version pinned in suite_versions.json by its tag. While
that tag is not published yet (tag_published: false in the manifest) the
installer falls back to the repository default branch, says so out loud and
records the fallback in .hunter-install.json inside the checkout: a fallback
install is never presented as the pinned, tested combination. Once a tag is
marked published, a failed pinned clone is an error, not a silent fallback.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from hunter_bridge import suite_data_dir

from . import winjob
from .config import APPS, app_root, apps_root, interpreter
from .versions import ManifestError, pinned, read_installed_version

APP_REPOSITORIES = {name: f"https://github.com/feedphantom/{name}.git" for name in APPS}
PENDING = ".hunter-install-pending"
INSTALL_RECORD = ".hunter-install.json"
CLONE_TIMEOUT, VENV_TIMEOUT, PIP_TIMEOUT = 180, 120, 1200
# A suite install keeps the full feature set: when a tool splits optional
# extras into these files (InfoHunter [osint-tools]/[pdf]), install them
# too. Standalone core installs stay slim; requirements-dev.txt is never
# installed by the suite.
OPTIONAL_REQUIREMENTS = ("requirements-osint-tools.txt", "requirements-pdf.txt")


def _requirement_files(target: Path) -> list[Path]:
    files = [target / "requirements.txt"]
    files.extend(target / name for name in OPTIONAL_REQUIREMENTS
                 if (target / name).is_file())
    return files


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
    try:
        pin = pinned(name)
    except ManifestError:
        pin = {}
    record = None
    if downloaded:
        try:
            parsed = json.loads((target / INSTALL_RECORD).read_text(encoding="utf-8"))
            record = parsed if isinstance(parsed, dict) else None
        except (OSError, ValueError):
            record = None
    installed_version = read_installed_version(target) if downloaded else None
    # True only for a checkout this installer cloned at the pinned tag whose
    # VERSION agrees; False for a recorded fallback or a version mismatch;
    # None when provenance is unknown (pre-existing checkout): a matching
    # VERSION file alone does not prove the pinned code is what is on disk.
    if record is not None:
        matches_pin = bool(not record.get("fallback")
                           and record.get("installed_ref") == pin.get("tag")
                           and installed_version == pin.get("version"))
    elif downloaded and pin and installed_version not in (None, pin.get("version")):
        matches_pin = False
    else:
        matches_pin = None
    result = {"state": "missing", "downloaded": downloaded, "ready": False,
              "path": str(target), "repository": APP_REPOSITORIES[name],
              "pinned_version": pin.get("version"), "pinned_tag": pin.get("tag"),
              "tag_published": pin.get("tag_published"),
              "installed_version": installed_version,
              "install_record": record, "matches_pin": matches_pin}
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


def _clone(name: str, base: Path, checkout: Path, log_path: Path, *,
           ref: str | None, lock_fd: int | None = None):
    git = shutil.which("git")
    if git is None:
        raise InstallError("Instala Git y reinicia HunterSuite para descargar las aplicaciones / Install Git and restart HunterSuite to download applications")
    command = [git, "-c", "credential.helper=", "-c", "core.askPass=", "clone", "--depth", "1"]
    if ref is not None:
        command += ["--branch", ref]
    command += ["--", APP_REPOSITORIES[name], str(checkout)]
    label = f"Descargar / Download {name}" + (f" {ref}" if ref else " (rama por defecto / default branch)")
    _run(command, cwd=base, env=_environment(), timeout=CLONE_TIMEOUT,
         log_path=log_path, label=label, lock_fd=lock_fd)


def _download(name: str, base: Path, target: Path, log_path: Path, *, lock_fd: int | None = None) -> dict:
    """Clone the pinned tag; fall back honestly while it is unpublished.

    Returns the install record also written to .hunter-install.json in the
    checkout, so later status checks can tell a pinned install from a
    default-branch fallback or a pre-existing folder of unknown provenance.
    """
    try:
        pin = pinned(name)
    except ManifestError as error:
        raise InstallError(f"Manifest de versiones fijadas no válido / Invalid pinned-version manifest: {error}") from None
    if shutil.which("git") is None:
        raise InstallError("Instala Git y reinicia HunterSuite para descargar las aplicaciones / Install Git and restart HunterSuite to download applications")
    base.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".hunter-download-{name}-", dir=base))
    try:
        checkout = stage / "repository"
        fallback_reason = None
        try:
            _clone(name, base, checkout, log_path, ref=pin["tag"], lock_fd=lock_fd)
        except InstallError as error:
            if pin["tag_published"]:
                raise InstallError(
                    f"{error}. La versión fijada {pin['tag']} está marcada como publicada; "
                    f"no se sustituye en silencio por la rama por defecto / Pinned version "
                    f"{pin['tag']} is marked published; it is not silently replaced by the "
                    f"default branch") from None
            fallback_reason = (
                f"pinned tag {pin['tag']} is not published yet; installed the default "
                f"branch instead, which is not the pinned/tested combination")
            shutil.rmtree(checkout, ignore_errors=True)
            try:
                _clone(name, base, checkout, log_path, ref=None, lock_fd=lock_fd)
            except InstallError as fallback_error:
                raise InstallError(f"{fallback_error}. Comprueba que {APP_REPOSITORIES[name]} esté publicado y accesible / Check that this repository is published and accessible") from None
        if not (checkout / "app.py").is_file() or not (checkout / "requirements.txt").is_file():
            raise InstallError(f"{name}: el repositorio no contiene app.py y requirements.txt; publica el código completo / repository is missing app.py or requirements.txt; publish the complete source")
        installed_version = read_installed_version(checkout)
        if fallback_reason is None and installed_version != pin["version"]:
            raise InstallError(
                f"{name}: la etiqueta {pin['tag']} declara VERSION={installed_version!r}, "
                f"no {pin['version']!r}; no se publica la descarga / tag {pin['tag']} "
                f"declares VERSION={installed_version!r}, not {pin['version']!r}; "
                f"the download was not published")
        record = {"schema": "hunter.install-record/v1", "application": name,
                  "requested_version": pin["version"], "requested_tag": pin["tag"],
                  "tag_published": pin["tag_published"],
                  "installed_ref": "default-branch" if fallback_reason else pin["tag"],
                  "installed_version": installed_version,
                  "fallback": fallback_reason is not None,
                  "fallback_reason": fallback_reason}
        (checkout / INSTALL_RECORD).write_text(
            json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if target.exists() or target.is_symlink():
            raise InstallError("La carpeta de destino apareció durante la descarga; se ha conservado / The target directory appeared during download and was preserved")
        try:
            checkout.rename(target)
        except FileExistsError:
            raise InstallError("La carpeta de destino ya existe; se ha conservado / The target directory already exists and was preserved") from None
        return record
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
            announce(f"Descargando {name} {state.get('pinned_tag') or ''} (versión fijada) desde GitHub…",
                     f"Downloading {name} {state.get('pinned_tag') or ''} (pinned version) from GitHub…")
            record = _download(name, base, target, log_path, lock_fd=lock_fd)
            if record["fallback"]:
                announce(f"Aviso: {name} {record['requested_tag']} aún no está publicado; se ha instalado la rama por defecto (VERSION={record['installed_version']}), que no es la combinación fijada/probada.",
                         f"Warning: {name} {record['requested_tag']} is not published yet; the default branch was installed (VERSION={record['installed_version']}), which is not the pinned/tested combination.")
            else:
                announce(f"{name} instalado en la versión fijada {record['requested_tag']}.",
                         f"{name} installed at pinned version {record['requested_tag']}.")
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
        pip_command = [str(python), "-m", "pip", "install"]
        for requirement_file in _requirement_files(target):
            pip_command += ["-r", str(requirement_file)]
        _run(pip_command,
             cwd=target, env=_environment(python), timeout=PIP_TIMEOUT, log_path=log_path,
             label=f"Instalar dependencias / Install dependencies {name}", lock_fd=lock_fd)
        pending.unlink()
        result = installation_status(name)
        if not result["ready"]:
            raise InstallError("La preparación no dejó un entorno ejecutable / Preparation did not produce an executable environment")
        announce(f"{name} preparada.", f"{name} is ready.")
        return result
