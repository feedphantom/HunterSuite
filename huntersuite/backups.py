"""Consistent SQLite snapshots with bounded, verified and rollback-aware restore."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from contextlib import closing
from datetime import datetime
from pathlib import Path

from hunter_common import utc_now

from . import manager
from .config import app_root, backup_targets, data_root

MAX_ARCHIVE_BYTES=256*1024*1024
MAX_TOTAL_BYTES=512*1024*1024
MAX_MANIFEST_BYTES=1024*1024


def _report_target(member: str) -> Path:
    parts=member.split("/")
    if len(parts)!=3 or parts[:2]!=["InfoHunter","reports"]:
        raise ValueError("Destino de informe no permitido.")
    name=parts[2]
    if not name or len(name)>200 or name.startswith(".") or "\\" in name or ":" in name or Path(name).suffix.lower()!=".pdf":
        raise ValueError("Nombre de informe no permitido.")
    base=app_root("InfoHunter").resolve(); target=base/"reports"/name
    if not target.resolve().is_relative_to(base) or target.is_symlink():
        raise ValueError("El informe sale de la carpeta de la aplicación.")
    return target


def _targets_for(manifest: dict) -> dict:
    targets=backup_targets()
    for item in manifest["files"]:
        key=item["path"]
        if key not in targets: targets[key]=_report_target(key)
    return targets


def _valid_pdf(raw: bytes) -> bool:
    return raw.startswith(b"%PDF-") and b"%%EOF" in raw[-2048:]


def _snapshot(source: Path, destination: Path):
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True,timeout=10)) as src:
        with closing(sqlite3.connect(destination)) as dst:
            _copy_sqlite(src,dst)
            if dst.execute("PRAGMA quick_check").fetchone()[0]!="ok":
                raise ValueError("La copia SQLite no superó la comprobación de integridad.")


def _copy_sqlite(source,destination):
    deadline=time.monotonic()+15
    def progress(status,remaining,total):
        if time.monotonic()>deadline:
            raise TimeoutError("SQLite permanece ocupado; termina la operación activa y vuelve a intentarlo.")
    source.backup(destination,pages=256,sleep=.05,progress=progress)


def create_backup() -> bytes:
    contents=io.BytesIO()
    manifest={"schema":"hunter.backup/v1","created_at":utc_now(),"files":[],
              "scope":"Independent SQLite snapshots and completed InfoHunter PDFs; ReverseHunter has no database of its own, so its findings are covered only through the shared exchange database (index and case deliveries) and CaseHunter once delivered; analysed samples and downloaded-only bundles are not copied; no API keys, raw logs or process leases"}
    with tempfile.TemporaryDirectory(prefix="hunter-backup-") as temp:
        with zipfile.ZipFile(contents,"w",compression=zipfile.ZIP_DEFLATED) as archive:
            total=0
            for number,(member,source) in enumerate(backup_targets().items()):
                if not source.is_file(): continue
                if source.stat().st_size>MAX_TOTAL_BYTES:
                    raise ValueError("Base demasiado grande para una copia desde la interfaz.")
                staged=Path(temp)/f"{number}.sqlite3"
                _snapshot(source,staged)
                raw=staged.read_bytes(); total+=len(raw)
                if total>MAX_TOTAL_BYTES: raise ValueError("La copia supera 512 MiB de datos.")
                archive.writestr(member,raw)
                manifest["files"].append({"path":member,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
            reports=app_root("InfoHunter")/"reports"
            for file in sorted(reports.glob("*.pdf"))[:1000]:
                member="InfoHunter/reports/"+file.name
                target=_report_target(member)
                if not target.is_file(): continue
                if target.stat().st_size>25*1024*1024:
                    raise ValueError("Un informe supera 25 MiB.")
                raw=target.read_bytes()
                if not _valid_pdf(raw):
                    raise ValueError("Un PDF está incompleto; termina su generación antes de copiar.")
                total+=len(raw)
                if total>MAX_TOTAL_BYTES: raise ValueError("La copia supera 512 MiB de datos.")
                archive.writestr(member,raw)
                manifest["files"].append({"path":member,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
            manifest_text=json.dumps(manifest,ensure_ascii=False,indent=2)
            if len(manifest_text.encode("utf-8"))>MAX_MANIFEST_BYTES: raise ValueError("Manifiesto demasiado grande.")
            archive.writestr("manifest.json",manifest_text)
    value=contents.getvalue()
    if len(value)>MAX_ARCHIVE_BYTES: raise ValueError("La copia comprimida supera 256 MiB.")
    return value


def inspect_backup(raw: bytes) -> dict:
    if len(raw)>MAX_ARCHIVE_BYTES: raise ValueError("La copia supera 256 MiB.")
    allowed=backup_targets()
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names=archive.namelist()
            if len(names)>1005 or len(names)!=len(set(names)):
                raise ValueError("La copia contiene miembros repetidos o demasiados archivos.")
            for name in set(names)-set(allowed)-{"manifest.json"}: _report_target(name)
            sizes=sum(item.file_size for item in archive.infolist())
            if sizes>MAX_TOTAL_BYTES or any(item.flag_bits&1 for item in archive.infolist()):
                raise ValueError("Tamaño o cifrado de archivo no admitido.")
            if archive.getinfo("manifest.json").file_size>MAX_MANIFEST_BYTES: raise ValueError("Manifest too large")
            manifest=json.loads(archive.read("manifest.json"))
            if not isinstance(manifest,dict) or manifest.get("schema")!="hunter.backup/v1" or not isinstance(manifest.get("files"),list):
                raise ValueError("Formato de copia no reconocido.")
            if not isinstance(manifest.get("created_at"),str): raise ValueError("Falta la fecha de creación de la copia.")
            stamp=datetime.fromisoformat(manifest["created_at"].replace("Z","+00:00"))
            if stamp.tzinfo is None or stamp.utcoffset() is None: raise ValueError("La fecha de la copia necesita zona horaria.")
            listed=[item["path"] for item in manifest["files"]]
            if len(listed)!=len(set(listed)) or set(listed)!=set(names)-{"manifest.json"}:
                raise ValueError("El manifiesto no coincide con los archivos.")
            for item in manifest["files"]:
                value=archive.read(item["path"])
                if len(value)!=item["size"] or hashlib.sha256(value).hexdigest()!=item["sha256"]:
                    raise ValueError("Una base de la copia está dañada o ha cambiado.")
                if item["path"] not in allowed:
                    if len(value)>25*1024*1024 or not _valid_pdf(value): raise ValueError("Informe PDF no válido.")
                elif not value.startswith(b"SQLite format 3\0"):
                    raise ValueError("Un archivo de la copia no es una base SQLite.")
            return manifest
    except (zipfile.BadZipFile,KeyError,TypeError,json.JSONDecodeError,UnicodeError) as error:
        raise ValueError("Copia ZIP o manifiesto no válido.") from error


def assert_stopped():
    busy=[name for name in manager.APPS if manager.port_busy(manager.APPS[name])]
    if busy: raise ValueError("Detén estas aplicaciones antes de restaurar: "+", ".join(busy))
    writers=manager.active_writers()
    if writers: raise ValueError("Cierra los procesos de escritura antes de restaurar: "+", ".join(str(row.get("pid")) for row in writers))
    runtime=data_root("WatchHunter")/"scheduler.sqlite3"
    if runtime.exists():
        with closing(sqlite3.connect(runtime.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
            row=db.execute("SELECT payload,heartbeat FROM scheduler WHERE id=1").fetchone()
        if row:
            state=json.loads(row[0])
            if state.get("state") in {"starting","running"} and time.time()-row[1]<30:
                raise ValueError("Detén también el recolector de WatchHunter y espera a que termine su consulta.")


def _install(source: Path,destination: Path):
    destination.parent.mkdir(parents=True,exist_ok=True)
    if destination.suffix.lower()==".pdf":
        os.replace(source,destination)
        return
    # SQLite's backup API serializes the write transaction and preserves WAL
    # semantics. Never unlink a database's live journal or replace its inode.
    with closing(sqlite3.connect(source)) as src:
        with closing(sqlite3.connect(destination,timeout=10)) as dst:
            _copy_sqlite(src,dst)


def restore_backup(raw: bytes,confirm: bool=False) -> dict:
    if confirm is not True: raise ValueError("Confirma la restauración de los datos seleccionados.")
    manifest=inspect_backup(raw)
    assert_stopped()
    targets=_targets_for(manifest)
    installed=[]; rollback={}; preserve_rollback=False
    # Stage beside destination files so replacing across drives remains atomic per file.
    staged={}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for item in manifest["files"]:
                key=item["path"]; target=targets[key]
                target.parent.mkdir(parents=True,exist_ok=True)
                with tempfile.NamedTemporaryFile(prefix="hunter-restore-",suffix=".sqlite3",dir=target.parent,delete=False) as handle:
                    stage=Path(handle.name); staged[key]=stage
                    handle.write(archive.read(key))
                if target.suffix.lower()!=".pdf":
                    with closing(sqlite3.connect(stage)) as db:
                        if db.execute("PRAGMA quick_check").fetchone()[0]!="ok": raise ValueError("La base restaurada no supera la integridad.")
                if target.exists():
                    old=tempfile.NamedTemporaryFile(prefix="hunter-rollback-",suffix=".sqlite3",dir=target.parent,delete=False)
                    old.close(); rollback[key]=Path(old.name)
                    if target.suffix.lower()==".pdf": shutil.copy2(target,rollback[key])
                    else: _snapshot(target,rollback[key])
                else: rollback[key]=None
        assert_stopped()
        for item in manifest["files"]:
            key=item["path"]
            installed.append(key)
            _install(staged[key],targets[key])
        return {"restored":installed,"created_at":manifest["created_at"]}
    except Exception:
        errors=[]
        for key in reversed(installed):
            try:
                if rollback[key] is None: targets[key].unlink(missing_ok=True)
                else: _install(rollback[key],targets[key])
            except Exception as error:
                preserve_rollback=True
                errors.append(str(error))
        if errors:
            preserve_rollback=True
            raise RuntimeError("Restauración incompleta; conserva los archivos hunter-rollback junto a las bases: "+"; ".join(errors)) from None
        raise
    finally:
        for path in [*staged.values(),*(path for path in rollback.values() if path is not None and not preserve_rollback)]:
            try: path.unlink(missing_ok=True)
            except OSError: pass  # Leave a recoverable staging file rather than masking the real error.
