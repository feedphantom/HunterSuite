"""Fixed application registry; process and backup paths are never taken from feeds."""
from __future__ import annotations

import os
from pathlib import Path

from hunter_bridge import suite_data_dir

APPS = {"APTHunter":8501,"InfoHunter":8504,"WatchHunter":8510,"DetectionHunter":8511,"ReverseHunter":8513,"CaseHunter":8512}
# ReverseHunter keeps no database of its own: its findings persist only in
# the shared exchange index/deliveries (and in CaseHunter once delivered),
# so it has no DATABASES entry and no separate backup member.
DATABASES = {"WatchHunter":"watchhunter.db","DetectionHunter":"history.sqlite3","CaseHunter":"casehunter.db"}


def apps_root() -> Path:
    return Path(os.environ.get("HUNTER_SUITE_APPS_ROOT", Path(__file__).resolve().parents[2])).resolve()


def app_root(name: str) -> Path:
    if name not in APPS:
        raise ValueError("Unknown Hunter application")
    return apps_root() / name


def data_root(name: str) -> Path:
    value=Path(os.environ.get(name.upper()+"_DATA_DIR", app_root(name)/"data")).expanduser()
    return (value if value.is_absolute() else app_root(name)/value).resolve()


def interpreter(name: str) -> Path:
    for folder in (".venv", "venv"):
        for suffix in ("Scripts/python.exe", "bin/python"):
            path = app_root(name)/folder/suffix
            if path.is_file():
                return path
    raise ValueError(f"Prepara el entorno Python de {name} antes de iniciarlo.")


def backup_targets() -> dict[str, Path]:
    result = {f"{name}/{filename}":data_root(name)/filename for name,filename in DATABASES.items()}
    result["HunterSuite/exchange.sqlite3"] = suite_data_dir()/"exchange.sqlite3"
    return result
