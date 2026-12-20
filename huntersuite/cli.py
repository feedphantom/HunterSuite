"""Unified ``hunter`` command line for the Hunter suite.

One entry point for scripting the suite without opening the panel:

    hunter estado [--json]
    hunter update [--check] [--write-pins] [--dry-run] [--json]
    hunter buscar <texto> [--severidad S] [--tipo T] [--caso ID]
                          [--desde F] [--hasta F] [--entidad E] [--json]
    hunter indice refrescar|estado|podar [--json]
    hunter analizar info|apt|watch [args de su CLI...]
    hunter analizar detection <log> [--indicators FILE] [--salida bundle.json]
    hunter analizar reverse <fichero> [--salida bundle.json]
    hunter exportar bundle <bundle.json> [--formato html|md|csv|json] [--tlp AMBER]
    hunter exportar caso <id>|--listar [--formato ...]
    hunter exportar indice [--formato json|csv]

Design rules, same as the rest of the suite: local-first (the only
network use is whatever an explicitly delegated tool CLI does, e.g.
InfoHunter OSINT or the WatchHunter collector, plus the explicit
``hunter update --check`` release lookup; ``estado`` only probes
localhost ports and plain ``hunter update`` reads local files only),
no downloads or installs -- ``update`` reports and prints the exact
by-hand commands, and only ``--check --write-pins`` writes, refreshing
``suite_versions.json`` pins to verified release tags -- no
attribution, and a
missing tool checkout is an error, never a silent fallback. Tools
with an existing CLI (InfoHunter, APTHunter, WatchHunter) are reused
as-is via subprocess in their own checkout/interpreter;
DetectionHunter and ReverseHunter run through a hidden runner
subcommand in their own interpreter so their packages never shadow
HunterSuite's in this process. ReverseHunter triage is static: the
sample is read as bytes and never executed.

HunterSuite already pins the published ``hunter-shared`` package
(v0.3.0, by full commit SHA); ``hunter_common`` / ``hunter_bridge``
are thin local shims re-exporting ``hunter_shared.*`` and new code
imports ``hunter_shared`` directly. ``huntersuite/reports.py`` is
still a local copy of ``hunter_shared.reports``, kept for now;
replacing it with the package import is a separate migration.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from hunter_bridge import (
    index_stats,
    list_cases,
    search_count,
    search_facets,
    search_index,
    suite_data_dir,
)
from hunter_common import load_bundle, make_bundle

from . import catalog, reports
from .config import APPS, app_root, apps_root, data_root, interpreter
from .search_tools import filter_by_entity, plain_snippet
from .update import UpdateError, apply_pin_updates, fetch_all_latest, plan_pin_updates, update_report
from .versions import ManifestError, load_manifest, read_installed_version

SUITE_ROOT = Path(__file__).resolve().parents[1]

ALIASES = {
    "info": "InfoHunter", "infohunter": "InfoHunter",
    "apt": "APTHunter", "apthunter": "APTHunter",
    "watch": "WatchHunter", "watchhunter": "WatchHunter",
    "detection": "DetectionHunter", "detectionhunter": "DetectionHunter",
    "reverse": "ReverseHunter", "reversehunter": "ReverseHunter",
    "case": "CaseHunter", "casehunter": "CaseHunter",
}

# Existing per-tool CLIs reused verbatim (script relative to checkout).
DELEGATED_CLIS = {
    "InfoHunter": "main.py",
    "APTHunter": "apt_hunter.py",
    "WatchHunter": "collector.py",
}


class CliError(Exception):
    """User-facing error; exit code 2."""


def _tool_python(name: str) -> str:
    try:
        return str(interpreter(name))
    except ValueError:
        return sys.executable


def _require_checkout(name: str) -> Path:
    root = app_root(name)
    if not (root / "app.py").is_file():
        raise CliError(
            f"{name} no está descargado en {root}. Descárgalo desde el "
            f"panel de HunterSuite; la CLI no descarga ni instala nada.")
    return root


def build_analyze_command(tool: str, args: list[str]) -> tuple[list[str], Path]:
    """Command + cwd for `analizar`, without running anything."""
    name = ALIASES.get(tool.casefold())
    if name is None:
        raise CliError(f"Herramienta desconocida: {tool!r}. "
                       f"Opciones: {', '.join(sorted(set(ALIASES)))}")
    if name == "CaseHunter":
        raise CliError("CaseHunter no analiza: usa `hunter exportar caso "
                       "<id>` o el panel para gestionar expedientes.")
    root = _require_checkout(name)
    python = _tool_python(name)
    if name in DELEGATED_CLIS:
        return [python, str(root / DELEGATED_CLIS[name]), *args], root
    runner = "_detection" if name == "DetectionHunter" else "_reverse"
    if not args or args[0].startswith("-"):
        raise CliError(f"Uso: hunter analizar {tool} <fichero> "
                       "[--indicators FILE] [--salida bundle.json]")
    resolved = [str(Path(args[0]).expanduser().resolve()), *args[1:]]
    return ([python, "-m", "huntersuite.cli", runner, *resolved], root)


def _run_analyze(tool: str, args: list[str], dry_run: bool) -> int:
    command, cwd = build_analyze_command(tool, args)
    if dry_run:
        print(json.dumps({"command": command, "cwd": str(cwd)},
                         ensure_ascii=False, indent=2))
        return 0
    env = dict(os.environ)
    # The hidden runners import huntersuite.cli from this checkout while
    # running with the tool's interpreter and cwd.
    env["PYTHONPATH"] = os.pathsep.join(
        [str(SUITE_ROOT), env["PYTHONPATH"]] if env.get("PYTHONPATH")
        else [str(SUITE_ROOT)])
    return subprocess.run(command, cwd=cwd, env=env).returncode


def _runner_detection(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hunter analizar detection")
    parser.add_argument("file")
    parser.add_argument("--indicators", help="Fichero de indicadores (uno por línea)")
    parser.add_argument("--salida", help="Escribir el bundle JSON en esta ruta")
    args = parser.parse_args(argv)
    from detectionhunter.engine import analyze, results_bundle
    from detectionhunter.indicators import parse_indicators
    from detectionhunter.ingest import parse_events_with_warnings

    path = Path(args.file)
    result = parse_events_with_warnings(path.read_bytes(), path.name)
    indicators, rejected = ([], [])
    if args.indicators:
        indicators, rejected = parse_indicators(
            Path(args.indicators).read_text(encoding="utf-8", errors="replace"))
    status: dict = {}
    findings = analyze(result.events, indicators, status=status)
    bundle = results_bundle(findings, indicators)
    summary = {"tool": "DetectionHunter", "file": path.name,
               "events": len(result.events), "findings": len(findings),
               "warnings": list(result.warnings)[:20],
               "rejected_indicators": rejected[:20],
               "limited": bool(status.get("limited"))}
    if args.salida:
        Path(args.salida).write_text(
            json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["bundle"] = args.salida
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _runner_reverse(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hunter analizar reverse")
    parser.add_argument("file")
    parser.add_argument("--salida", help="Escribir el bundle JSON en esta ruta")
    args = parser.parse_args(argv)
    from reversehunter.bundle import static_bundle
    from reversehunter.static import analyze_bytes

    path = Path(args.file)
    report = analyze_bytes(path.read_bytes(), path.name)  # never executed
    bundle = static_bundle(report)
    summary = {"tool": "ReverseHunter", "file": path.name,
               "format": report.get("format"), "size": report.get("size"),
               "sha256": report.get("hashes", {}).get("sha256"),
               "entropy": report.get("entropy"),
               "findings": len(bundle["findings"]),
               "executed": False}
    if args.salida:
        Path(args.salida).write_text(
            json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["bundle"] = args.salida
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


@contextmanager
def _readonly_db(path: Path):
    # sqlite3's own context manager commits/rolls back but does not
    # close; an open handle locks the file on Windows.
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        yield db
    finally:
        db.close()


def suite_status() -> dict:
    """Pinned vs installed versions, checkouts, ports and index (local)."""
    try:
        manifest = load_manifest()
        pins = manifest["applications"]
        suite_version = manifest["suite_version"]
    except ManifestError as error:
        pins, suite_version = {}, f"error: {error}"
    from .manager import port_busy

    tools = []
    for name, port in sorted(APPS.items()):
        root = app_root(name)
        present = (root / "app.py").is_file()
        installed = read_installed_version(root) if present else None
        pin = pins.get(name, {})
        tools.append({
            "name": name, "port": port, "present": present,
            "path": str(root), "installed_version": installed,
            "pinned_version": pin.get("version"),
            "matches_pin": bool(installed and installed == pin.get("version")),
            "interpreter": _tool_python(name) if present else None,
            "port_busy": port_busy(port),
        })
    data_dir = suite_data_dir()
    index = {"data_dir": str(data_dir), "exists": False, "records": {},
             "pending_deliveries": 0}
    exchange = data_dir / "exchange.sqlite3"
    if exchange.is_file():
        try:
            with _readonly_db(exchange) as db:
                index["records"] = {
                    row["producer"]: row["n"] for row in db.execute(
                        "SELECT producer, count(*) AS n FROM search_items "
                        "GROUP BY producer ORDER BY producer")}
                index["pending_deliveries"] = db.execute(
                    "SELECT count(*) FROM deliveries WHERE status='pending'"
                ).fetchone()[0]
            index["exists"] = True
        except sqlite3.Error as error:
            index["error"] = str(error)[:200]
    return {"suite_version": suite_version, "apps_root": str(apps_root()),
            "tools": tools, "index": index}


def _cmd_estado(args) -> int:
    status = suite_status()
    if args.json:
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return 0
    print(f"HunterSuite {status['suite_version']} · apps en {status['apps_root']}")
    for tool in status["tools"]:
        if not tool["present"]:
            state = "no descargada"
        elif tool["matches_pin"]:
            state = f"v{tool['installed_version']} (pin OK)"
        else:
            state = (f"v{tool['installed_version'] or '?'} "
                     f"(pin v{tool['pinned_version'] or '?'})")
        running = " · puerto ocupado" if tool["port_busy"] else ""
        print(f"  {tool['name']:<16} :{tool['port']}  {state}{running}")
    index = status["index"]
    if index["exists"]:
        records = ", ".join(f"{k}={v}" for k, v in index["records"].items())
        print(f"Índice compartido: {records or 'vacío'} · "
              f"entregas pendientes: {index['pending_deliveries']}")
    else:
        print(f"Índice compartido: aún no existe ({index['data_dir']})")
    return 0


_UPDATE_LABELS = {"up_to_date": "al día", "outdated": "DESACTUALIZADA",
                  "missing": "no descargada", "ahead": "por encima del pin",
                  "unknown": "versión desconocida"}


def _cmd_update(args) -> int:
    """Installed vs pinned locally; --check adds latest GitHub releases.

    Exit 0 only when everything matches its pin (and, with --check,
    no newer release and no check error); 1 when there is something
    to update or review. Nothing is downloaded or installed, ever:
    outdated/missing rows carry the exact by-hand commands, and
    --write-pins only refreshes suite_versions.json to verified tags.
    """
    if args.write_pins and not args.check:
        raise CliError("--write-pins exige --check: los pins solo se "
                       "refrescan a tags de release verificados en GitHub.")
    if args.dry_run and not args.write_pins:
        raise CliError("--dry-run solo tiene sentido con "
                       "--check --write-pins.")
    latest = fetch_all_latest() if args.check else None
    report = update_report(check=args.check, latest=latest)
    planned: list[dict] = []
    written: list[dict] = []
    if args.write_pins:
        try:
            planned = plan_pin_updates(report)
            if planned and not args.dry_run:
                written = apply_pin_updates(planned)
                # Rebuild against the new pins (same verified latest
                # data, no second network pass) so commands target
                # the refreshed known-good combination.
                report = update_report(check=True, latest=latest)
        except UpdateError as error:
            raise CliError(str(error)) from None
    report["pin_changes_planned"] = planned
    report["pins_written"] = written
    report["dry_run"] = bool(args.dry_run)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if report["update_available"] else 0
    scope = ("con red: últimas releases de GitHub consultadas"
             if args.check else
             "sin red: solo ficheros locales (usa --check para "
             "consultar las últimas releases en GitHub)")
    print(f"HunterSuite {report['suite_version']} · apps en "
          f"{report['apps_root']} · {scope}")
    for row in [report["suite"], *report["tools"]]:
        installed = (f"v{row['installed_version']}"
                     if row["installed_version"] else "-")
        line = (f"  {row['name']:<16} instalada {installed:<8} "
                f"pin v{row['pinned_version'] or '?':<8} "
                f"{_UPDATE_LABELS[row['status']]}")
        if args.check:
            latest_text = (f"v{row['latest_version']}"
                           if row["latest_version"] else "?")
            line += f" · última release {latest_text}"
            if row["check_error"]:
                line += f" · error de consulta: {row['check_error']}"
        print(line)
        for note in row["notes"]:
            print(f"    nota: {note}")
    shared = report["hunter_shared"]
    shared_line = (f"  {'hunter-shared':<16} pin "
                   f"v{shared['pinned_version'] or '?'} "
                   f"(SHA {(shared['pinned_sha'] or '?')[:12]}…)")
    if args.check:
        shared_line += (f" · última release "
                        f"v{shared['latest_version'] or '?'}"
                        + (" · DESACTUALIZADO" if shared["status"] == "outdated" else "")
                        + (f" · error de consulta: {shared['check_error']}"
                           if shared["check_error"] else ""))
    print(shared_line)
    for note in shared["notes"]:
        print(f"    nota: {note}")
    if planned and args.dry_run:
        print("Pins que se refrescarían (--dry-run, nada escrito): "
              + ", ".join(f"{c['name']} v{c['from']} -> v{c['to']}"
                          for c in planned))
    elif written:
        print("Pins refrescados en suite_versions.json: "
              + ", ".join(f"{c['name']} v{c['from']} -> v{c['to']}"
                          for c in written)
              + ". Actualiza la tabla del README y re-ejecuta la demo "
                "end-to-end antes de dar la combinación por probada; "
                "ningún checkout se ha tocado.")
    elif args.write_pins:
        print("Pins ya al día con las últimas releases; nada que escribir.")
    command_rows = [row for row in [report["suite"], *report["tools"]]
                    if row["commands"]]
    if command_rows:
        print("La CLI no descarga ni instala nada; comandos exactos "
              "para actualizar a mano:")
        for row in command_rows:
            print(f"  {row['name']}:")
            for command in row["commands"]:
                print(f"    {command}")
    if not report["update_available"]:
        print("Todo al día con la combinación fijada"
              + (" y con las últimas releases." if args.check else "."))
    return 1 if report["update_available"] else 0


def _split_values(values: list[str] | None) -> list[str] | None:
    """Repeatable/comma-separated filter values, or None when empty."""
    parts = [part.strip() for value in values or []
             for part in value.split(",") if part.strip()]
    return parts or None


def _check_date(value: str | None, flag: str) -> str | None:
    if value is None:
        return None
    try:
        date.fromisoformat(value)
    except ValueError:
        raise CliError(f"{flag} espera una fecha YYYY-MM-DD: {value!r}") \
            from None
    return value


def _resolve_case(value: str | None) -> str | None:
    """Case id as given, or the unique case whose title matches."""
    if not value:
        return None
    cases = list_cases(include_closed=True)
    if any(case["id"] == value for case in cases):
        return value
    matches = [case["id"] for case in cases
               if case["title"].casefold() == value.casefold()]
    return matches[0] if len(matches) == 1 else value


def _cmd_buscar(args) -> int:
    if not (suite_data_dir() / "exchange.sqlite3").is_file():
        print("El índice compartido aún no existe; abre las herramientas "
              "o refresca el índice desde el panel "
              "(`hunter indice refrescar`).")
        return 0
    if args.limit < 1 or args.offset < 0:
        raise CliError("--limit debe ser >= 1 y --offset >= 0.")
    producers = [ALIASES[args.producer.casefold()]] if args.producer else None
    filters = {
        "producers": producers,
        "severities": _split_values(args.severidad),
        "kinds": _split_values(args.kind),
        "entity_types": _split_values(args.tipo),
        "case_id": _resolve_case(args.caso),
        "since": _check_date(args.desde, "--desde"),
        "until": _check_date(args.hasta, "--hasta"),
    }
    query = args.query or (args.entidad or "")
    if args.facetas:
        facets = search_facets(query, **filters)
        print(json.dumps(facets, ensure_ascii=False, indent=2))
        return 0
    if args.entidad:
        # Exact normalized-entity match is a post-filter over the
        # ranked rows (bounded like the index itself), then paginate.
        rows = filter_by_entity(
            search_index(query, limit=1000, **filters), args.entidad)
        total = len(rows)
        hits = rows[args.offset:args.offset + args.limit]
    else:
        total = search_count(query, **filters)
        hits = search_index(query, limit=args.limit, offset=args.offset,
                            **filters)
    if args.json:
        print(json.dumps(hits, ensure_ascii=False, indent=2, default=str))
        return 0
    for hit in hits:
        print(f"[{hit['producer']}] {hit['title']} "
              f"({hit.get('severity', 'info')})"
              + (f" · caso: {hit['case_label']}" if hit.get("case_label") else ""))
        snippet = plain_snippet(hit.get("snippet"))
        if snippet:
            print(f"    {snippet}")
    print(f"Mostrando {len(hits)} de {total} resultado(s)"
          + (f" (offset {args.offset})" if args.offset else "")
          + ". Una coincidencia previa no establece identidad ni "
            "atribución.")
    return 0


def _cmd_indice(args) -> int:
    exchange = suite_data_dir() / "exchange.sqlite3"
    if args.accion == "refrescar":
        report = catalog.refresh_index()
        if args.podar:
            report = report + catalog.prune_index()
    elif not exchange.is_file():
        # estado/podar never create the exchange database.
        print("El índice compartido aún no existe; créalo con "
              "`hunter indice refrescar`.")
        return 0
    elif args.accion == "estado":
        stats = index_stats()
        if args.json:
            print(json.dumps({"data_dir": str(suite_data_dir()),
                              "records": stats,
                              "total": sum(row["records"] for row in stats)},
                             ensure_ascii=False, indent=2))
            return 0
        for row in stats:
            print(f"  {row['producer']:<16} {row['records']} registro(s) · "
                  f"actualizado {row['updated_at']}")
        print(f"Total: {sum(row['records'] for row in stats)} registro(s) "
              f"en {exchange}")
        return 0
    else:  # podar
        producer = ALIASES[args.producer.casefold()] if args.producer else None
        report = catalog.prune_index(producer)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    for row in report:
        if "records" in row:
            line = f"  {row['app']:<16} {row['records']} indexado(s)"
            detail = row.get("detail")
            if isinstance(detail, dict) and detail:
                line += " (" + ", ".join(
                    f"{label}: {count}"
                    for label, count in detail.items()) + ")"
        else:
            line = f"  {row['app']:<16} {row['removed']} podado(s)"
            namespaces = row.get("namespaces") or {}
            if namespaces:
                line += " (" + ", ".join(
                    f"{label}: -{counts['removed']}/"
                    f"={counts['kept']}"
                    for label, counts in namespaces.items()) + ")"
        if row["status"] != "ok":
            skipped = "; ".join(row.get("skipped") or [])
            detail = row.get("detail")
            reason = skipped or (detail if isinstance(detail, str)
                                 else "")
            line += f" · {row['status']}" + (f": {reason}" if reason
                                             else "")
        print(line)
    return 0


def _emit(data: bytes, output: str | None, force: bool) -> int:
    if not output:
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is not None:
            buffer.write(data)
            if not data.endswith(b"\n"):
                buffer.write(b"\n")
        else:  # redirected stdout (tests, embedding)
            sys.stdout.write(data.decode("utf-8", errors="replace"))
            if not data.endswith(b"\n"):
                sys.stdout.write("\n")
        return 0
    path = Path(output).expanduser()
    if path.exists() and not force:
        raise CliError(f"{path} ya existe; usa --force para sobrescribir.")
    path.write_bytes(data)
    print(f"Escrito {path} ({len(data)} bytes).", file=sys.stderr)
    return 0


def render_bundle(bundle: dict, formato: str, tlp: str, title: str,
                  language: str) -> bytes:
    if formato == "html":
        return reports.bundle_html(bundle, title=title, tlp=tlp,
                                   language=language).encode("utf-8")
    if formato == "md":
        return reports.bundle_markdown(bundle, title=title, tlp=tlp,
                                       language=language).encode("utf-8")
    if formato == "csv":
        return reports.findings_csv(bundle, tlp=tlp)
    return json.dumps(load_bundle(json.dumps(bundle, ensure_ascii=False)),
                      ensure_ascii=False, indent=2).encode("utf-8")


def _case_bundle(case_id: str) -> tuple[dict, str]:
    db_path = data_root("CaseHunter") / "casehunter.db"
    if not db_path.is_file():
        raise CliError(f"No hay base de datos de CaseHunter en {db_path}.")
    with _readonly_db(db_path) as db:
        case = db.execute("SELECT * FROM cases WHERE id=?",
                          (case_id,)).fetchone()
        if case is None:
            raise CliError(f"Caso no encontrado: {case_id}. "
                           "Lista los casos con `hunter exportar caso --listar`.")
        findings = []
        for row in db.execute("SELECT * FROM findings WHERE case_id=?",
                              (case_id,)):
            finding = dict(row)
            for key in ("entity_values", "evidence"):
                try:
                    finding[key] = json.loads(finding.get(key) or
                                              ("[]" if key == "entity_values" else "{}"))
                except (TypeError, ValueError):
                    finding[key] = [] if key == "entity_values" else {}
            findings.append(finding)
        entities = [dict(row) for row in db.execute(
            "SELECT type, value, label FROM entities WHERE case_id=?",
            (case_id,))]
    bundle = make_bundle("CaseHunter", findings, entities)
    bundle["case"] = {"id": case["id"], "title": case["title"]}
    return bundle, case["title"]


def _cmd_exportar(args) -> int:
    if args.kind == "bundle":
        bundle = load_bundle(Path(args.file).expanduser().read_bytes())
        title = args.titulo
    elif args.kind == "caso":
        if args.listar:
            db_path = data_root("CaseHunter") / "casehunter.db"
            if not db_path.is_file():
                raise CliError(f"No hay base de datos de CaseHunter en {db_path}.")
            with _readonly_db(db_path) as db:
                for row in db.execute(
                        "SELECT id, title, status FROM cases ORDER BY title"):
                    print(f"{row['id']}  [{row['status']}]  {row['title']}")
            return 0
        if not args.file:
            raise CliError("Uso: hunter exportar caso <id> (o --listar).")
        bundle, title = _case_bundle(args.file)
        title = args.titulo or title
    else:  # indice
        exchange = suite_data_dir() / "exchange.sqlite3"
        if not exchange.is_file():
            raise CliError("El índice compartido aún no existe.")
        with _readonly_db(exchange) as db:
            rows = [dict(row) for row in db.execute(
                "SELECT producer, id, case_label, title, severity, kind, "
                "source, observed_at, updated_at FROM search_items "
                "ORDER BY producer, title")]
        if args.formato == "csv":
            buffer = io.StringIO(newline="")
            writer = csv.DictWriter(
                buffer, fieldnames=list(rows[0]) if rows else
                ["producer", "id", "title"])
            writer.writeheader()
            writer.writerows(rows)
            return _emit(buffer.getvalue().encode("utf-8-sig"),
                         args.output, args.force)
        return _emit(json.dumps(rows, ensure_ascii=False, indent=2).encode(),
                     args.output, args.force)
    return _emit(render_bundle(bundle, args.formato, args.tlp, title,
                               args.idioma), args.output, args.force)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hunter",
        description="CLI unificada de la suite Hunter (local-first).")
    sub = parser.add_subparsers(dest="command")

    estado = sub.add_parser("estado", aliases=["status"],
                            help="Versiones fijadas/instaladas, puertos e índice")
    estado.add_argument("--json", action="store_true")

    update = sub.add_parser(
        "update", aliases=["actualizar"],
        help="Instaladas vs pins locales; --check consulta GitHub")
    update.add_argument("--check", action="store_true",
                        help="Consultar las últimas releases en GitHub "
                             "(única red de este comando; sin él, solo "
                             "ficheros locales)")
    update.add_argument("--write-pins", action="store_true",
                        help="Con --check: refrescar suite_versions.json "
                             "a los tags verificados (nunca degrada; "
                             "no toca checkouts)")
    update.add_argument("--dry-run", action="store_true",
                        help="Con --check --write-pins: mostrar los "
                             "cambios de pin sin escribir")
    update.add_argument("--json", action="store_true")

    buscar = sub.add_parser("buscar", aliases=["search"],
                            help="Buscar en el índice compartido local")
    buscar.add_argument("query", nargs="?", default="",
                        help="Texto (términos AND, \"frase\", prefijo*)")
    buscar.add_argument("--producer", choices=sorted(ALIASES))
    buscar.add_argument("--severidad", action="append", metavar="S",
                        help="Severidad (repetible o separada por comas)")
    buscar.add_argument("--tipo", action="append", metavar="T",
                        help="Tipo de entidad: domain, ip, cve… (repetible)")
    buscar.add_argument("--kind", action="append", metavar="K",
                        help="Kind del hallazgo (repetible)")
    buscar.add_argument("--caso", metavar="ID",
                        help="Id de expediente (o título exacto único)")
    buscar.add_argument("--desde", metavar="YYYY-MM-DD")
    buscar.add_argument("--hasta", metavar="YYYY-MM-DD")
    buscar.add_argument("--entidad", metavar="E",
                        help="Solo filas con esta entidad exacta "
                             "(normalizada; acepta forma defanged)")
    buscar.add_argument("--facetas", action="store_true",
                        help="Conteos por faceta en JSON, sin resultados")
    buscar.add_argument("--limit", type=int, default=50)
    buscar.add_argument("--offset", type=int, default=0)
    buscar.add_argument("--json", action="store_true")

    indice = sub.add_parser("indice", aliases=["index"],
                            help="Refrescar, ver o podar el índice local")
    indice.add_argument("accion",
                        choices=["refrescar", "estado", "podar",
                                 "refresh", "status", "prune"])
    indice.add_argument("--producer", choices=sorted(ALIASES),
                        help="Con `podar`: solo esta herramienta")
    indice.add_argument("--podar", action="store_true",
                        help="Con `refrescar`: podar después de refrescar")
    indice.add_argument("--json", action="store_true")

    analizar = sub.add_parser(
        "analizar", aliases=["analyze"],
        help="Analizar con una herramienta (reutiliza su CLI si la tiene)")
    analizar.add_argument("tool", choices=sorted(ALIASES))
    analizar.add_argument("--dry-run", action="store_true",
                          help="Mostrar el comando sin ejecutarlo")
    analizar.add_argument("args", nargs=argparse.REMAINDER,
                          help="Argumentos de la herramienta (tras -- si empiezan por -)")

    exportar = sub.add_parser("exportar", aliases=["export"],
                              help="Exportar bundle, caso o índice")
    exportar.add_argument("kind", choices=["bundle", "caso", "case", "indice", "index"])
    exportar.add_argument("file", nargs="?",
                          help="Bundle JSON o id de caso")
    exportar.add_argument("--listar", action="store_true",
                          help="Con `caso`: listar expedientes")
    exportar.add_argument("--formato", choices=["html", "md", "csv", "json"],
                          default="html")
    exportar.add_argument("--tlp", default="AMBER",
                          help="CLEAR|GREEN|AMBER|AMBER+STRICT|RED (def. AMBER)")
    exportar.add_argument("--titulo", default="")
    exportar.add_argument("--idioma", choices=["es", "en"], default="es")
    exportar.add_argument("-o", "--output")
    exportar.add_argument("--force", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("_detection", "_reverse"):
        runner = _runner_detection if argv[0] == "_detection" else _runner_reverse
        try:
            return runner(argv[1:])
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command in ("estado", "status"):
            return _cmd_estado(args)
        if args.command in ("update", "actualizar"):
            return _cmd_update(args)
        if args.command in ("buscar", "search"):
            return _cmd_buscar(args)
        if args.command in ("indice", "index"):
            args.accion = {"refresh": "refrescar", "status": "estado",
                           "prune": "podar"}.get(args.accion, args.accion)
            return _cmd_indice(args)
        if args.command in ("analizar", "analyze"):
            # argparse.REMAINDER swallows options after the tool name, so
            # accept --dry-run there too (but not after a literal --,
            # where it belongs to the delegated tool).
            tool_args = list(args.args)
            dry_run = args.dry_run
            head = tool_args.index("--") if "--" in tool_args else len(tool_args)
            if "--dry-run" in tool_args[:head]:
                dry_run = True
                tool_args = [a for a in tool_args[:head] if a != "--dry-run"] \
                    + tool_args[head:]
            if tool_args[:1] == ["--"]:
                tool_args = tool_args[1:]
            return _run_analyze(args.tool, tool_args, dry_run)
        if args.command in ("exportar", "export"):
            args.kind = {"case": "caso", "index": "indice"}.get(args.kind, args.kind)
            return _cmd_exportar(args)
    except CliError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
