"""CLI: python -m huntersuite.briefing {fuentes,generar,listar,ver,estado,exportar}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .export import export_briefing
from .pipeline import generate
from .sources import catalog
from .storage import STATUSES, BriefingStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="huntersuite.briefing",
        description="Generador de briefing CTI en español (borrador con revisión humana).",
    )
    parser.add_argument("--db", help="Ruta de la base SQLite (defecto: data/briefing.sqlite3)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("fuentes", help="Catálogo de fuentes y condiciones")

    generar = sub.add_parser("generar", help="Ingerir fuentes y generar un borrador")
    generar.add_argument("--horas", type=int, default=24, help="Ventana de análisis (defecto 24)")
    generar.add_argument(
        "--fuente",
        action="append",
        dest="fuentes",
        help="Limitar a esta fuente (repetible)",
    )
    generar.add_argument("--perfil", default="personal")
    generar.add_argument("--salida", help="Escribir el Markdown también en este fichero")
    generar.add_argument("--json", action="store_true", help="Metadatos en JSON en vez del texto")

    listar = sub.add_parser("listar", help="Briefings archivados")
    listar.add_argument("--limite", type=int, default=20)

    ver = sub.add_parser("ver", help="Mostrar un briefing archivado")
    ver.add_argument("id", type=int)

    estado = sub.add_parser("estado", help="Cambiar estado: draft -> reviewed -> published")
    estado.add_argument("id", type=int)
    estado.add_argument("estado", choices=STATUSES)

    exportar = sub.add_parser("exportar", help="Exportar un briefing revisado/publicado (md, html, pdf)")
    exportar.add_argument("id", type=int)
    exportar.add_argument("--formato", choices=("md", "html", "pdf"), default="md")
    exportar.add_argument("--salida", required=True, help="Fichero de destino")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "fuentes":
        for source in catalog():
            mark = "activa" if source.enabled else "inactiva"
            print(
                f"{source.id}\t{mark}\t{source.kind}\t{source.source_type}\t"
                f"{source.language}\t{source.name}\t{source.url}\t{source.terms}"
            )
        return 0

    with BriefingStore(args.db) as store:
        if args.command == "generar":
            briefing = generate(store, source_ids=args.fuentes, hours=args.horas, profile=args.perfil)
            if args.salida:
                Path(args.salida).write_text(briefing.markdown, encoding="utf-8")
            if args.json:
                print(
                    json.dumps(
                        {
                            "id": briefing.id,
                            "date": briefing.date,
                            "status": briefing.status,
                            "stories": len(briefing.stories),
                            "failures": briefing.failures,
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                print(briefing.markdown, end="")
                print(f"[briefing #{briefing.id} guardado como draft]", file=sys.stderr)
            return 0
        if args.command == "listar":
            for row in store.list_briefings(args.limite):
                print(f"#{row['id']}\t{row['date']}\t{row['status']}\t{row['language']}\t{row['profile']}")
            return 0
        if args.command == "ver":
            row = store.get_briefing(args.id)
            if row is None:
                print(f"Briefing no encontrado: {args.id}", file=sys.stderr)
                return 1
            print(row["markdown"], end="")
            return 0
        if args.command == "estado":
            try:
                store.set_status(args.id, args.estado)
            except ValueError as error:
                print(str(error), file=sys.stderr)
                return 1
            print(f"Briefing #{args.id}: {args.estado}")
            return 0
        if args.command == "exportar":
            row = store.get_briefing(args.id)
            if row is None:
                print(f"Briefing no encontrado: {args.id}", file=sys.stderr)
                return 1
            if row["status"] == "draft":
                print(
                    "Solo se exportan briefings reviewed o published; revisa el borrador primero.",
                    file=sys.stderr,
                )
                return 1
            data = export_briefing(row["markdown"], args.formato, f"Briefing CTI {row['date']}")
            Path(args.salida).write_bytes(data)
            print(f"Briefing #{args.id} exportado a {args.salida} ({len(data)} bytes)")
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
