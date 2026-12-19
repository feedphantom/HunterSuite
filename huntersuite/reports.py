"""Report rendering for Hunter bundles (local copy, kept for now).

HunterSuite already pins the published `hunter-shared` package
(v0.2.0, by full commit SHA), but this module is still a local copy
of `hunter_shared.reports`; replacing it with
`from hunter_shared import reports` is a separate migration. Keep
behaviour identical to the package version meanwhile.

One template for every tool: a printable HTML report (the browser's
"print to PDF" is the PDF path until a tool opts into a PDF engine),
a Markdown version, and a findings CSV. Every export carries a TLP
marking and an explicit "not verified" notice: bundle findings are
analyst records with provenance, not confirmed facts, and nothing
here performs attribution.

All bundle text is escaped before it reaches HTML, and source URLs
are only linked when :func:`hunter_shared.common.safe_web_url`
accepts them. Rendering is pure: no files, no network.
"""
from __future__ import annotations

import csv
import html
import io
import json

from hunter_common import load_bundle, safe_web_url, utc_now

TLP_LEVELS = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")

_TLP_NOTICES = {
    "CLEAR": "TLP:CLEAR — recipients may share this information without restriction, subject to standard copyright rules.",
    "GREEN": "TLP:GREEN — recipients may share this information with peers and partner organisations in their sector or community, but not via publicly accessible channels.",
    "AMBER": "TLP:AMBER — recipients may share this information only with members of their own organisation and clients who need to know it to protect themselves.",
    "AMBER+STRICT": "TLP:AMBER+STRICT — recipients may share this information only within their own organisation, on a need-to-know basis.",
    "RED": "TLP:RED — recipients may not share this information with any other party; it is for the named recipients only.",
}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

LIMITATIONS = (
    "Findings are unverified analyst records exported from a local Hunter "
    "tool. A finding's presence does not confirm the underlying fact, and "
    "no finding in this report establishes identity or attribution. "
    "Verify each item against its cited source before acting on it."
)


def normalize_tlp(value: object) -> str:
    """Return a canonical TLP level, defaulting to AMBER for bad input."""
    text = str(value or "").strip().upper().removeprefix("TLP:")
    return text if text in TLP_LEVELS else "AMBER"


def tlp_notice(value: object) -> str:
    return _TLP_NOTICES[normalize_tlp(value)]


def _clean(bundle: dict) -> dict:
    return load_bundle(json.dumps(bundle, ensure_ascii=False, allow_nan=False))


def _sorted_findings(bundle: dict) -> list[dict]:
    return sorted(
        bundle["findings"],
        key=lambda f: (_SEVERITY_ORDER.get(f.get("severity", "info"), 5),
                       f.get("title", "").casefold(), f.get("id", "")),
    )


def severity_counts(bundle: dict) -> dict:
    counts = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    for finding in _clean(bundle)["findings"]:
        counts[finding.get("severity", "info")] += 1
    return counts


def findings_csv(bundle: dict, tlp: object = "AMBER") -> bytes:
    """Findings as UTF-8 CSV (BOM for spreadsheet tools), TLP in a column."""
    clean = _clean(bundle)
    level = normalize_tlp(tlp)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["tlp", "producer", "id", "severity", "kind", "title",
                     "summary", "source", "source_url", "observed_at",
                     "event_at", "entity_values"])
    def cell(value):
        text = str(value)
        # Spreadsheet formula injection guard (titles/hostnames are data).
        return "'" + text if text.lstrip().startswith(
            ("=", "+", "-", "@", "\t", "\r")) else text

    for finding in _sorted_findings(clean):
        writer.writerow([cell(v) for v in [
            f"TLP:{level}", clean["producer"], finding["id"],
            finding.get("severity", "info"), finding.get("kind", ""),
            finding["title"], finding.get("summary", ""),
            finding.get("source", ""), safe_web_url(finding.get("source_url", "")),
            finding.get("observed_at", ""), finding.get("event_at", ""),
            "; ".join(finding.get("entity_values", [])),
        ]])
    return buffer.getvalue().encode("utf-8-sig")


def bundle_markdown(bundle: dict, *, title: str = "", tlp: object = "AMBER",
                    language: str = "es") -> str:
    """Markdown report; bundle text is kept literal (no HTML injection)."""
    clean = _clean(bundle)
    level = normalize_tlp(tlp)
    en = language == "en"
    heading = title.strip() or (f"{clean['producer']} report" if en
                                else f"Informe de {clean['producer']}")
    counts = severity_counts(clean)
    lines = [
        f"# {heading}",
        "",
        f"**{tlp_notice(level)}**",
        "",
        (f"- Producer: {clean['producer']}" if en else f"- Productor: {clean['producer']}"),
        (f"- Exported: {clean.get('exported_at') or '—'}" if en
         else f"- Exportado: {clean.get('exported_at') or '—'}"),
        (f"- Generated: {utc_now()}" if en else f"- Generado: {utc_now()}"),
        (f"- Findings: {len(clean['findings'])} "
         f"(critical {counts['critical']}, high {counts['high']}, "
         f"medium {counts['medium']}, low {counts['low']}, info {counts['info']})"
         if en else
         f"- Hallazgos: {len(clean['findings'])} "
         f"(críticos {counts['critical']}, altos {counts['high']}, "
         f"medios {counts['medium']}, bajos {counts['low']}, info {counts['info']})"),
        (f"- Entities: {len(clean['entities'])}" if en
         else f"- Entidades: {len(clean['entities'])}"),
        "",
        f"> {LIMITATIONS}",
        "",
        "## Findings" if en else "## Hallazgos",
        "",
    ]
    if not clean["findings"]:
        lines.append("_No findings._" if en else "_Sin hallazgos._")
    for finding in _sorted_findings(clean):
        lines.append(f"### [{finding.get('severity', 'info')}] {finding['title']}")
        lines.append("")
        if finding.get("summary"):
            lines += [finding["summary"], ""]
        meta = [f"`{finding['id']}`"]
        if finding.get("kind"):
            meta.append(finding["kind"])
        if finding.get("source"):
            meta.append(finding["source"])
        url = safe_web_url(finding.get("source_url", ""))
        if url:
            meta.append(url)
        if finding.get("observed_at"):
            meta.append(finding["observed_at"])
        lines.append("- " + " · ".join(meta))
        if finding.get("entity_values"):
            lines.append(("- Entities: " if en else "- Entidades: ")
                         + ", ".join(finding["entity_values"]))
        lines.append("")
    if clean["entities"]:
        lines += ["## Entities" if en else "## Entidades", ""]
        for entity in clean["entities"]:
            label = f" — {entity['label']}" if entity.get("label") else ""
            lines.append(f"- `{entity['type']}` {entity['value']}{label}")
        lines.append("")
    lines += ["---", f"TLP:{level} · Hunter Suite · local-first"]
    return "\n".join(lines) + "\n"


_CSS = """
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;color:#172033;
 margin:2rem auto;max-width:900px;padding:0 1rem;line-height:1.5}
h1{letter-spacing:-.03em;margin-bottom:.2rem} h2{margin-top:2rem}
.tlp{border:2px solid #b45309;background:#fffbeb;padding:.6rem .9rem;
 border-radius:.5rem;font-weight:600}
.meta{color:#475569} .notice{border-left:4px solid #f84b5c;background:#fff5f6;
 padding:.6rem .9rem}
table{border-collapse:collapse;width:100%;font-size:.92rem}
th,td{border:1px solid #e2e8f0;padding:.45rem .6rem;text-align:left;
 vertical-align:top} th{background:#f5f7fb}
.sev-critical,.sev-high{font-weight:700;color:#b91c1c}
.sev-medium{font-weight:600;color:#b45309}
footer{margin-top:2.5rem;color:#64748b;font-size:.85rem}
@media print{body{margin:0} a{color:inherit;text-decoration:none}}
"""


def bundle_html(bundle: dict, *, title: str = "", tlp: object = "AMBER",
                language: str = "es") -> str:
    """Self-contained printable HTML report (no external assets)."""
    clean = _clean(bundle)
    level = normalize_tlp(tlp)
    en = language == "en"
    esc = lambda value: html.escape(str(value), quote=True)  # noqa: E731
    heading = title.strip() or (f"{clean['producer']} report" if en
                                else f"Informe de {clean['producer']}")
    counts = severity_counts(clean)
    rows = []
    for finding in _sorted_findings(clean):
        url = safe_web_url(finding.get("source_url", ""))
        source = esc(finding.get("source", "") or "—")
        if url:
            source = f'<a href="{esc(url)}" rel="noopener noreferrer">{source}</a>'
        entities = "<br>".join(esc(v) for v in finding.get("entity_values", [])) or "—"
        rows.append(
            "<tr>"
            f'<td class="sev-{esc(finding.get("severity", "info"))}">'
            f'{esc(finding.get("severity", "info"))}</td>'
            f"<td><strong>{esc(finding['title'])}</strong>"
            + (f"<br>{esc(finding['summary'])}" if finding.get("summary") else "")
            + f'<br><span class="meta">{esc(finding["id"])}'
            + (f' · {esc(finding["kind"])}' if finding.get("kind") else "")
            + "</span></td>"
            f"<td>{source}</td><td>{entities}</td>"
            f"<td>{esc(finding.get('observed_at') or finding.get('event_at') or '—')}</td>"
            "</tr>")
    entity_rows = "".join(
        f"<tr><td>{esc(e['type'])}</td><td>{esc(e['value'])}</td>"
        f"<td>{esc(e.get('label') or '—')}</td></tr>"
        for e in clean["entities"])
    findings_head = ("Severity|Finding|Source|Entities|Observed" if en
                     else "Severidad|Hallazgo|Fuente|Entidades|Observado")
    th = "".join(f"<th>{esc(c)}</th>" for c in findings_head.split("|"))
    empty = ("<p><em>No findings.</em></p>" if en
             else "<p><em>Sin hallazgos.</em></p>")
    return f"""<!DOCTYPE html>
<html lang="{'en' if en else 'es'}">
<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(heading)} · TLP:{level}</title><style>{_CSS}</style></head>
<body>
<p class="tlp">{esc(tlp_notice(level))}</p>
<h1>{esc(heading)}</h1>
<p class="meta">{esc(clean['producer'])} ·
{'Exported' if en else 'Exportado'}: {esc(clean.get('exported_at') or '—')} ·
{'Generated' if en else 'Generado'}: {esc(utc_now())} ·
{len(clean['findings'])} {'findings' if en else 'hallazgos'}
(critical {counts['critical']}, high {counts['high']},
medium {counts['medium']}, low {counts['low']}, info {counts['info']}) ·
{len(clean['entities'])} {'entities' if en else 'entidades'}</p>
<p class="notice">{esc(LIMITATIONS)}</p>
<h2>{'Findings' if en else 'Hallazgos'}</h2>
{f'<table><thead><tr>{th}</tr></thead><tbody>{"".join(rows)}</tbody></table>' if rows else empty}
{f"<h2>{'Entities' if en else 'Entidades'}</h2><table><thead><tr><th>{'Type' if en else 'Tipo'}</th><th>{'Value' if en else 'Valor'}</th><th>{'Label' if en else 'Etiqueta'}</th></tr></thead><tbody>{entity_rows}</tbody></table>" if entity_rows else ''}
<footer>TLP:{level} · Hunter Suite · local-first ·
{'Unverified analyst records; verify against the cited source.' if en else 'Registros de analista sin verificar; contrasta con la fuente citada.'}
</footer>
</body></html>
"""


__all__ = [
    "TLP_LEVELS", "LIMITATIONS", "normalize_tlp", "tlp_notice",
    "severity_counts", "findings_csv", "bundle_markdown", "bundle_html",
]
