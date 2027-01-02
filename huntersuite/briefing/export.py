"""Export a reviewed/published briefing as Markdown, printable HTML or PDF.

HunterSuite has no PDF library in its direct dependencies, so week 2
does not add a heavy one: HTML is printable from the browser and the
PDF is a small stdlib-only writer (Helvetica, A4, paginated). Emoji are
dropped in PDF (the base-14 fonts cannot render them); accents and
«» survive via Latin-1.
"""

from __future__ import annotations

import html
import re
import textwrap

_BOLD = re.compile(r"\*\*(.+?)\*\*")
_URL = re.compile(r"(https?://[^\s·]+)")
_EMOJI = re.compile("[\U0001f300-\U0001faff\u2600-\u27bf\ufe0f\u200d]+", flags=re.UNICODE)


def _inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = _BOLD.sub(r"<strong>\1</strong>", escaped)
    return _URL.sub(r'<a href="\1">\1</a>', escaped)


def markdown_to_html(markdown: str, title: str = "Briefing CTI") -> str:
    blocks: list[str] = []
    for raw in markdown.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("**Briefing CTI"):
            blocks.append(f"<h1>{_inline(line)}</h1>")
        elif re.match(r"^\d+\.\s", line):
            blocks.append(f"<h2>{_inline(line)}</h2>")
        elif line.startswith("**Qué debería vigilar hoy**"):
            blocks.append(f"<h2>{_inline(line)}</h2>")
        elif line.startswith("• "):
            blocks.append(f"<p class='watch'>{_inline(line)}</p>")
        else:
            blocks.append(f"<p>{_inline(line)}</p>")
    body = "\n".join(blocks)
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
body {{ font-family: Georgia, 'Times New Roman', serif; max-width: 760px;
       margin: 2rem auto; padding: 0 1rem; line-height: 1.55; color: #1a1a2e; }}
h1 {{ font-size: 1.6rem; border-bottom: 3px solid #b91c1c; padding-bottom: .4rem; }}
h2 {{ font-size: 1.15rem; margin-top: 1.6rem; }}
p {{ margin: .45rem 0; }}
.watch {{ margin-left: 1rem; }}
a {{ color: #1d4ed8; word-break: break-all; }}
@media print {{ body {{ margin: 0; }} a {{ color: inherit; text-decoration: none; }} }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


def _pdf_text(markdown: str) -> list[tuple[str, int, bool]]:
    """(line, font size, bold) rows, wrapped for A4."""
    rows: list[tuple[str, int, bool]] = []
    for raw in markdown.splitlines():
        line = _EMOJI.sub("", raw).strip()
        line = line.replace("—", "-").replace("…", "...")
        if not line:
            rows.append(("", 11, False))
            continue
        bold = line.startswith("**")
        size = (
            16
            if line.startswith("**Briefing CTI")
            else 12
            if bold and (re.match(r"^\d+\.", line) or "Qué debería" in line)
            else 11
        )
        plain = _BOLD.sub(r"\1", line)
        for wrapped in textwrap.wrap(plain, width=92) or [""]:
            rows.append((wrapped, size, bold))
    return rows


def _escape_pdf(text: str) -> bytes:
    raw = text.encode("latin-1", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def markdown_to_pdf(markdown: str) -> bytes:
    """Minimal paginated A4 PDF, stdlib only."""
    rows = _pdf_text(markdown)
    pages: list[list[tuple[str, int, bool]]] = []
    page: list[tuple[str, int, bool]] = []
    y = 800.0
    for text, size, bold in rows:
        step = size * 1.45
        if y - step < 48:
            pages.append(page)
            page, y = [], 800.0
        page.append((text, size, bold))
        y -= step
    pages.append(page)

    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)  # 1-based object number

    # Placeholder order: 1 catalog, 2 pages, 3/4 fonts, then page/content pairs.
    add(b"")
    add(b"")
    font_regular = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    font_bold = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    page_ids = []
    for rows_page in pages:
        stream = bytearray()
        y = 800.0
        for text, size, bold in rows_page:
            step = size * 1.45
            y -= step
            if not text:
                continue
            font = "F2" if bold else "F1"
            stream += f"BT /{font} {size} Tf 48 {y:.1f} Td (".encode() + _escape_pdf(text) + b") Tj ET\n"
        content_id = add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + bytes(stream) + b"endstream")
        page_id = add(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Contents {content_id} 0 R /Resources << /Font << "
            f"/F1 {font_regular} 0 R /F2 {font_bold} 0 R >> >> >>".encode()
        )
        page_ids.append(page_id)
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


def export_briefing(markdown: str, fmt: str, title: str = "Briefing CTI") -> bytes:
    if fmt == "md":
        return markdown.encode("utf-8")
    if fmt == "html":
        return markdown_to_html(markdown, title).encode("utf-8")
    if fmt == "pdf":
        return markdown_to_pdf(markdown)
    raise ValueError(f"Formato no válido: {fmt} (md, html, pdf)")
