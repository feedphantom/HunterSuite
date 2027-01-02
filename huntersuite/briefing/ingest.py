"""Ingestion: one source at a time, failures isolated per source.

The fetcher is injectable so tests run offline with fixtures. The default
fetcher uses urllib with a timeout and a size cap; no scraping of HTML
pages, only the RSS/API endpoints declared in the catalogue.
"""

from __future__ import annotations

import json
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from .models import Item, Source
from .normalize import normalize_item

Fetcher = Callable[[Source], bytes]

_MAX_BYTES = 8 * 1024 * 1024
_USER_AGENT = "HunterSuite-Briefing/0.1 (+local-first CTI briefing)"


def default_fetcher(source: Source) -> bytes:
    request = urllib.request.Request(source.url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - catalogue URLs only
        return response.read(_MAX_BYTES + 1)[:_MAX_BYTES]


def _parse_date(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        parsed = None
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(element: ET.Element, names: tuple[str, ...]) -> str:
    for child in element:
        if _localname(child.tag) in names:
            if _localname(child.tag) == "link" and child.get("href"):
                return child.get("href", "")
            return (child.text or "").strip()
    return ""


def parse_feed(source: Source, payload: bytes, captured_at: datetime) -> list[Item]:
    root = ET.fromstring(payload)
    entries = [
        element
        for element in root.iter()
        if _localname(element.tag) in ("item", "entry")
    ]
    items = []
    for entry in entries:
        title = _child_text(entry, ("title",))
        url = _child_text(entry, ("link", "guid", "id"))
        if not title or not url:
            continue
        summary = _child_text(entry, ("description", "summary", "content"))
        published = _parse_date(
            _child_text(entry, ("pubdate", "published", "updated", "date"))
        )
        items.append(
            Item(
                source_id=source.id,
                title=title,
                url=url,
                summary=summary,
                published_at=published,
                captured_at=captured_at,
            )
        )
    return items


def parse_kev(
    source: Source, payload: bytes, captured_at: datetime, limit: int = 100
) -> list[Item]:
    data = json.loads(payload.decode("utf-8", errors="replace"))
    vulnerabilities = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    rows = sorted(
        vulnerabilities, key=lambda row: row.get("dateAdded", ""), reverse=True
    )[:limit]
    items = []
    for row in rows:
        cve = row.get("cveID", "")
        if not cve:
            continue
        ransomware = row.get("knownRansomwareCampaignUse", "Unknown")
        summary = (
            f"{row.get('vendorProject', '')} {row.get('product', '')}: "
            f"{row.get('shortDescription', '')} "
            f"Uso conocido en ransomware: {ransomware}. "
            f"Acción requerida: {row.get('requiredAction', '')} "
            f"(fecha límite {row.get('dueDate', 'sin fecha')})."
        )
        items.append(
            Item(
                source_id=source.id,
                title=f"{cve} en CISA KEV: {row.get('vulnerabilityName', '')}".strip(),
                url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}",
                summary=summary,
                published_at=_parse_date(row.get("dateAdded", "")),
                captured_at=captured_at,
            )
        )
    return items


def parse_ransomware(
    source: Source, payload: bytes, captured_at: datetime, limit: int = 100
) -> list[Item]:
    data = json.loads(payload.decode("utf-8", errors="replace"))
    rows = data if isinstance(data, list) else data.get("victims", [])
    items = []
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        victim = row.get("victim") or row.get("post_title") or ""
        group = row.get("group") or row.get("group_name") or "grupo sin identificar"
        if not victim:
            continue
        country = row.get("country", "")
        activity = row.get("activity", "")
        summary = (
            f"Reclamación sin confirmar: {group} publica a {victim} en su sitio de filtraciones"
            + (
                f" ({country}" + (f", {activity}" if activity else "") + ")"
                if country
                else ""
            )
            + ". Tratar como reclamación del actor, no como hecho confirmado."
        )
        items.append(
            Item(
                source_id=source.id,
                title=f"{group} reclama a {victim}",
                url=row.get("url")
                or row.get("post_url")
                or "https://www.ransomware.live/",
                summary=summary,
                published_at=_parse_date(
                    str(row.get("discovered") or row.get("published") or "")
                ),
                captured_at=captured_at,
            )
        )
    return items


_PARSERS = {
    "rss": parse_feed,
    "kev-json": parse_kev,
    "ransomware-json": parse_ransomware,
}


def ingest(
    sources: list[Source],
    fetcher: Fetcher | None = None,
    captured_at: datetime | None = None,
) -> tuple[list[Item], list[str]]:
    """Fetch and normalize every source; a failing source is reported in
    the failures list and never aborts the run."""
    fetch = fetcher or default_fetcher
    captured = captured_at or datetime.now(UTC)
    items: list[Item] = []
    failures: list[str] = []
    for source in sources:
        parser = _PARSERS.get(source.kind)
        if parser is None:
            failures.append(f"{source.name}: tipo {source.kind} no ingerible en el MVP")
            continue
        try:
            payload = fetch(source)
            parsed = parser(source, payload, captured)
        except Exception as error:  # isolated per source by design
            failures.append(f"{source.name}: {type(error).__name__}: {error}")
            continue
        for item in parsed:
            items.append(normalize_item(item, source.kind, source.region))
    return items, failures
