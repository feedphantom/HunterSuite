"""Pipeline: ingest -> window filter -> dedupe -> rank -> select ->
render -> archive as draft. Nothing is published without human review."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .actors import enrich_story
from .dedupe import dedupe
from .ingest import Fetcher, ingest
from .models import Briefing, Item
from .ranking import rank, select
from .render import render_briefing
from .sources import enabled_sources
from .storage import BriefingStore


def _in_window(item: Item, since: datetime) -> bool:
    return item.published_at is None or item.published_at >= since


def build_briefing(
    items: list[Item],
    failures: list[str] | None = None,
    now: datetime | None = None,
    hours: int = 24,
    profile: str = "personal",
) -> Briefing:
    moment = now or datetime.now(UTC)
    since = moment - timedelta(hours=hours)
    windowed = [item for item in items if _in_window(item, since)]
    stories = select(rank(dedupe(windowed), moment))
    for story in stories:
        enrich_story(story)
    briefing = Briefing(
        date=moment.astimezone(UTC).strftime("%Y-%m-%d"),
        language="es",
        status="draft",
        markdown="",
        profile=profile,
        stories=stories,
        failures=failures or [],
    )
    briefing.markdown = render_briefing(briefing)
    return briefing


def generate(
    store: BriefingStore,
    fetcher: Fetcher | None = None,
    source_ids: list[str] | None = None,
    now: datetime | None = None,
    hours: int = 24,
    profile: str = "personal",
) -> Briefing:
    moment = now or datetime.now(UTC)
    items, failures = ingest(enabled_sources(source_ids), fetcher=fetcher, captured_at=moment)
    for item in items:
        store.save_item(item)
    store.connection.commit()
    briefing = build_briefing(items, failures, moment, hours, profile)
    store.save_briefing(briefing)
    return briefing
