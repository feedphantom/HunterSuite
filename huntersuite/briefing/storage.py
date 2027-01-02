"""SQLite archive (design section 7): sources, items, stories, briefings,
briefing_stories and citations, with draft/reviewed/published states."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from .models import Briefing, Item, Source, Story
from .sources import catalog

STATUSES = ("draft", "reviewed", "published")
_TRANSITIONS = {
    "draft": {"reviewed"},
    "reviewed": {"published", "draft"},
    "published": set(),
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    kind TEXT NOT NULL,
    source_type TEXT NOT NULL,
    language TEXT NOT NULL,
    region TEXT NOT NULL,
    frequency TEXT NOT NULL,
    terms TEXT NOT NULL,
    enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL REFERENCES sources(id),
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    summary TEXT NOT NULL,
    published_at TEXT,
    captured_at TEXT,
    content_hash TEXT NOT NULL,
    category TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    UNIQUE(source_id, url)
);
CREATE TABLE IF NOT EXISTS stories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    category TEXT NOT NULL,
    score INTEGER NOT NULL,
    reasons_json TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    actor TEXT NOT NULL,
    confidence TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS briefings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT NOT NULL,
    language TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('draft','reviewed','published')),
    profile TEXT NOT NULL,
    markdown TEXT NOT NULL,
    failures_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS briefing_stories (
    briefing_id INTEGER NOT NULL REFERENCES briefings(id),
    story_id INTEGER NOT NULL REFERENCES stories(id),
    position INTEGER NOT NULL,
    PRIMARY KEY (briefing_id, story_id)
);
CREATE TABLE IF NOT EXISTS citations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    story_id INTEGER NOT NULL REFERENCES stories(id),
    source_id TEXT NOT NULL REFERENCES sources(id),
    item_id INTEGER REFERENCES items(id),
    url TEXT NOT NULL,
    published_at TEXT,
    captured_at TEXT
);
"""


def default_db_path() -> Path:
    configured = os.environ.get("HUNTERSUITE_BRIEFING_DB")
    if configured:
        return Path(configured).expanduser()
    return Path(__file__).resolve().parents[2] / "data" / "briefing.sqlite3"


def _iso(moment: datetime | None) -> str | None:
    return moment.astimezone(UTC).isoformat() if moment else None


class BriefingStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript(_SCHEMA)
        self._sync_sources(catalog())
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> BriefingStore:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _sync_sources(self, sources: tuple[Source, ...]) -> None:
        self.connection.executemany(
            """
            INSERT INTO sources (id, name, url, kind, source_type, language,
                                 region, frequency, terms, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, url=excluded.url,
                kind=excluded.kind, source_type=excluded.source_type,
                language=excluded.language, region=excluded.region,
                frequency=excluded.frequency, terms=excluded.terms,
                enabled=excluded.enabled
            """,
            [
                (
                    s.id,
                    s.name,
                    s.url,
                    s.kind,
                    s.source_type,
                    s.language,
                    s.region,
                    s.frequency,
                    s.terms,
                    int(s.enabled),
                )
                for s in sources
            ],
        )

    def save_item(self, item: Item) -> int:
        cursor = self.connection.execute(
            """
            INSERT INTO items (source_id, title, url, summary, published_at,
                               captured_at, content_hash, category, entities_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_id, url) DO UPDATE SET title=excluded.title,
                summary=excluded.summary, published_at=excluded.published_at,
                captured_at=excluded.captured_at,
                content_hash=excluded.content_hash, category=excluded.category,
                entities_json=excluded.entities_json
            RETURNING id
            """,
            (
                item.source_id,
                item.title,
                item.url,
                item.summary,
                _iso(item.published_at),
                _iso(item.captured_at),
                item.content_hash,
                item.category,
                json.dumps(item.entities, ensure_ascii=False),
            ),
        )
        item.id = int(cursor.fetchone()[0])
        return item.id

    def save_story(self, story: Story) -> int:
        cursor = self.connection.execute(
            """
            INSERT INTO stories (title, summary, category, score, reasons_json,
                                 entities_json, actor, confidence, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                story.title,
                story.summary,
                story.category,
                story.score,
                json.dumps(story.reasons, ensure_ascii=False),
                json.dumps(story.entities, ensure_ascii=False),
                story.actor,
                story.confidence,
                _iso(datetime.now(UTC)),
            ),
        )
        story.id = int(cursor.lastrowid)
        for item in story.items:
            item_id = item.id if item.id is not None else self.save_item(item)
            self.connection.execute(
                """
                INSERT INTO citations (story_id, source_id, item_id, url,
                                       published_at, captured_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    story.id,
                    item.source_id,
                    item_id,
                    item.url,
                    _iso(item.published_at),
                    _iso(item.captured_at),
                ),
            )
        return story.id

    def save_briefing(self, briefing: Briefing) -> int:
        now = _iso(datetime.now(UTC))
        cursor = self.connection.execute(
            """
            INSERT INTO briefings (date, language, status, profile, markdown,
                                   failures_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                briefing.date,
                briefing.language,
                briefing.status,
                briefing.profile,
                briefing.markdown,
                json.dumps(briefing.failures, ensure_ascii=False),
                now,
                now,
            ),
        )
        briefing.id = int(cursor.lastrowid)
        for position, story in enumerate(briefing.stories, start=1):
            story_id = story.id if story.id is not None else self.save_story(story)
            self.connection.execute(
                "INSERT INTO briefing_stories (briefing_id, story_id, position) VALUES (?, ?, ?)",
                (briefing.id, story_id, position),
            )
        self.connection.commit()
        return briefing.id

    def list_briefings(self, limit: int = 20) -> list[sqlite3.Row]:
        return list(
            self.connection.execute(
                "SELECT id, date, language, status, profile, created_at FROM briefings "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        )

    def get_briefing(self, briefing_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM briefings WHERE id = ?", (briefing_id,)
        ).fetchone()

    def set_status(self, briefing_id: int, status: str) -> None:
        if status not in STATUSES:
            raise ValueError(f"Estado no válido: {status}")
        row = self.get_briefing(briefing_id)
        if row is None:
            raise ValueError(f"Briefing no encontrado: {briefing_id}")
        current = row["status"]
        if status != current and status not in _TRANSITIONS[current]:
            raise ValueError(f"Transición no permitida: {current} -> {status}")
        self.connection.execute(
            "UPDATE briefings SET status = ?, updated_at = ? WHERE id = ?",
            (status, _iso(datetime.now(UTC)), briefing_id),
        )
        self.connection.commit()
