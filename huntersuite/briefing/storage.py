"""SQLite archive (design section 7): sources, items, stories, briefings,
briefing_stories and citations, with draft/reviewed/published states."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from .models import Briefing, Item, Source, Story
from .render import render_briefing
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
    context_json TEXT NOT NULL DEFAULT '{}',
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
    excluded INTEGER NOT NULL DEFAULT 0,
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


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


class BriefingStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript(_SCHEMA)
        self._migrate()
        self._sync_sources(catalog())
        self.connection.commit()

    def _migrate(self) -> None:
        """Compatible migrations for week-1 databases."""
        story_cols = {r[1] for r in self.connection.execute("PRAGMA table_info(stories)")}
        if "context_json" not in story_cols:
            self.connection.execute("ALTER TABLE stories ADD COLUMN context_json TEXT NOT NULL DEFAULT '{}'")
        link_cols = {r[1] for r in self.connection.execute("PRAGMA table_info(briefing_stories)")}
        if "excluded" not in link_cols:
            self.connection.execute("ALTER TABLE briefing_stories ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0")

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
                                 entities_json, actor, confidence, context_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                json.dumps(story.context, ensure_ascii=False),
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

    def list_briefings(self, limit: int = 20, status: str | None = None) -> list[sqlite3.Row]:
        if status is not None and status not in STATUSES:
            raise ValueError(f"Estado no válido: {status}")
        query = "SELECT id, date, language, status, profile, created_at FROM briefings "
        params: tuple = ()
        if status:
            query += "WHERE status = ? "
            params = (status,)
        query += "ORDER BY id DESC LIMIT ?"
        return list(self.connection.execute(query, (*params, limit)))

    def get_briefing(self, briefing_id: int) -> sqlite3.Row | None:
        return self.connection.execute("SELECT * FROM briefings WHERE id = ?", (briefing_id,)).fetchone()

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

    # -- Week 2: human review -------------------------------------------

    def briefing_stories(self, briefing_id: int) -> list[sqlite3.Row]:
        return list(
            self.connection.execute(
                """
                SELECT bs.story_id, bs.position, bs.excluded, s.title,
                       s.category, s.score, s.actor, s.confidence,
                       s.reasons_json, s.context_json
                FROM briefing_stories bs JOIN stories s ON s.id = bs.story_id
                WHERE bs.briefing_id = ? ORDER BY bs.position
                """,
                (briefing_id,),
            )
        )

    def _require_editable(self, briefing_id: int) -> sqlite3.Row:
        row = self.get_briefing(briefing_id)
        if row is None:
            raise ValueError(f"Briefing no encontrado: {briefing_id}")
        if row["status"] == "published":
            raise ValueError("Un briefing publicado no se puede editar")
        return row

    def update_markdown(self, briefing_id: int, markdown: str) -> None:
        self._require_editable(briefing_id)
        if not markdown.strip():
            raise ValueError("El texto del briefing no puede quedar vacío")
        self.connection.execute(
            "UPDATE briefings SET markdown = ?, updated_at = ? WHERE id = ?",
            (markdown, _iso(datetime.now(UTC)), briefing_id),
        )
        self.connection.commit()

    def move_story(self, briefing_id: int, story_id: int, direction: int) -> None:
        """Swap a story with its neighbour (direction -1 up, +1 down)."""
        self._require_editable(briefing_id)
        rows = self.briefing_stories(briefing_id)
        ids = [r["story_id"] for r in rows]
        if story_id not in ids:
            raise ValueError(f"Historia no encontrada en el briefing: {story_id}")
        index = ids.index(story_id)
        target = index + (1 if direction > 0 else -1)
        if target < 0 or target >= len(ids):
            return
        ids[index], ids[target] = ids[target], ids[index]
        for position, sid in enumerate(ids, start=1):
            self.connection.execute(
                "UPDATE briefing_stories SET position = ? WHERE briefing_id = ? AND story_id = ?",
                (position, briefing_id, sid),
            )
        self.connection.commit()
        self.rerender(briefing_id)

    def set_story_excluded(self, briefing_id: int, story_id: int, excluded: bool) -> None:
        self._require_editable(briefing_id)
        cursor = self.connection.execute(
            "UPDATE briefing_stories SET excluded = ? WHERE briefing_id = ? AND story_id = ?",
            (int(excluded), briefing_id, story_id),
        )
        if cursor.rowcount == 0:
            raise ValueError(f"Historia no encontrada en el briefing: {story_id}")
        self.connection.commit()
        self.rerender(briefing_id)

    def _load_briefing(self, briefing_id: int) -> Briefing:
        row = self.get_briefing(briefing_id)
        if row is None:
            raise ValueError(f"Briefing no encontrado: {briefing_id}")
        stories: list[Story] = []
        for link in self.briefing_stories(briefing_id):
            if link["excluded"]:
                continue
            srow = self.connection.execute("SELECT * FROM stories WHERE id = ?", (link["story_id"],)).fetchone()
            items = []
            for cit in self.connection.execute(
                """
                SELECT c.source_id, c.url, c.published_at, c.captured_at,
                       i.title, i.summary, i.category, i.entities_json
                FROM citations c LEFT JOIN items i ON i.id = c.item_id
                WHERE c.story_id = ? ORDER BY c.id
                """,
                (link["story_id"],),
            ):
                items.append(
                    Item(
                        source_id=cit["source_id"],
                        title=cit["title"] or srow["title"],
                        url=cit["url"],
                        summary=cit["summary"] or "",
                        published_at=_parse_iso(cit["published_at"]),
                        captured_at=_parse_iso(cit["captured_at"]),
                        entities=json.loads(cit["entities_json"] or "{}"),
                        category=cit["category"] or srow["category"],
                    )
                )
            stories.append(
                Story(
                    title=srow["title"],
                    summary=srow["summary"],
                    category=srow["category"],
                    items=items,
                    score=srow["score"],
                    reasons=json.loads(srow["reasons_json"]),
                    entities=json.loads(srow["entities_json"]),
                    actor=srow["actor"],
                    confidence=srow["confidence"],
                    context=json.loads(srow["context_json"] or "{}"),
                    id=srow["id"],
                )
            )
        return Briefing(
            date=row["date"],
            language=row["language"],
            status=row["status"],
            markdown=row["markdown"],
            profile=row["profile"],
            stories=stories,
            failures=json.loads(row["failures_json"]),
            id=row["id"],
        )

    def rerender(self, briefing_id: int) -> str:
        """Regenerate markdown from stored stories (order/exclusions).

        This overwrites manual text edits; the panel warns about it.
        """
        self._require_editable(briefing_id)
        briefing = self._load_briefing(briefing_id)
        briefing.markdown = render_briefing(briefing)
        self.connection.execute(
            "UPDATE briefings SET markdown = ?, updated_at = ? WHERE id = ?",
            (briefing.markdown, _iso(datetime.now(UTC)), briefing_id),
        )
        self.connection.commit()
        return briefing.markdown
