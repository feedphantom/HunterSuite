"""Data model for the CTI briefing generator (week-1 MVP, stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Source:
    """One curated public source. ``kind`` drives the parser; disabled
    sources stay in the catalogue with the reason in ``terms``."""

    id: str
    name: str
    url: str
    kind: str  # rss | kev-json | ransomware-json | mcp | web
    source_type: str  # oficial | vendor | prensa | reclamacion | ciudadano
    language: str
    region: str  # es | eu | global
    frequency: str
    terms: str
    enabled: bool = True


@dataclass
class Item:
    source_id: str
    title: str
    url: str
    summary: str = ""
    published_at: datetime | None = None
    captured_at: datetime | None = None
    content_hash: str = ""
    entities: dict[str, list[str]] = field(default_factory=dict)
    category: str = "general"
    id: int | None = None


@dataclass
class Story:
    title: str
    summary: str
    category: str
    items: list[Item] = field(default_factory=list)
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    entities: dict[str, list[str]] = field(default_factory=dict)
    actor: str = ""
    confidence: str = "media"
    context: dict = field(default_factory=dict)
    id: int | None = None

    @property
    def source_ids(self) -> list[str]:
        seen: list[str] = []
        for item in self.items:
            if item.source_id not in seen:
                seen.append(item.source_id)
        return seen


@dataclass
class Briefing:
    date: str
    language: str
    status: str  # draft | reviewed | published
    markdown: str
    profile: str = "personal"
    stories: list[Story] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    id: int | None = None
