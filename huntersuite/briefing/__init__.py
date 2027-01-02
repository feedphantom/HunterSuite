"""CTI briefing generator: curated sources, explainable ranking,
deterministic Spanish template and a local SQLite archive.

Week-1 MVP: no LLM, no customer frontend, no multi-user. Briefings are
born as drafts and need human review before they go anywhere.
"""

from .models import Briefing, Item, Source, Story
from .pipeline import build_briefing, generate
from .sources import catalog, enabled_sources
from .storage import BriefingStore

__all__ = [
    "Briefing",
    "BriefingStore",
    "Item",
    "Source",
    "Story",
    "build_briefing",
    "catalog",
    "enabled_sources",
    "generate",
]
