"""CTI briefing generator: curated sources, explainable ranking,
deterministic Spanish template and a local SQLite archive.

No LLM, no customer frontend, no multi-user. Briefings are born as
drafts and need human review before they go anywhere. Week 2 adds the
panel review view, local APTHunter-style actor context and md/html/pdf
export of reviewed or published briefings.
"""

from .actors import actor_context, enrich_story
from .export import export_briefing, markdown_to_html, markdown_to_pdf
from .models import Briefing, Item, Source, Story
from .pipeline import build_briefing, generate
from .sources import catalog, enabled_sources
from .storage import BriefingStore

__all__ = [
    "actor_context",
    "enrich_story",
    "export_briefing",
    "markdown_to_html",
    "markdown_to_pdf",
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
