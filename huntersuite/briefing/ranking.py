"""Explainable ranking and diverse selection (design section 5).

Every point carries a human-readable reason so the reviewer can see why
a story was proposed. The ranking proposes; the human disposes.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .models import Story
from .normalize import STATE_MARKERS, fold
from .sources import source_by_id

CRITICAL_SECTORS = {
    "salud",
    "energía",
    "agua",
    "transporte",
    "finanzas",
    "administración",
}
MARKETING_MARKERS = (
    "webinar",
    "register now",
    "regístrate",
    "registrate",
    "whitepaper",
    "white paper",
    "join us",
    "book a demo",
    "solicita una demo",
    "product launch",
    "lanzamiento de producto",
    "now available",
    "ya disponible",
    "gartner",
    "magic quadrant",
)
REPUBLICATION_MARKERS = (
    "actualización de",
    "actualizacion de",
    "republica",
    "updated:",
)


def _story_text(story: Story) -> str:
    return fold(
        " ".join(
            [story.title, story.summary]
            + [item.title + " " + item.summary for item in story.items]
        )
    )


def score_story(story: Story, now: datetime | None = None) -> Story:
    moment = now or datetime.now(UTC)
    text = _story_text(story)
    geo = story.entities.get("geo", [])
    sectors = set(story.entities.get("sector", []))
    score = 0
    reasons: list[str] = []

    if "España" in geo:
        score += 3
        reasons.append("+3 relevancia España")
    elif "Europa/OTAN" in geo:
        score += 2
        reasons.append("+2 relevancia Europa/OTAN")
    else:
        score += 1
        reasons.append("+1 relevancia global")

    kev = any(item.source_id == "cisa-kev" for item in story.items)
    if kev or story.category == "vulnerabilidades explotadas":
        score += 3
        reasons.append("+3 vulnerabilidad explotada (KEV o explotación activa)")

    critical = sectors & CRITICAL_SECTORS
    if critical:
        score += 2
        reasons.append(f"+2 sector crítico ({', '.join(sorted(critical))})")

    state_actor = any(fold(marker) in text for marker in STATE_MARKERS)
    if state_actor or (story.actor and geo):
        score += 2
        reasons.append("+2 actor estatal o campaña contra Europa")

    published = [item.published_at for item in story.items if item.published_at]
    fresh = bool(published) and max(published) >= moment - timedelta(hours=24)
    republication = any(marker in text for marker in REPUBLICATION_MARKERS)
    if fresh and not republication:
        score += 1
        reasons.append("+1 novedad en las últimas 24 h")

    if len(story.source_ids) >= 2:
        score += 1
        reasons.append(f"+1 varias fuentes independientes ({len(story.source_ids)})")

    claim_only = all(
        (source_by_id(item.source_id).source_type == "reclamacion")
        for item in story.items
        if source_by_id(item.source_id) is not None
    ) and bool(story.items)
    if claim_only:
        score -= 2
        reasons.append("-2 solo reclamación sin confirmar")

    if any(marker in text for marker in MARKETING_MARKERS):
        score -= 3
        reasons.append("-3 posible marketing de vendor sin datos nuevos")

    story.score = score
    story.reasons = reasons
    story.confidence = _confidence(story, claim_only)
    return story


def _confidence(story: Story, claim_only: bool) -> str:
    if claim_only:
        return "baja"
    official = any(
        (source := source_by_id(item.source_id)) is not None
        and source.source_type == "oficial"
        for item in story.items
    )
    if official or len(story.source_ids) >= 2:
        return "alta"
    return "media"


def rank(stories: list[Story], now: datetime | None = None) -> list[Story]:
    scored = [score_story(story, now) for story in stories]
    return sorted(scored, key=lambda story: story.score, reverse=True)


def select(
    stories: list[Story], minimum: int = 5, maximum: int = 8, per_category: int = 2
) -> list[Story]:
    """Top stories with category diversity: first pass caps each category,
    second pass fills up to ``maximum``. Fewer than ``minimum`` available
    stories are all returned; nothing is invented to reach the minimum."""
    # Vendor marketing never enters the briefing, however quiet the day.
    stories = [
        story
        for story in stories
        if not any("-3 posible marketing" in reason for reason in story.reasons)
    ]
    selected: list[Story] = []
    counts: dict[str, int] = {}
    for story in stories:
        if len(selected) >= maximum:
            break
        if counts.get(story.category, 0) >= per_category:
            continue
        selected.append(story)
        counts[story.category] = counts.get(story.category, 0) + 1
    if len(selected) < maximum:
        for story in stories:
            if len(selected) >= maximum:
                break
            if story not in selected:
                selected.append(story)
    selected.sort(key=lambda story: story.score, reverse=True)
    return selected
