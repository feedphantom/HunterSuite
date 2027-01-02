"""Deduplication: same story in several sources becomes one story.

Merge keys, in order: shared CVE, or high title similarity. Sharing an
actor alone never merges two stories (design section 3).
"""

from __future__ import annotations

import re
from collections import Counter

from .models import Item, Story
from .normalize import fold

_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "that",
    "this",
    "una",
    "uno",
    "los",
    "las",
    "del",
    "para",
    "con",
    "por",
    "que",
    "sobre",
    "tras",
    "new",
    "nuevo",
    "nueva",
}


def _title_tokens(title: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9]+", fold(title))
    return {token for token in tokens if len(token) > 2 and token not in _STOPWORDS}


def _similar(left: Item, right: Item) -> bool:
    left_cves = set(left.entities.get("cve", []))
    right_cves = set(right.entities.get("cve", []))
    if left_cves and right_cves and left_cves & right_cves:
        return True
    # Actor + target (sector or geography) is the design's second key;
    # actor alone is not enough.
    shared_actor = set(left.entities.get("actor", [])) & set(
        right.entities.get("actor", [])
    )
    shared_target = (
        set(left.entities.get("sector", [])) & set(right.entities.get("sector", []))
    ) or (set(left.entities.get("geo", [])) & set(right.entities.get("geo", [])))
    if shared_actor and shared_target:
        return True
    left_tokens = _title_tokens(left.title)
    right_tokens = _title_tokens(right.title)
    if not left_tokens or not right_tokens:
        return False
    overlap = len(left_tokens & right_tokens)
    union = len(left_tokens | right_tokens)
    return union > 0 and overlap / union >= 0.55


def _merge_entities(items: list[Item]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for item in items:
        for key, values in item.entities.items():
            bucket = merged.setdefault(key, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
    return merged


def _story_from(items: list[Item]) -> Story:
    # Lead item: longest summary, official sources first via stable order.
    lead = max(items, key=lambda item: len(item.summary))
    categories = Counter(item.category for item in items)
    category = categories.most_common(1)[0][0]
    entities = _merge_entities(items)
    actors = entities.get("actor", [])
    return Story(
        title=lead.title,
        summary=lead.summary,
        category=category,
        items=items,
        entities=entities,
        actor=", ".join(actors),
    )


def dedupe(items: list[Item]) -> list[Story]:
    groups: list[list[Item]] = []
    for item in items:
        for group in groups:
            if any(_similar(item, member) for member in group):
                group.append(item)
                break
        else:
            groups.append([item])
    return [_story_from(group) for group in groups]
