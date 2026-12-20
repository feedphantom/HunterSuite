"""Pure helpers for the suite global search (UI + CLI).

Everything here is local-first: saved searches live in a JSON file in
the suite data directory, snippets are escaped before any HTML
rendering (the shared index returns ``<mark>`` highlights over
unescaped text), and entity grouping only reorganises rows the index
already returned. No network, no attribution: an entity appearing in
several tools is a lead to review, not an identity claim.
"""
from __future__ import annotations

import html
import json
import os
from pathlib import Path

from hunter_bridge import normalize_entity, search_facets, suite_data_dir

# Canonical search parameter set shared by the panel, the CLI, saved
# searches and shareable query params.
PARAM_KEYS = ("query", "producers", "severities", "kinds", "entity_types",
              "case_id", "since", "until")
_LIST_KEYS = ("producers", "severities", "kinds", "entity_types")

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SAVED_SEARCHES_FILE = "saved_searches.json"
MAX_SAVED_SEARCHES = 50
MAX_SAVED_NAME = 80


def empty_params() -> dict:
    return {"query": "", "producers": [], "severities": [], "kinds": [],
            "entity_types": [], "case_id": "", "since": "", "until": ""}


def clean_params(raw: object) -> dict:
    """Coerce arbitrary input (saved file, query params) to the schema."""
    params = empty_params()
    if not isinstance(raw, dict):
        return params
    for key in PARAM_KEYS:
        value = raw.get(key)
        if key in _LIST_KEYS:
            if isinstance(value, (list, tuple)):
                params[key] = [str(item) for item in value if str(item)]
            elif isinstance(value, str) and value:
                params[key] = [part for part in value.split(",") if part]
        elif value is not None:
            params[key] = str(value)
    params["query"] = params["query"][:500]
    return params


def search_kwargs(params: dict) -> dict:
    """Keyword arguments for ``search_index``/``search_count``/facets."""
    clean = clean_params(params)
    return {
        "producers": clean["producers"] or None,
        "severities": clean["severities"] or None,
        "kinds": clean["kinds"] or None,
        "entity_types": clean["entity_types"] or None,
        "case_id": clean["case_id"] or None,
        "since": clean["since"] or None,
        "until": clean["until"] or None,
    }


def escape_snippet(snippet: object) -> str:
    """Escape a search snippet for HTML, keeping only ``<mark>``.

    The index wraps matches in ``<mark>…</mark>`` but leaves the rest
    of the text unescaped, so rendering it raw would be an XSS hole
    through any indexed title/summary. Escape everything first, then
    restore exactly the two highlight tags.
    """
    escaped = html.escape(str(snippet or ""), quote=True)
    return (escaped.replace("&lt;mark&gt;", "<mark>")
            .replace("&lt;/mark&gt;", "</mark>"))


def plain_snippet(snippet: object) -> str:
    """Snippet without highlight tags, for terminal output."""
    return str(snippet or "").replace("<mark>", "").replace("</mark>", "")


def _row_entities(row: dict) -> list[tuple[str, str]]:
    """(type, value) pairs from typed entities plus bare values."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entity in row.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        value = str(entity.get("value", ""))
        normalized = normalize_entity(value)
        if normalized and normalized not in seen:
            seen.add(normalized)
            pairs.append((str(entity.get("type", "")), value))
    for value in row.get("entity_values") or []:
        normalized = normalize_entity(value)
        if normalized and normalized not in seen:
            seen.add(normalized)
            pairs.append(("", str(value)))
    return pairs


def group_by_entity(rows: list[dict]) -> list[dict]:
    """Group result rows by normalized entity.

    Each group reports the display value, entity types, producers and
    cases it appears in and the rows themselves, busiest first
    (most producers, then most rows). Rows without entities are not
    grouped; they remain visible in the plain results view.
    """
    groups: dict[str, dict] = {}
    for row in rows:
        for entity_type, value in _row_entities(row):
            normalized = normalize_entity(value)
            group = groups.setdefault(normalized, {
                "entity": value, "normalized": normalized, "types": set(),
                "producers": set(), "cases": {}, "rows": []})
            if entity_type:
                group["types"].add(entity_type)
            group["producers"].add(str(row.get("producer", "")))
            if row.get("case_id"):
                group["cases"][str(row["case_id"])] = str(
                    row.get("case_label") or row["case_id"])
            group["rows"].append(row)
    result = [{
        "entity": group["entity"], "normalized": group["normalized"],
        "types": sorted(group["types"]),
        "producers": sorted(group["producers"]),
        "cases": [{"id": case_id, "label": label}
                  for case_id, label in sorted(group["cases"].items())],
        "rows": group["rows"], "count": len(group["rows"]),
    } for group in groups.values()]
    result.sort(key=lambda group: (-len(group["producers"]),
                                   -group["count"], group["normalized"]))
    return result


def filter_by_entity(rows: list[dict], entity: str) -> list[dict]:
    """Rows whose entities normalize to ``entity`` (exact, refanged)."""
    target = normalize_entity(entity)
    if not target:
        return []
    return [row for row in rows
            if any(normalize_entity(value) == target
                   for _type, value in _row_entities(row))]


def facet_counts(params: dict) -> dict:
    """Facet counts with each dimension widened by dropping its filter.

    ``search_facets`` counts inside the filtered set as given, so a
    selected severity would hide the other severities from the
    picker. Calling it once per dimension without that dimension's
    own filter keeps every option visible with an honest count.
    """
    clean = clean_params(params)
    base = search_kwargs(clean)
    dimensions = {"producers": "producers", "severities": "severities",
                  "kinds": "kinds", "entity_types": "entity_types",
                  "cases": "case_id"}
    counts: dict[str, dict] = {}
    for facet, kwarg in dimensions.items():
        widened = dict(base)
        widened[kwarg] = None
        facets = search_facets(clean["query"], **widened)
        counts[facet] = dict(facets.get(facet) or {})
    counts["total"] = int(
        search_facets(clean["query"], **base).get("total") or 0)
    return counts


def facet_options(counts: dict[str, int], selected: list[str],
                  *, order: tuple[str, ...] = ()) -> list[str]:
    """Picker options: counted values plus selections, stable order."""
    values = set(counts) | set(selected)
    rank = {value: index for index, value in enumerate(order)}
    return sorted(values, key=lambda value: (rank.get(value, len(order)),
                                             -counts.get(value, 0), value))


# --- Saved searches (local JSON in the suite data directory) --------------

def saved_searches_path() -> Path:
    return suite_data_dir() / SAVED_SEARCHES_FILE


def load_saved_searches(path: Path | None = None) -> list[dict]:
    """Saved searches as ``[{"name", "params"}]``; corrupt file = empty."""
    target = path or saved_searches_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    saved = []
    for entry in raw[:MAX_SAVED_SEARCHES]:
        if isinstance(entry, dict) and str(entry.get("name", "")).strip():
            saved.append({"name": str(entry["name"])[:MAX_SAVED_NAME],
                          "params": clean_params(entry.get("params"))})
    return saved


def _write_saved_searches(saved: list[dict], path: Path | None = None) -> None:
    target = path or saved_searches_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(saved, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    os.replace(temporary, target)


def save_search(name: str, params: dict,
                path: Path | None = None) -> list[dict]:
    """Save (or replace by name) a search; returns the full list."""
    label = str(name).strip()[:MAX_SAVED_NAME]
    if not label:
        raise ValueError("La búsqueda guardada necesita un nombre / "
                         "A saved search needs a name")
    saved = [entry for entry in load_saved_searches(path)
             if entry["name"].casefold() != label.casefold()]
    saved.insert(0, {"name": label, "params": clean_params(params)})
    saved = saved[:MAX_SAVED_SEARCHES]
    _write_saved_searches(saved, path)
    return saved


def delete_saved_search(name: str,
                        path: Path | None = None) -> list[dict]:
    saved = [entry for entry in load_saved_searches(path)
             if entry["name"].casefold() != str(name).strip().casefold()]
    _write_saved_searches(saved, path)
    return saved


# --- Shareable query params ------------------------------------------------

_QUERY_KEYS = {"q": "query", "apps": "producers", "sev": "severities",
               "kind": "kinds", "tipo": "entity_types", "caso": "case_id",
               "desde": "since", "hasta": "until"}


def params_to_query(params: dict) -> dict[str, str]:
    """Non-default params as URL query params (shareable link)."""
    clean = clean_params(params)
    query: dict[str, str] = {}
    for short, key in _QUERY_KEYS.items():
        value = clean[key]
        if isinstance(value, list):
            if value:
                query[short] = ",".join(value)
        elif value:
            query[short] = value
    return query


def params_from_query(query: dict) -> dict | None:
    """Params from URL query params, or None when none are present."""
    raw = {}
    for short, key in _QUERY_KEYS.items():
        value = query.get(short)
        if value:
            raw[key] = value[0] if isinstance(value, (list, tuple)) else value
    if not raw:
        return None
    return clean_params(raw)
