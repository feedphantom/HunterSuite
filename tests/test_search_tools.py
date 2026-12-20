"""Global-search helpers: escaping, grouping, saved searches, facets."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hunter_bridge as bridge
from hunter_common import make_bundle
from huntersuite import search_tools


def row(producer, title, values, *, case_id="", case_label="",
        entities=None):
    return {"producer": producer, "title": title,
            "entity_values": values, "entities": entities or [],
            "case_id": case_id, "case_label": case_label}


class EscapeSnippetTests(unittest.TestCase):
    def test_only_mark_survives_escaping(self):
        snippet = ("<script>alert(1)</script> <mark>gateway</mark> "
                   "<mark onmouseover=alert(2)>x</mark> \"quoted\"")
        escaped = search_tools.escape_snippet(snippet)
        self.assertNotIn("<script>", escaped)
        self.assertIn("&lt;script&gt;", escaped)
        self.assertIn("<mark>gateway</mark>", escaped)
        self.assertNotIn("<mark onmouseover", escaped)
        self.assertIn("&quot;quoted&quot;", escaped)

    def test_plain_snippet_strips_marks(self):
        self.assertEqual(
            search_tools.plain_snippet("a <mark>b</mark> c"), "a b c")


class GroupByEntityTests(unittest.TestCase):
    def test_groups_defanged_variants_across_producers_and_cases(self):
        rows = [
            row("WatchHunter", "Alert", ["gateway[.]example[.]test"],
                entities=[{"type": "domain",
                           "value": "gateway[.]example[.]test",
                           "label": "target"}]),
            row("CaseHunter", "Finding", ["Gateway.Example.Test"],
                case_id="c1", case_label="Caso uno",
                entities=[{"type": "domain",
                           "value": "Gateway.Example.Test",
                           "label": ""}]),
            row("InfoHunter", "Other", ["other.example.test"]),
            row("InfoHunter", "No entities", []),
        ]
        groups = search_tools.group_by_entity(rows)
        self.assertEqual(len(groups), 2)
        first = groups[0]
        self.assertEqual(first["normalized"], "gateway.example.test")
        self.assertEqual(first["producers"], ["CaseHunter", "WatchHunter"])
        self.assertEqual(first["types"], ["domain"])
        self.assertEqual(first["cases"],
                         [{"id": "c1", "label": "Caso uno"}])
        self.assertEqual(first["count"], 2)

    def test_filter_by_entity_is_exact_and_refanged(self):
        rows = [row("WatchHunter", "A", ["gateway.example.test"]),
                row("WatchHunter", "B", ["sub.gateway.example.test"])]
        hits = search_tools.filter_by_entity(
            rows, "gateway[.]example[.]test")
        self.assertEqual([hit["title"] for hit in hits], ["A"])
        self.assertEqual(search_tools.filter_by_entity(rows, ""), [])


class SavedSearchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "saved.json"

    def test_roundtrip_replace_and_delete(self):
        params = {**search_tools.empty_params(), "query": "ransomware",
                  "severities": ["high"]}
        search_tools.save_search("Ransomware alto", params, self.path)
        saved = search_tools.load_saved_searches(self.path)
        self.assertEqual(saved[0]["name"], "Ransomware alto")
        self.assertEqual(saved[0]["params"]["severities"], ["high"])
        search_tools.save_search(
            "ransomware ALTO",
            {**params, "query": "otro"}, self.path)
        saved = search_tools.load_saved_searches(self.path)
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["params"]["query"], "otro")
        self.assertEqual(
            search_tools.delete_saved_search("Ransomware alto", self.path),
            [])

    def test_corrupt_file_and_empty_name(self):
        self.path.write_text("{not json", encoding="utf-8")
        self.assertEqual(search_tools.load_saved_searches(self.path), [])
        with self.assertRaises(ValueError):
            search_tools.save_search("  ", {}, self.path)


class QueryParamTests(unittest.TestCase):
    def test_roundtrip_and_empty(self):
        params = {**search_tools.empty_params(), "query": "gateway",
                  "producers": ["WatchHunter", "CaseHunter"],
                  "severities": ["high"], "case_id": "c1",
                  "since": "2026-01-01"}
        query = search_tools.params_to_query(params)
        self.assertEqual(query["apps"], "WatchHunter,CaseHunter")
        self.assertEqual(search_tools.params_from_query(query), params)
        self.assertIsNone(search_tools.params_from_query({}))
        self.assertIsNone(search_tools.params_from_query({"lang": "es"}))


class FacetCountsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = patch.dict(os.environ, {
            "HUNTER_SUITE_DIR": str(Path(self.tmp.name) / "suite")})
        patcher.start()
        self.addCleanup(patcher.stop)
        for identifier, severity in (("f-high", "high"), ("f-low", "low")):
            bridge.index_bundle(make_bundle("WatchHunter", [{
                "id": identifier, "title": f"Gateway {severity}",
                "summary": "Synthetic", "source": "fixture",
                "observed_at": "2026-01-15T10:00:00+00:00",
                "entity_values": ["gateway.example.test"],
                "severity": severity, "kind": "alert",
                "evidence": {"synthetic": True}}],
                [{"type": "domain", "value": "gateway.example.test",
                  "label": "target"}]))

    def test_selected_dimension_stays_widened(self):
        params = {**search_tools.empty_params(), "query": "gateway",
                  "producers": ["WatchHunter"], "severities": ["high"]}
        counts = search_tools.facet_counts(params)
        self.assertEqual(counts["total"], 1)
        # The severity picker still sees the unselected severity.
        self.assertEqual(counts["severities"], {"high": 1, "low": 1})
        self.assertEqual(counts["entity_types"], {"domain": 1})
        options = search_tools.facet_options(
            counts["severities"], ["high"],
            order=search_tools.SEVERITY_ORDER)
        self.assertEqual(options, ["high", "low"])


if __name__ == "__main__":
    unittest.main()
