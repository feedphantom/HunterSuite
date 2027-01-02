"""CTI briefing generator: offline fixtures only, no network."""

import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from huntersuite.briefing import BriefingStore, build_briefing, catalog, generate
from huntersuite.briefing.dedupe import dedupe
from huntersuite.briefing.ingest import ingest, parse_feed, parse_kev, parse_ransomware
from huntersuite.briefing.models import Item
from huntersuite.briefing.normalize import normalize_item
from huntersuite.briefing.ranking import rank, select
from huntersuite.briefing.sources import enabled_sources, source_by_id

NOW = datetime(2027, 1, 2, 8, 0, tzinfo=UTC)

RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Fixture</title>
<item><title>APT28 campaña contra hospitales en España</title>
<link>https://example.test/apt28-espana</link>
<description>Espionaje contra el sector salud en España y Europa, técnica T1566.</description>
<pubDate>Sat, 02 Jan 2027 06:00:00 GMT</pubDate></item>
<item><title>Webinar: register now for our product launch</title>
<link>https://example.test/webinar</link>
<description>Join us for a demo.</description>
<pubDate>Sat, 02 Jan 2027 07:00:00 GMT</pubDate></item>
</channel></rss>""".encode()

ATOM = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Fixture</title>
<entry><title>APT28 campaign targets hospitals in Spain</title>
<link href="https://example.test/apt28-spain"/>
<summary>Espionage against healthcare in Spain.</summary>
<published>2027-01-02T06:30:00Z</published></entry>
</feed>"""

KEV = json.dumps(
    {
        "vulnerabilities": [
            {
                "cveID": "CVE-2027-0001",
                "vendorProject": "Example",
                "product": "Gateway",
                "vulnerabilityName": "Example Gateway RCE",
                "dateAdded": "2027-01-02",
                "shortDescription": "Remote code execution actively exploited.",
                "requiredAction": "Apply vendor patch.",
                "dueDate": "2027-01-23",
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
).encode()

RANSOMWARE = json.dumps(
    [
        {
            "victim": "Clínica Ejemplo",
            "group": "Qilin",
            "country": "ES",
            "activity": "Healthcare",
            "discovered": "2027-01-02T05:00:00Z",
            "url": "https://example.test/claim",
        }
    ]
).encode()


def fixture_fetcher(source):
    if source.id == "incibe-avisos":
        return RSS
    if source.id == "cisa-kev":
        return KEV
    if source.id == "ransomware-live":
        return RANSOMWARE
    if source.id == "unit42":
        return ATOM
    raise OSError("fixture: fuente caída")


class CatalogTests(unittest.TestCase):
    def test_catalog_has_15_to_20_sources_with_terms(self):
        sources = catalog()
        self.assertGreaterEqual(len(sources), 15)
        self.assertLessEqual(len(sources), 20)
        for source in sources:
            self.assertTrue(source.name and source.url and source.terms)
            self.assertIn(
                source.source_type,
                ("oficial", "vendor", "prensa", "reclamacion", "ciudadano"),
            )
        ids = [source.id for source in sources]
        self.assertEqual(len(ids), len(set(ids)))

    def test_brechas_es_is_consult_only_and_disabled(self):
        source = source_by_id("brechas-es")
        self.assertFalse(source.enabled)
        self.assertIn("no copiar", source.terms)
        self.assertNotIn("brechas-es", [s.id for s in enabled_sources()])


class IngestTests(unittest.TestCase):
    def test_parse_rss_and_atom(self):
        incibe = source_by_id("incibe-avisos")
        items = parse_feed(incibe, RSS, NOW)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].published_at.hour, 6)
        unit42 = source_by_id("unit42")
        atom_items = parse_feed(unit42, ATOM, NOW)
        self.assertEqual(atom_items[0].url, "https://example.test/apt28-spain")

    def test_parse_kev_and_ransomware_claim(self):
        kev = parse_kev(source_by_id("cisa-kev"), KEV, NOW)
        self.assertIn("CVE-2027-0001", kev[0].title)
        claims = parse_ransomware(source_by_id("ransomware-live"), RANSOMWARE, NOW)
        self.assertIn("sin confirmar", claims[0].summary)

    def test_ingest_isolates_source_failures(self):
        items, failures = ingest(
            enabled_sources(), fetcher=fixture_fetcher, captured_at=NOW
        )
        self.assertTrue(items)
        self.assertTrue(failures)  # every non-fixture source fails, run survives
        self.assertTrue(
            all(
                "fixture" in failure or "no ingerible" in failure
                for failure in failures
            )
        )


class PipelineTests(unittest.TestCase):
    def _items(self):
        items, failures = ingest(
            enabled_sources(["incibe-avisos", "unit42", "cisa-kev", "ransomware-live"]),
            fetcher=fixture_fetcher,
            captured_at=NOW,
        )
        self.assertEqual(failures, [])
        return items

    def test_normalize_detects_entities(self):
        item = normalize_item(
            Item(
                source_id="incibe-avisos",
                title="CVE-2027-0001 explotada en hospitales",
                url="https://example.test/x",
                summary="Técnica T1190 en España",
            )
        )
        self.assertEqual(item.entities["cve"], ["CVE-2027-0001"])
        self.assertEqual(item.entities["mitre"], ["T1190"])
        self.assertIn("salud", item.entities["sector"])
        self.assertIn("España", item.entities["geo"])
        self.assertTrue(item.content_hash)

    def test_dedupe_merges_same_story_not_same_actor(self):
        stories = dedupe(self._items())
        apt = [s for s in stories if "APT28" in s.title]
        self.assertEqual(len(apt), 1)
        self.assertEqual(len(apt[0].source_ids), 2)

    def test_ranking_is_explainable_and_penalizes_marketing_and_claims(self):
        stories = rank(dedupe(self._items()), NOW)
        by_title = {story.title: story for story in stories}
        webinar = next(s for s in stories if "Webinar" in s.title)
        self.assertTrue(any("-3" in reason for reason in webinar.reasons))
        claim = next(s for s in stories if "reclama" in s.title)
        self.assertTrue(any("-2" in reason for reason in claim.reasons))
        self.assertEqual(claim.confidence, "baja")
        kev = next(s for s in stories if "CVE-2027-0001" in s.title)
        self.assertTrue(any("+3 vulnerabilidad" in reason for reason in kev.reasons))
        self.assertEqual(stories[0].score, max(s.score for s in stories))
        self.assertTrue(by_title)

    def test_select_respects_diversity_and_bounds(self):
        stories = rank(dedupe(self._items()), NOW)
        selected = select(stories)
        self.assertLessEqual(len(selected), 8)
        self.assertFalse(any("Webinar" in story.title for story in selected))
        self.assertEqual(len(selected), len(stories) - 1)

    def test_build_briefing_spanish_format(self):
        briefing = build_briefing(self._items(), failures=["Fuente X: caída"], now=NOW)
        text = briefing.markdown
        self.assertEqual(briefing.language, "es")
        self.assertEqual(briefing.status, "draft")
        self.assertIn("**Briefing CTI 2027-01-02**", text)
        self.assertIn("1. ", text)
        self.assertIn("**Qué pasó:**", text)
        self.assertIn("**Fuentes:**", text)
        self.assertIn("**Qué debería vigilar hoy**", text)
        self.assertIn("Fuente X: caída", text)
        for line in text.splitlines():
            self.assertFalse(line.startswith("- "), line)


class StorageTests(unittest.TestCase):
    def test_generate_archives_draft_and_status_transitions(self):
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / "briefing.sqlite3"
            with BriefingStore(db) as store:
                briefing = generate(
                    store,
                    fetcher=fixture_fetcher,
                    source_ids=[
                        "incibe-avisos",
                        "unit42",
                        "cisa-kev",
                        "ransomware-live",
                    ],
                    now=NOW,
                )
                self.assertIsNotNone(briefing.id)
                row = store.get_briefing(briefing.id)
                self.assertEqual(row["status"], "draft")
                self.assertEqual(row["language"], "es")
                tables = {
                    r[0]
                    for r in store.connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                self.assertTrue(
                    {
                        "sources",
                        "items",
                        "stories",
                        "briefings",
                        "briefing_stories",
                        "citations",
                    }
                    <= tables
                )
                citations = store.connection.execute(
                    "SELECT COUNT(*) FROM citations"
                ).fetchone()[0]
                self.assertGreater(citations, 0)
                with self.assertRaises(ValueError):
                    store.set_status(briefing.id, "published")
                store.set_status(briefing.id, "reviewed")
                store.set_status(briefing.id, "published")
                self.assertEqual(store.get_briefing(briefing.id)["status"], "published")
                self.assertEqual(len(store.list_briefings()), 1)


if __name__ == "__main__":
    unittest.main()


class CliTests(unittest.TestCase):
    def test_cli_fuentes_listar_ver_estado(self):
        import contextlib
        import io
        from unittest import mock

        from huntersuite.briefing import cli

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["fuentes"]), 0)
        self.assertIn("incibe-avisos", out.getvalue())

        with tempfile.TemporaryDirectory() as temporary:
            db = str(Path(temporary) / "briefing.sqlite3")
            with BriefingStore(db) as store:
                briefing = generate(
                    store,
                    fetcher=fixture_fetcher,
                    source_ids=["incibe-avisos", "cisa-kev"],
                    now=NOW,
                )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--db", db, "listar"]), 0)
                self.assertEqual(cli.main(["--db", db, "ver", str(briefing.id)]), 0)
                self.assertEqual(
                    cli.main(["--db", db, "estado", str(briefing.id), "reviewed"]), 0
                )
            self.assertIn("Briefing CTI", out.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["--db", db, "ver", "9999"]), 1)

            fake = mock.Mock(return_value=briefing)
            out = io.StringIO()
            with mock.patch.object(cli, "generate", fake):
                with contextlib.redirect_stdout(out):
                    self.assertEqual(cli.main(["--db", db, "generar", "--json"]), 0)
            self.assertIn('"status": "draft"', out.getvalue())
