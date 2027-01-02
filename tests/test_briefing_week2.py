"""Week-2 briefing: review, actor context, export. Offline fixtures."""

import contextlib
import io
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from huntersuite.briefing import BriefingStore, build_briefing, cli, generate
from huntersuite.briefing.actors import actor_context, enrich_story
from huntersuite.briefing.export import export_briefing, markdown_to_html, markdown_to_pdf
from huntersuite.briefing.models import Item, Story
from huntersuite.briefing.normalize import normalize_item

NOW = datetime(2027, 1, 2, 8, 0, tzinfo=UTC)
RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Fixture</title>
<item><title>APT28 campaña contra hospitales en España</title>
<link>https://example.test/apt28-espana</link>
<description>Espionaje contra el sector salud en España y Europa, técnica T1566.</description>
<pubDate>Sat, 02 Jan 2027 06:00:00 GMT</pubDate></item>
<item><title>Qilin reclama una clínica en España</title>
<link>https://example.test/qilin</link>
<description>Ransomware contra salud en España.</description>
<pubDate>Sat, 02 Jan 2027 05:00:00 GMT</pubDate></item>
</channel></rss>""".encode()


def fixture_fetcher(source):
    if source.id == "incibe-avisos":
        return RSS
    raise OSError("fixture: fuente caída")


def make_store(temporary):
    store = BriefingStore(Path(temporary) / "briefing.sqlite3")
    briefing = generate(store, fetcher=fixture_fetcher, source_ids=["incibe-avisos"], now=NOW)
    return store, briefing


class ActorContextTests(unittest.TestCase):
    def test_known_actor_and_alias(self):
        ctx = actor_context("Fancy Bear")
        self.assertEqual(ctx["actor"], "APT28")
        self.assertEqual(ctx["mitre_group"], "G0007")
        self.assertEqual(actor_context("Actor Inventado"), {})

    def test_enrichment_is_context_not_attribution(self):
        item = normalize_item(
            Item(
                source_id="incibe-avisos",
                title="APT28 campaña en España",
                url="https://example.test/a",
                summary="Espionaje en España.",
                published_at=NOW,
            )
        )
        briefing = build_briefing([item], now=NOW)
        self.assertIn("**Contexto APTHunter:**", briefing.markdown)
        self.assertIn("no atribución de esta historia", briefing.markdown)
        self.assertIn("según", briefing.markdown)

    def test_unknown_actor_gets_no_context(self):
        story = Story(title="x", summary="y", category="general", actor="Desconocido")
        enrich_story(story)
        self.assertEqual(story.context, {})


class ReviewTests(unittest.TestCase):
    def test_reorder_discard_restore_edit_and_transitions(self):
        with tempfile.TemporaryDirectory() as temporary:
            store, briefing = make_store(temporary)
            with store:
                self.assertEqual(len(store.list_briefings(status="draft")), 1)
                self.assertEqual(len(store.list_briefings(status="published")), 0)
                links = store.briefing_stories(briefing.id)
                self.assertGreaterEqual(len(links), 2)
                first, second = links[0]["story_id"], links[1]["story_id"]
                store.move_story(briefing.id, second, -1)
                self.assertEqual(store.briefing_stories(briefing.id)[0]["story_id"], second)
                excluded_title = links[0]["title"]
                store.set_story_excluded(briefing.id, first, True)
                self.assertNotIn(excluded_title, store.get_briefing(briefing.id)["markdown"])
                store.set_story_excluded(briefing.id, first, False)
                store.update_markdown(briefing.id, "**Briefing CTI editado**\n")
                self.assertIn("editado", store.get_briefing(briefing.id)["markdown"])
                with self.assertRaises(ValueError):
                    store.update_markdown(briefing.id, "   ")
                store.set_status(briefing.id, "reviewed")
                store.set_status(briefing.id, "published")
                with self.assertRaises(ValueError):
                    store.update_markdown(briefing.id, "tarde")
                with self.assertRaises(ValueError):
                    store.move_story(briefing.id, second, 1)

    def test_week1_database_migrates(self):
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / "old.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript(
                """
                CREATE TABLE stories (id INTEGER PRIMARY KEY, title TEXT,
                  summary TEXT, category TEXT, score INTEGER,
                  reasons_json TEXT, entities_json TEXT, actor TEXT,
                  confidence TEXT, created_at TEXT);
                CREATE TABLE briefing_stories (briefing_id INTEGER,
                  story_id INTEGER, position INTEGER,
                  PRIMARY KEY (briefing_id, story_id));
                """
            )
            conn.commit()
            conn.close()
            with BriefingStore(db) as store:
                story_cols = {r[1] for r in store.connection.execute("PRAGMA table_info(stories)")}
                link_cols = {r[1] for r in store.connection.execute("PRAGMA table_info(briefing_stories)")}
            self.assertIn("context_json", story_cols)
            self.assertIn("excluded", link_cols)


class ExportTests(unittest.TestCase):
    def test_html_and_pdf(self):
        markdown = (
            "**Briefing CTI 2027-01-02**\n\n"
            "1. 🔒 **Qilin en España**\n"
            "**Qué pasó:** Reclamación sin confirmar. https://example.test/x\n\n"
            "**Qué debería vigilar hoy**\n• Phishing con datos robados.\n"
        )
        html = markdown_to_html(markdown)
        self.assertIn("<h1>", html)
        self.assertIn('href="https://example.test/x"', html)
        self.assertIn("@media print", html)
        pdf = markdown_to_pdf(markdown)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf)
        self.assertIn("Qilin".encode("latin-1"), pdf)
        self.assertEqual(export_briefing(markdown, "md"), markdown.encode())
        with self.assertRaises(ValueError):
            export_briefing(markdown, "docx")

    def test_cli_export_requires_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            store, briefing = make_store(temporary)
            db = str(store.path)
            store.close()
            out_path = str(Path(temporary) / "briefing.pdf")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli.main(["--db", db, "exportar", str(briefing.id), "--formato", "pdf", "--salida", out_path]),
                    1,
                )
            with BriefingStore(db) as reopened:
                reopened.set_status(briefing.id, "reviewed")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(["--db", db, "exportar", str(briefing.id), "--formato", "pdf", "--salida", out_path]),
                    0,
                )
            self.assertTrue(Path(out_path).read_bytes().startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
