"""Unified CLI tests: synthetic data, temp apps root, no network."""
import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import hunter_bridge as bridge
from hunter_common import make_bundle
from huntersuite import cli
from huntersuite.versions import pinned


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.apps = root / "apps"
        self.data = root / "suite-data"
        for name, version in (("DetectionHunter", pinned("DetectionHunter")["version"]),
                              ("InfoHunter", pinned("InfoHunter")["version"])):
            tool = self.apps / name
            tool.mkdir(parents=True)
            (tool / "app.py").write_text("# synthetic\n", encoding="utf-8")
            (tool / "VERSION").write_text(version + "\n", encoding="utf-8")
        patcher = mock.patch.dict(os.environ, {
            "HUNTER_SUITE_APPS_ROOT": str(self.apps),
            "HUNTER_SUITE_DIR": str(self.data)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_estado_json_reports_pins_and_missing_tools(self):
        code, out, _ = run(["estado", "--json"])
        self.assertEqual(code, 0)
        status = json.loads(out)
        tools = {t["name"]: t for t in status["tools"]}
        self.assertTrue(tools["DetectionHunter"]["present"])
        self.assertTrue(tools["DetectionHunter"]["matches_pin"])
        self.assertFalse(tools["WatchHunter"]["present"])
        self.assertFalse(status["index"]["exists"])
        # estado must not create the exchange database.
        self.assertFalse((self.data / "exchange.sqlite3").exists())

    def test_analizar_dry_run_reuses_tool_cli(self):
        code, out, _ = run(["analizar", "info", "--dry-run", "--",
                            "-d", "gateway.example.test"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["command"][1].endswith("main.py"))
        self.assertEqual(payload["command"][-2:],
                         ["-d", "gateway.example.test"])
        self.assertTrue(payload["cwd"].endswith("InfoHunter"))

    def test_analizar_missing_checkout_is_clear_error(self):
        code, _, err = run(["analizar", "watch", "--dry-run", "--", "--demo"])
        self.assertEqual(code, 2)
        self.assertIn("no está descargado", err)

    def test_analizar_case_redirects_to_exportar(self):
        code, _, err = run(["analizar", "case", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("exportar caso", err)

    def test_exportar_bundle_html_tlp_and_escaping(self):
        bundle = make_bundle("DetectionHunter", [{
            "id": "demo:1", "title": "Synthetic <b>finding</b>",
            "severity": "high", "entity_values": ["gateway.example.test"]}])
        path = Path(self.tmp.name) / "bundle.json"
        path.write_text(json.dumps(bundle), encoding="utf-8")
        code, out, _ = run(["exportar", "bundle", str(path),
                            "--formato", "html", "--tlp", "RED"])
        self.assertEqual(code, 0)
        self.assertIn("TLP:RED", out)
        self.assertNotIn("<b>finding</b>", out)
        self.assertIn("&lt;b&gt;", out)

    def test_exportar_refuses_overwrite_without_force(self):
        bundle = make_bundle("WatchHunter", [])
        path = Path(self.tmp.name) / "bundle.json"
        path.write_text(json.dumps(bundle), encoding="utf-8")
        target = Path(self.tmp.name) / "out.md"
        target.write_text("keep me", encoding="utf-8")
        code, _, err = run(["exportar", "bundle", str(path),
                            "--formato", "md", "-o", str(target)])
        self.assertEqual(code, 2)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep me")

    def test_exportar_caso_reads_casehunter_db_readonly(self):
        case_dir = self.apps / "CaseHunter" / "data"
        case_dir.mkdir(parents=True)
        db = sqlite3.connect(case_dir / "casehunter.db")
        db.executescript("""
          CREATE TABLE cases (id TEXT, title TEXT, status TEXT);
          CREATE TABLE findings (id TEXT, case_id TEXT, title TEXT,
            summary TEXT, severity TEXT, kind TEXT, source TEXT,
            source_url TEXT, observed_at TEXT, event_at TEXT,
            entity_values TEXT, evidence TEXT);
          CREATE TABLE entities (case_id TEXT, type TEXT, value TEXT,
            label TEXT);
        """)
        db.execute("INSERT INTO cases VALUES ('c1','Caso sintético','open')")
        db.execute("INSERT INTO findings VALUES ('f1','c1','Hallazgo demo',"
                   "'','low','demo','test','','','','[\"gateway.example.test\"]','{}')")
        db.execute("INSERT INTO entities VALUES "
                   "('c1','domain','gateway.example.test','demo')")
        db.commit(); db.close()
        code, out, _ = run(["exportar", "caso", "--listar"])
        self.assertEqual(code, 0)
        self.assertIn("Caso sintético", out)
        code, out, _ = run(["exportar", "caso", "c1", "--formato", "md"])
        self.assertEqual(code, 0)
        self.assertIn("# Caso sintético", out)
        self.assertIn("Hallazgo demo", out)

    def test_buscar_without_index(self):
        code, out, _ = run(["buscar", "gateway.example.test"])
        self.assertEqual(code, 0)
        self.assertIn("aún no existe", out)
        self.assertFalse((self.data / "exchange.sqlite3").exists())

    def seed_index(self):
        bridge.upsert_cases([{"id": "c1", "title": "Caso sintético",
                              "status": "open"}])
        entities = [{"type": "domain", "value": "gateway.example.test",
                     "label": "target"}]
        for identifier, severity, observed in (
                ("f-high", "high", "2026-02-01T10:00:00+00:00"),
                ("f-low", "low", "2026-01-01T10:00:00+00:00")):
            bridge.index_bundle(make_bundle("WatchHunter", [{
                "id": identifier, "title": f"Gateway {severity}",
                "summary": "Synthetic gateway observation",
                "source": "fixture", "observed_at": observed,
                "entity_values": ["gateway.example.test"],
                "severity": severity, "kind": "alert",
                "evidence": {"synthetic": True}}], entities),
                case_id="c1", case_label="Caso sintético")

    def test_buscar_filters_total_and_plain_snippet(self):
        self.seed_index()
        code, out, _ = run(["buscar", "gateway", "--severidad", "high"])
        self.assertEqual(code, 0)
        self.assertIn("Gateway high", out)
        self.assertNotIn("Gateway low", out)
        self.assertIn("Mostrando 1 de 1", out)
        self.assertNotIn("<mark>", out)
        code, out, _ = run(["buscar", "gateway", "--tipo", "domain",
                            "--desde", "2026-01-15", "--hasta",
                            "2026-02-15", "--caso", "Caso sintético",
                            "--json"])
        self.assertEqual(code, 0)
        hits = json.loads(out)
        self.assertEqual([hit["id"] for hit in hits], ["f-high"])
        code, out, _ = run(["buscar", "--entidad",
                            "gateway[.]example[.]test",
                            "--limit", "1", "--offset", "1"])
        self.assertEqual(code, 0)
        self.assertIn("Mostrando 1 de 2", out)
        code, out, _ = run(["buscar", "gateway", "--facetas"])
        self.assertEqual(code, 0)
        facets = json.loads(out)
        self.assertEqual(facets["total"], 2)
        self.assertEqual(facets["severities"], {"high": 1, "low": 1})
        code, _, err = run(["buscar", "gateway", "--desde", "ayer"])
        self.assertEqual(code, 2)
        self.assertIn("YYYY-MM-DD", err)

    def test_indice_estado_refrescar_podar(self):
        code, out, _ = run(["indice", "estado"])
        self.assertEqual(code, 0)
        self.assertIn("aún no existe", out)
        self.assertFalse((self.data / "exchange.sqlite3").exists())
        self.seed_index()
        code, out, _ = run(["indice", "estado", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total"], 2)
        code, out, _ = run(["indice", "refrescar", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        # Absent local sources are partial with skipped reasons and
        # per-namespace indexed counts, never silent zeroes.
        self.assertTrue(all(row["status"] in ("ok", "partial")
                            for row in report))
        by_app = {row["app"]: row for row in report}
        self.assertEqual(by_app["APTHunter"]["detail"]["kev"], 0)
        self.assertTrue(any("kev" in note
                            for note in by_app["APTHunter"]["skipped"]))
        self.assertIn("info-history", by_app["InfoHunter"]["detail"])
        code, out, _ = run(["indice", "podar", "--json"])
        self.assertEqual(code, 0)
        by_app = {row["app"]: row for row in json.loads(out)}
        # No InfoHunter reports folder here: prune skips, never wipes.
        self.assertEqual(by_app["InfoHunter"]["status"], "skipped")
        self.assertEqual(by_app["CaseHunter"]["status"], "skipped")
        self.assertEqual(by_app["ReverseHunter"]["status"], "skipped")
        self.assertIn("rh-index", by_app["ReverseHunter"]["detail"])
        code, out, _ = run(["buscar", "gateway"])
        self.assertIn("Mostrando 2 de 2", out)

    def test_no_command_shows_help(self):
        code, out, _ = run([])
        self.assertEqual(code, 2)
        self.assertIn("estado", out)


if __name__ == "__main__":
    unittest.main()
