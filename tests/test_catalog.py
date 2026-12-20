"""Local catalog contracts with isolated files; no sibling imports or network."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

import hunter_bridge as bridge
from hunter_common import make_bundle
from huntersuite import catalog
from huntersuite.config import APPS, app_root, data_root


def finding(identifier, title, *, observed='2026-01-15T10:00:00+00:00', generation='fixture'):
    return {'id': identifier, 'title': title, 'summary': 'Synthetic catalog observation',
            'source': 'Synthetic primary source', 'source_url': 'https://example.com/fixture-source',
            'observed_at': observed, 'event_at': '', 'severity': 'info', 'kind': 'fixture',
            'entity_values': ['example.test'], 'evidence': {'synthetic': True, 'generation': generation}}


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        environment = {'HUNTER_SUITE_APPS_ROOT': str(self.root / 'apps'), 'HUNTER_SUITE_DIR': str(self.root / 'suite')}
        environment.update({name.upper() + '_DATA_DIR': str(self.root / 'apps' / name / 'data') for name in APPS})
        self.stack.enter_context(patch.dict(os.environ, environment))

    def test_detection_duplicate_id_keeps_newest_saved_observation_and_reindexes_once(self):
        path = data_root('DetectionHunter') / 'history.sqlite3'
        path.parent.mkdir(parents=True)
        old = make_bundle('DetectionHunter', [finding('same-content-id', 'Superseded title', generation='old'), finding('old-only', 'Older distinct observation')])
        new = make_bundle('DetectionHunter', [finding('same-content-id', 'Newest title', observed='2026-02-01T10:00:00+00:00', generation='new'), finding('new-only', 'Newer distinct observation')])
        with closing(sqlite3.connect(path)) as database, database:
            database.execute('CREATE TABLE runs (id TEXT PRIMARY KEY, created_at TEXT, label TEXT, event_count INTEGER, finding_count INTEGER, bundle TEXT)')
            # Insert newest first so physical insertion order cannot determine
            # which copy wins for a finding shared by several saved runs.
            database.executemany('INSERT INTO runs VALUES (?,?,?,?,?,?)', [
                ('new', '2026-02-01T10:00:00+00:00', 'New fixture', 2, 2, json.dumps(new)),
                ('old', '2026-01-15T10:00:00+00:00', 'Old fixture', 2, 2, json.dumps(old)),
            ])
        catalog._detection()
        catalog._detection()
        hits = bridge.search_index('', ['DetectionHunter'])
        self.assertEqual(len(hits), 3)
        shared = next(row for row in hits if row['id'] == 'same-content-id')
        self.assertEqual(shared['title'], 'Newest title')
        self.assertEqual(shared['finding']['evidence']['generation'], 'new')
        self.assertEqual(shared['observed_at'], '2026-02-01T10:00:00+00:00')
        self.assertEqual(bridge.search_index('Superseded title', ['DetectionHunter']), [])
        self.assertEqual({row['id'] for row in hits}, {'same-content-id', 'old-only', 'new-only'})

    def test_apt_ids_match_live_export_and_modified_is_dataset_metadata(self):
        stix_id = 'intrusion-set--11111111-2222-4333-8444-555555555555'
        modified = '2026-02-03T08:30:00.000Z'
        valid = {'type': 'intrusion-set', 'id': stix_id, 'name': 'Synthetic group', 'description': 'Catalog fixture only', 'aliases': ['Fixture alias'], 'modified': modified,
                 'external_references': [{'source_name': 'mitre-attack', 'external_id': 'G9999', 'url': 'https://attack.mitre.org/groups/G9999/'}]}
        path = app_root('APTHunter') / 'data' / 'enterprise-attack.json'
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({'type': 'bundle', 'objects': [valid, {**valid, 'id': 'revoked-fixture', 'revoked': True}, {**valid, 'id': 'deprecated-fixture', 'x_mitre_deprecated': True}, {**valid, 'id': 'malware-fixture', 'type': 'malware'}]}), encoding='utf-8')
        before = hashlib.sha256(path.read_bytes()).digest()
        catalog._apt()
        catalog._apt()
        expected_id = 'attack-group:' + stix_id
        hits = bridge.search_index('Fixture alias', ['APTHunter'])
        self.assertEqual(len(hits), 1)
        record = hits[0]['finding']
        self.assertEqual(record['id'], expected_id)
        self.assertEqual(record['event_at'], '')
        self.assertEqual(record['evidence']['dataset_modified'], modified)
        self.assertEqual(record['evidence']['attack_id'], 'G9999')
        self.assertEqual(set(record['entity_values']), {'Synthetic group', 'G9999', 'Fixture alias'})
        self.assertEqual(record['source_url'], 'https://attack.mitre.org/groups/G9999/')
        # A bundle published directly by APTHunter must update the same record,
        # rather than introduce a second spelling of the source identifier.
        bridge.index_bundle(make_bundle('APTHunter', [{**record, 'summary': 'Published application version'}]))
        self.assertEqual(len(bridge.search_index('', ['APTHunter'])), 1)
        self.assertEqual(bridge.search_index('Published application version')[0]['id'], expected_id)
        self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)

    def create_case_fixture(self):
        path = data_root('CaseHunter') / 'casehunter.db'
        path.parent.mkdir(parents=True)
        with closing(sqlite3.connect(path)) as database, database:
            database.executescript('''
                CREATE TABLE cases (id TEXT PRIMARY KEY,title TEXT,description TEXT,status TEXT,priority TEXT,tags TEXT,created_at TEXT,updated_at TEXT,closed_at TEXT);
                CREATE TABLE findings (id TEXT PRIMARY KEY,case_id TEXT,title TEXT,summary TEXT,source TEXT,source_url TEXT,observed_at TEXT,event_at TEXT,entity_values TEXT,severity TEXT,kind TEXT,evidence TEXT,confidence TEXT,validation TEXT,producer TEXT,external_id TEXT,imported_at TEXT,created_at TEXT,updated_at TEXT);
                CREATE TABLE notes (id TEXT PRIMARY KEY,case_id TEXT,body TEXT,created_at TEXT);
                CREATE TABLE entities (id TEXT PRIMARY KEY,case_id TEXT,type TEXT,value TEXT,label TEXT,created_at TEXT);
                CREATE TABLE entity_links (id TEXT PRIMARY KEY,case_id TEXT,source_id TEXT,target_id TEXT,relation TEXT,created_at TEXT);
            ''')
            stamp = '2026-02-01T10:00:00+00:00'
            database.executemany('INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?)', [
                ('case-one', 'Synthetic case one', 'Case metadata needle', 'in_progress', 'high', '["fixture"]', stamp, stamp, ''),
                ('case-two', 'Synthetic case two', 'Separate case context', 'closed', 'low', '[]', stamp, stamp, stamp),
            ])
            database.execute('INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', ('case-finding', 'case-one', 'Case finding needle', 'Retained source context', 'Case fixture source', 'https://example.com/case-source', stamp, '', '["example.test"]', 'low', 'fixture', '{"synthetic":true,"record":42}', 'low', 'unverified', 'DetectionHunter', 'source-finding-id', stamp, stamp, stamp))
            database.executemany('INSERT INTO notes VALUES (?,?,?,?)', [('note-one', 'case-one', 'Dated note needle', stamp), ('note-two', 'case-two', 'Closed case note fixture', stamp)])
            database.execute('INSERT INTO entities VALUES (?,?,?,?,?,?)', ('entity-one', 'case-one', 'domain', 'example.test', 'Synthetic domain', stamp))
        return path

    def test_case_metadata_findings_and_notes_keep_their_case_association(self):
        path = self.create_case_fixture()
        before = hashlib.sha256(path.read_bytes()).digest()
        catalog._cases()
        catalog._cases()
        metadata = bridge.search_index('Case metadata needle', ['CaseHunter'])
        self.assertEqual(len(metadata), 1)
        self.assertEqual(metadata[0]['case_id'], 'case-one')
        self.assertEqual(metadata[0]['kind'], 'case')
        rows = bridge.search_index('Case finding needle', ['CaseHunter'])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['case_id'], 'case-one')
        self.assertEqual(rows[0]['case_label'], 'Synthetic case one')
        self.assertEqual(rows[0]['finding']['evidence']['record'], 42)
        self.assertEqual(rows[0]['source_url'], 'https://example.com/case-source')
        notes = bridge.search_index('Dated note needle', ['CaseHunter'])
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]['case_id'], 'case-one')
        self.assertEqual(notes[0]['kind'], 'note')
        self.assertEqual(notes[0]['observed_at'], '2026-02-01T10:00:00+00:00')
        self.assertEqual(bridge.search_index('Closed case note fixture', ['CaseHunter'])[0]['case_id'], 'case-two')
        published = {row['id']: row for row in bridge.list_cases(include_closed=True)}
        self.assertEqual(published['case-one']['priority'], 'high')
        self.assertEqual(published['case-one']['status'], 'in_progress')
        self.assertEqual({row['id'] for row in bridge.list_cases()}, {'case-one'})
        self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)

    def test_local_info_report_indexing_never_reads_pdf_contents(self):
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        pdf = reports / 'synthetic-report.pdf'
        pdf.write_bytes(b'%PDF-1.4\nprivate content must not enter the index\n%%EOF')
        (reports / 'ignored.txt').write_text('not a report', encoding='utf-8')
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('The catalog must not read report contents')):
            catalog._info()
        hits = bridge.search_index('synthetic-report.pdf', ['InfoHunter'])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['id'], 'report:synthetic-report.pdf')
        self.assertEqual(hits[0]['finding']['evidence']['filename'], pdf.name)
        self.assertEqual(bridge.search_index('private content'), [])
        self.assertEqual(bridge.search_index('ignored.txt'), [])

    def test_reverse_index_rebuilt_from_case_deliveries_without_a_local_database(self):
        # ReverseHunter is stateless: no database/reports folder exists, so
        # refresh must recover its findings from delivery bundle copies only.
        self.assertFalse((self.root / 'apps' / 'ReverseHunter').exists())
        bridge.upsert_cases([{'id': 'case-reverse', 'title': 'Synthetic reverse case', 'status': 'open'}])
        bundle = make_bundle('ReverseHunter', [
            {**finding('rh-triage', 'Static triage: demo.exe'), 'kind': 'static_triage',
             'entity_values': ['gateway.example.test', '192.0.2.42'],
             'evidence': {'executed': False, 'synthetic': True}},
            {**finding('rh-cap', 'Capability lead: injection (T1055)'), 'kind': 'capability',
             'evidence': {'technique': 'T1055', 'synthetic': True}},
        ])
        bridge.queue_bundle(bundle, 'case-reverse')
        self.assertEqual(len(bridge.search_index('gateway.example.test', ['ReverseHunter'])), 1)
        # Clearing the index is recoverable for delivered bundles...
        bridge.remove_search_items('ReverseHunter')
        self.assertEqual(bridge.search_index('', ['ReverseHunter']), [])
        self.assertEqual(catalog._reverse(), 2)
        self.assertEqual({row['id'] for row in bridge.search_index('', ['ReverseHunter'])},
                         {'rh-triage', 'rh-cap'})
        # ...idempotently, and a damaged delivery does not block the rest.
        with bridge.connect() as database:
            database.execute("UPDATE deliveries SET bundle='{broken' WHERE producer='ReverseHunter'")
        bridge.remove_search_items('ReverseHunter')
        self.assertEqual(catalog._reverse(), 0)
        self.assertEqual(bridge.search_index('', ['ReverseHunter']), [])

    def test_refresh_reports_reverse_even_without_any_delivery(self):
        result = {row['app']: row for row in catalog.refresh_index()}
        self.assertEqual(set(result), set(APPS))
        self.assertEqual(result['ReverseHunter'], {'app': 'ReverseHunter', 'records': 0, 'status': 'ok'})

    def test_refresh_isolates_corrupt_source_and_keeps_other_local_results(self):
        path = app_root('APTHunter') / 'data' / 'enterprise-attack.json'
        path.parent.mkdir(parents=True)
        path.write_text('{broken-json', encoding='utf-8')
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        (reports / 'surviving-fixture.pdf').write_bytes(b'%PDF-1.4\n%%EOF')
        result = {row['app']: row for row in catalog.refresh_index()}
        self.assertEqual(set(result), set(APPS))
        self.assertEqual(result['APTHunter']['status'], 'error')
        self.assertTrue(result['APTHunter']['detail'])
        self.assertEqual(result['InfoHunter']['status'], 'ok')
        self.assertEqual(len(bridge.search_index('surviving-fixture.pdf', ['InfoHunter'])), 1)

    def test_prune_only_removes_refresh_namespace_rows(self):
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        (reports / 'kept.pdf').write_bytes(b'%PDF-1.4\\n%%EOF')
        catalog._info()
        # A dashboard finding indexed through another route and a
        # report whose PDF has since been deleted.
        bridge.index_bundle(make_bundle('InfoHunter', [
            finding('dashboard-1', 'Dashboard finding kept by prune'),
            finding('report:deleted.pdf', 'deleted.pdf')]))
        result = {row['app']: row for row in catalog.prune_index()}
        self.assertEqual(result['InfoHunter']['status'], 'ok')
        self.assertEqual(result['InfoHunter']['removed'], 1)
        self.assertEqual(result['CaseHunter']['status'], 'skipped')
        self.assertEqual(result['DetectionHunter']['status'], 'skipped')
        ids = {row['id'] for row in bridge.search_index('', ['InfoHunter'])}
        self.assertEqual(ids, {'report:kept.pdf', 'dashboard-1'})

    def test_prune_skips_missing_source_instead_of_wiping(self):
        bridge.index_bundle(make_bundle('InfoHunter', [
            finding('report:only.pdf', 'only.pdf')]))
        result = {row['app']: row for row in catalog.prune_index('InfoHunter')}
        self.assertEqual(result['InfoHunter']['status'], 'skipped')
        self.assertEqual(
            len(bridge.search_index('', ['InfoHunter'])), 1)


if __name__ == '__main__':
    unittest.main()
