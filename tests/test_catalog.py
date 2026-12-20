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
        path.write_text(json.dumps({'type': 'bundle', 'objects': [valid, {**valid, 'id': 'revoked-fixture', 'revoked': True}, {**valid, 'id': 'deprecated-fixture', 'x_mitre_deprecated': True}, {**valid, 'id': 'malware-fixture', 'type': 'malware', 'name': 'Synthetic malware', 'aliases': []}]}), encoding='utf-8')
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
        # Group + the malware fixture as attack-software (tanda 3);
        # revoked/deprecated stay out.
        self.assertEqual({row['id'] for row in bridge.search_index('', ['APTHunter'])},
                         {expected_id, 'attack-software:malware-fixture'})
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
        reverse = result['ReverseHunter']
        self.assertEqual((reverse['records'], reverse['status']), (0, 'ok'))
        self.assertEqual(reverse['detail'], {'deliveries': 0, 'rh-index': 0})
        self.assertTrue(any('rh-index' in note for note in reverse['skipped']))

    def test_refresh_isolates_corrupt_source_and_keeps_other_local_results(self):
        path = app_root('APTHunter') / 'data' / 'enterprise-attack.json'
        path.parent.mkdir(parents=True)
        path.write_text('{broken-json', encoding='utf-8')
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        (reports / 'surviving-fixture.pdf').write_bytes(b'%PDF-1.4\n%%EOF')
        result = {row['app']: row for row in catalog.refresh_index()}
        self.assertEqual(set(result), set(APPS))
        self.assertEqual(result['APTHunter']['status'], 'partial')
        self.assertTrue(any('attack-group' in note
                            for note in result['APTHunter']['skipped']))
        self.assertTrue(any('kev' in note
                            for note in result['APTHunter']['skipped']))
        # Reports indexed; absent history is reported skipped.
        self.assertEqual(result['InfoHunter']['status'], 'partial')
        self.assertEqual(result['InfoHunter']['detail']['report'], 1)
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
        # report: pruned; info-history: skipped (source absent).
        self.assertEqual(result['InfoHunter']['status'], 'partial')
        self.assertEqual(result['InfoHunter']['removed'], 1)
        self.assertEqual(result['InfoHunter']['namespaces']
                         ['info-history']['status'], 'skipped')
        self.assertIn('rh-index', result['ReverseHunter']['detail'])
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


    def write_apt_fixture(self, objects, kev=True):
        path = app_root('APTHunter') / 'data' / 'enterprise-attack.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'type': 'bundle', 'objects': objects}),
                        encoding='utf-8')
        if kev:
            (path.parent / 'cisa-kev.json').write_text(json.dumps({
                'catalogVersion': 'fixture', 'dateReleased': '2026-12-20',
                'vulnerabilities': [{
                    'cveID': 'CVE-2026-12345', 'vendorProject': 'FixtureVendor',
                    'product': 'FixtureProduct',
                    'vulnerabilityName': 'Fixture RCE',
                    'dateAdded': '2026-12-01', 'dueDate': '2026-12-22',
                    'shortDescription': 'Fixture remote code execution.',
                    'requiredAction': 'Apply mitigations.',
                    'knownRansomwareCampaignUse': 'Known'}]}),
                encoding='utf-8')
        return path

    @staticmethod
    def attack_obj(kind, stix_id, name, external):
        return {'type': kind, 'id': stix_id, 'name': name,
                'description': f'{name} fixture', 'modified': '2026-02-03',
                'external_references': [{
                    'source_name': 'mitre-attack', 'external_id': external,
                    'url': f'https://attack.mitre.org/{external}/'}]}

    def test_refresh_and_prune_techniques_software_and_kev(self):
        objects = [
            self.attack_obj('intrusion-set', 'intrusion-set--g1',
                            'Fixture Group', 'G9999'),
            self.attack_obj('attack-pattern', 'attack-pattern--t1',
                            'Fixture Technique', 'T9999'),
            self.attack_obj('tool', 'tool--s1', 'Fixture Tool', 'S9999'),
        ]
        self.write_apt_fixture(objects)
        result = {row['app']: row for row in catalog.refresh_index()}
        apt = result['APTHunter']
        self.assertEqual(apt['status'], 'ok')
        self.assertEqual(apt['detail'], {'attack-group': 1,
                                         'attack-technique': 1,
                                         'attack-software': 1, 'kev': 1})
        self.assertEqual(len(bridge.search_index('T9999', ['APTHunter'])), 1)
        self.assertEqual(
            len(bridge.search_index('CVE-2026-12345', ['APTHunter'])), 1)
        # Technique vanishes + KEV cache deleted: attack namespaces
        # prune, kev is skipped and its row survives.
        self.write_apt_fixture(objects[:1] + objects[2:], kev=False)
        (app_root('APTHunter') / 'data' / 'cisa-kev.json').unlink()
        result = {row['app']: row for row in catalog.prune_index('APTHunter')}
        apt = result['APTHunter']
        self.assertEqual(apt['status'], 'partial')
        self.assertEqual(apt['removed'], 1)
        self.assertEqual(apt['namespaces']['kev']['status'], 'skipped')
        self.assertEqual(bridge.search_index('T9999', ['APTHunter']), [])
        self.assertEqual(
            len(bridge.search_index('CVE-2026-12345', ['APTHunter'])), 1)

    def write_history_fixture(self, entries):
        history = data_root('InfoHunter') / 'query-history'
        history.mkdir(parents=True, exist_ok=True)
        path = history / ('a' * 64 + '.json')
        path.write_text(json.dumps({
            'schema': 'infohunter.query-history/v1', 'kind': 'domain',
            'target': 'example.test', 'entries': entries}),
            encoding='utf-8')
        return path

    @staticmethod
    def history_entry(entry_id='entry-1'):
        return {'id': entry_id, 'kind': 'domain', 'target': 'example.test',
                'observed_at': '2026-12-01T10:00:00Z',
                'selected_sources': ['dns'],
                'sources': {'dns': {'state': 'success', 'facts': [
                    'a_records=192.0.2.10', 'api_key=sekret']}},
                'fact_count': 2}

    def test_refresh_and_prune_info_history(self):
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        (reports / 'kept.pdf').write_bytes(b'%PDF-1.4\n%%EOF')
        self.write_history_fixture([self.history_entry()])
        result = {row['app']: row for row in catalog.refresh_index()}
        info = result['InfoHunter']
        self.assertEqual(info['status'], 'ok')
        self.assertEqual(info['detail'], {'report': 1, 'info-history': 1})
        hits = bridge.search_index('192.0.2.10', ['InfoHunter'])
        self.assertEqual([hit['id'] for hit in hits],
                         ['info-history:entry-1'])
        self.assertNotIn('sekret', json.dumps(hits))
        # Entry deleted from history: ghost pruned, report kept.
        self.write_history_fixture([])
        result = {row['app']: row for row in catalog.prune_index('InfoHunter')}
        self.assertEqual(result['InfoHunter']['status'], 'ok')
        self.assertEqual(result['InfoHunter']['removed'], 1)
        self.assertEqual(bridge.search_index('192.0.2.10', ['InfoHunter']), [])
        self.assertEqual(
            len(bridge.search_index('kept.pdf', ['InfoHunter'])), 1)

    def test_corrupt_history_blocks_only_its_namespace_prune(self):
        bridge.index_bundle(make_bundle('InfoHunter', [
            finding('info-history:ghost', 'History ghost kept'),
            finding('report:gone.pdf', 'gone.pdf')]))
        reports = app_root('InfoHunter') / 'reports'
        reports.mkdir(parents=True)
        history = data_root('InfoHunter') / 'query-history'
        history.mkdir(parents=True)
        (history / ('b' * 64 + '.json')).write_text('{broken',
                                                    encoding='utf-8')
        result = {row['app']: row for row in catalog.prune_index('InfoHunter')}
        info = result['InfoHunter']
        self.assertEqual(info['status'], 'partial')
        self.assertEqual(info['removed'], 1)  # only report:gone.pdf
        ids = {row['id'] for row in bridge.search_index('', ['InfoHunter'])}
        self.assertEqual(ids, {'info-history:ghost'})


if __name__ == '__main__':
    unittest.main()
