"""Durable bridge contract tests using isolated SQLite data only."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hunter_bridge as bridge
from hunter_common import make_bundle


def sample_bundle(producer='DetectionHunter', identifier='content-sha256-fixture'):
    return make_bundle(producer, [{
        'id': identifier, 'title': 'Fixture signal', 'summary': 'Synthetic evidence, no attribution',
        'source': 'Synthetic primary source', 'source_url': 'https://example.com/fixture-source',
        'observed_at': '2026-01-15T10:00:00+00:00', 'event_at': '',
        'entity_values': ['example.test'], 'severity': 'info', 'kind': 'fixture',
        'evidence': {'synthetic': True, 'record_index': 1},
    }])


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name) / 'suite'
        environment = patch.dict(os.environ, {'HUNTER_SUITE_DIR': str(self.directory)})
        environment.start()
        self.addCleanup(environment.stop)
        bridge.upsert_cases([{'id': 'case-open', 'title': 'Open fixture', 'status': 'open'}, {'id': 'case-closed', 'title': 'Closed fixture', 'status': 'closed'}])

    def test_queue_requires_valid_bundle_and_open_existing_case(self):
        for case in ('missing-case', 'case-closed'):
            with self.assertRaises(ValueError):
                bridge.queue_bundle(sample_bundle(), case)
        with self.assertRaises(ValueError):
            bridge.queue_bundle({'schema': 'wrong', 'findings': []}, 'case-open')
        self.assertEqual(bridge.deliveries(), [])
        identifier = bridge.queue_bundle(sample_bundle(), 'case-open')
        pending = bridge.pending_deliveries()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['id'], identifier)
        self.assertEqual(pending[0]['bundle']['findings'][0]['evidence'], {'synthetic': True, 'record_index': 1})
        self.assertEqual(pending[0]['case_id'], 'case-open')
        self.assertTrue((self.directory / 'exchange.sqlite3').is_file())
        with bridge.connect() as database:
            self.assertEqual(database.execute('SELECT status FROM deliveries WHERE id=?', (identifier,)).fetchone()[0], 'pending')

    def test_invalid_stored_row_is_retained_and_does_not_block_valid_delivery(self):
        invalid = bridge.queue_bundle(sample_bundle(identifier='bad-row'), 'case-open')
        valid = bridge.queue_bundle(sample_bundle(identifier='good-row'), 'case-open')
        with bridge.connect() as database:
            database.execute('UPDATE deliveries SET bundle=? WHERE id=?', ('{"schema":"broken"}', invalid))
        pending = bridge.pending_deliveries()
        self.assertEqual([row['id'] for row in pending], [valid])
        records = {row['id']: row for row in bridge.deliveries()}
        self.assertEqual(len(records), 2)
        self.assertEqual(records[invalid]['status'], 'error')
        self.assertTrue(records[invalid]['detail'])
        self.assertEqual(records[valid]['status'], 'pending')

    def test_delivery_status_survives_retry_and_acknowledgement(self):
        identifier = bridge.queue_bundle(sample_bundle(), 'case-open')
        bridge.mark_delivery(identifier, 'error', 'Case closed after queuing; reopen before retry')
        self.assertEqual(bridge.pending_deliveries(), [])
        self.assertIn('Case closed', bridge.deliveries()[0]['detail'])
        bridge.mark_delivery(identifier, 'pending', '')
        self.assertEqual(bridge.pending_deliveries()[0]['id'], identifier)
        bridge.mark_delivery(identifier, 'delivered', '1 added')
        self.assertEqual(bridge.pending_deliveries(), [])
        self.assertEqual(bridge.deliveries()[0]['status'], 'delivered')
        with self.assertRaises(ValueError):
            bridge.mark_delivery(identifier, 'forgotten')

    def test_index_deduplicates_by_producer_id_and_case_without_losing_provenance(self):
        bundle = sample_bundle()
        bridge.index_bundle(bundle)
        bridge.index_bundle(bundle)
        bridge.index_bundle(bundle, case_id='case-open', case_label='Open fixture')
        bridge.index_bundle(bundle, case_id='another-case', case_label='Other fixture')
        bridge.index_bundle(sample_bundle('InfoHunter'))
        hits = bridge.search_index('EXAMPLE.TEST')
        self.assertEqual(len(hits), 4)
        associated = next(row for row in hits if row['case_id'] == 'case-open')
        self.assertEqual(associated['case_label'], 'Open fixture')
        self.assertEqual(associated['source_url'], 'https://example.com/fixture-source')
        self.assertEqual(associated['finding']['evidence']['record_index'], 1)
        self.assertEqual(len(bridge.search_index('Fixture signal', ['InfoHunter'])), 1)
        bundle['findings'][0]['title'] = 'Updated fixture signal'
        bridge.index_bundle(bundle)
        self.assertEqual(len(bridge.search_index('Updated fixture')), 1)
        self.assertEqual(sum(row['records'] for row in bridge.index_stats()), 4)

    def test_case_metadata_notes_and_deleted_case_index_are_associated(self):
        bundle = sample_bundle('CaseHunter')
        bundle.update(case={'id': 'case-open', 'title': 'Open fixture', 'description': 'Case metadata needle'}, notes=[{'id': 'note-fixture', 'body': 'Dated note needle', 'created_at': '2026-01-15T11:00:00+00:00'}])
        bridge.index_bundle(bundle)
        self.assertEqual(bridge.search_index('metadata needle')[0]['case_id'], 'case-open')
        self.assertEqual(bridge.search_index('Dated note')[0]['kind'], 'note')
        self.assertEqual({row['id'] for row in bridge.list_cases()}, {'case-open'})
        self.assertEqual(len(bridge.list_cases(include_closed=True)), 2)
        bridge.upsert_cases([{'id': 'case-closed', 'title': 'Closed fixture', 'status': 'closed'}])
        self.assertFalse(bridge.search_index('metadata needle'))
        self.assertFalse(bridge.search_index('Dated note'))

    def test_scoped_removal_never_deletes_other_producer_or_case(self):
        for producer in ('DetectionHunter', 'InfoHunter'):
            for case in ('', 'case-open', 'another-case'):
                bridge.index_bundle(sample_bundle(producer), case_id=case)
        self.assertEqual(bridge.remove_search_items('DetectionHunter', ids=[], case_id=''), 0)
        self.assertEqual(bridge.remove_search_items('DetectionHunter', ids=['content-sha256-fixture'], case_id=''), 1)
        remaining = bridge.search_index('Fixture signal')
        self.assertEqual(len(remaining), 5)
        self.assertEqual(len([row for row in remaining if row['producer'] == 'InfoHunter']), 3)
        self.assertEqual(bridge.remove_search_items('DetectionHunter', case_id='case-open'), 1)
        self.assertEqual(bridge.remove_search_items('DetectionHunter'), 1)
        self.assertEqual(len(bridge.search_index('Fixture signal')), 3)
        with self.assertRaises(ValueError):
            bridge.remove_search_items('')

    def test_search_treats_sql_syntax_literally_and_bounds_query_size(self):
        bridge.index_bundle(sample_bundle())
        self.assertEqual(bridge.search_index("%' OR 1=1 --"), [])
        with self.assertRaises(ValueError):
            bridge.search_index('x' * 501)
        self.assertEqual(len(bridge.search_index('fixture')), 1)


if __name__ == '__main__':
    unittest.main()
