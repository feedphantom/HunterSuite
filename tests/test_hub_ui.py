"""Hub UI flows with isolated files and mocked process/network boundaries."""
import io
import os
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import hunter_bridge as bridge
from hunter_common import make_bundle
from huntersuite import backups
from huntersuite.config import APPS, backup_targets


class HubInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        environment = {'HUNTER_SUITE_DIR': str(self.root / 'suite'), 'HUNTER_SUITE_APPS_ROOT': str(self.root / 'apps')}
        environment.update({name.upper() + '_DATA_DIR': str(self.root / 'apps' / name / 'data') for name in APPS})
        self.stack.enter_context(patch.dict(os.environ, environment))
        self.status = self.stack.enter_context(patch('huntersuite.manager.status', side_effect=lambda name: {'app': name, 'port': APPS[name], 'running': False, 'port_busy': False, 'managed': False, 'pid': None}))
        self.health = self.stack.enter_context(patch('huntersuite.manager.health', return_value=False))
        self.port_busy = self.stack.enter_context(patch('huntersuite.manager.port_busy', return_value=False))
        self.start = self.stack.enter_context(patch('huntersuite.manager.start', return_value={'pid': 12345}))
        self.stop = self.stack.enter_context(patch('huntersuite.manager.stop', return_value=None))
        def installation(name):
            return {'state': 'ready', 'downloaded': True, 'ready': True, 'path': str(self.root / 'apps' / name), 'repository': f'https://github.com/feedphantom/{name}.git'}
        self.installation = self.stack.enter_context(patch('huntersuite.installer.installation_status', side_effect=installation))
        self.prepare = self.stack.enter_context(patch('huntersuite.installer.prepare', side_effect=lambda name, **kwargs: installation(name)))
        self.watcher_state = {'state': 'stopped', 'active': False, 'pid': None, 'interval': 1800, 'attempts': 0, 'sources': ['cert_eu'], 'last_run': None, 'next_run': None}
        self.watcher = self.stack.enter_context(patch('huntersuite.manager.watcher', side_effect=self.mock_watcher))
        bridge.upsert_cases([{'id': 'case-fixture', 'title': 'Synthetic review case', 'status': 'open'}])
        self.bundle = make_bundle('CaseHunter', [{'id': 'fixture-finding', 'title': 'Fixture signal', 'summary': 'Synthetic evidence summary', 'source': 'Fixture primary source', 'source_url': 'https://example.com/fixture-source', 'observed_at': '2026-01-15T10:00:00+00:00', 'entity_values': ['example.test'], 'evidence': {'synthetic': True}}])
        bridge.index_bundle(self.bundle, case_id='case-fixture', case_label='Synthetic review case')
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'app.py'), default_timeout=30).run()

    def mock_watcher(self, action, *arguments):
        if action == 'start':
            self.watcher_state.update(active=True, state='running')
        elif action == 'stop':
            self.watcher_state.update(active=False, state='stopped')
        return dict(self.watcher_state)

    def assert_clean(self):
        self.assertFalse(self.app.exception, [item.message for item in self.app.exception])
        self.assertFalse(self.app.error, [item.value for item in self.app.error])

    def navigate(self, page):
        self.app.radio(key='hub_view').set_value(page).run()
        self.assert_clean()

    def button(self, label):
        return next(button for button in self.app.button if button.label == label)

    def test_six_screens_in_spanish_and_english_remain_offline(self):
        self.assert_clean()
        expected = {'control': ('Tus herramientas, en un solo lugar', 'Your tools in one place'), 'search': ('Buscador de la suite', 'Suite search'), 'watch': ('Vigilancia de WatchHunter', 'WatchHunter collection'), 'exchange': ('Envíos a expedientes', 'Case deliveries'), 'backups': ('Copias y restauración', 'Backup and restore'), 'sources': ('Fuentes y flujo de trabajo', 'Sources and workflow')}
        for language, index in [('es', 0), ('en', 1)]:
            self.app.selectbox(key='ui_language').select(language).run()
            for page, titles in expected.items():
                with self.subTest(language=language, page=page):
                    self.navigate(page)
                    self.assertTrue(any(item.value == titles[index] for item in self.app.subheader))
        self.start.assert_not_called()
        self.stop.assert_not_called()
        self.assertTrue(all(call.args[0] == 'status' for call in self.watcher.call_args_list))

    def test_search_shows_source_url_and_associated_case_and_can_queue_delivery(self):
        self.navigate('search')
        self.app.text_input[0].input('fixture signal')
        self.button('Buscar').click().run()
        self.assert_clean()
        self.assertEqual(len(self.app.session_state['search_results']), 1)
        result = self.app.session_state['search_results'][0]
        self.assertEqual(result['case_id'], 'case-fixture')
        self.assertTrue(any(item.value == 'Synthetic evidence summary' for item in self.app.text))
        links = [item.proto.url for item in self.app.get('link_button')]
        self.assertIn('https://example.com/fixture-source', links)
        self.assertIn('http://127.0.0.1:8512/?case_id=case-fixture', links)
        self.button('Enviar a CaseHunter').click().run()
        self.assert_clean()
        self.assertEqual(bridge.pending_deliveries()[0]['case_id'], 'case-fixture')
        self.navigate('exchange')
        self.assertTrue(self.app.dataframe)

    def test_search_facets_entity_view_and_saved_search(self):
        self.navigate('search')
        self.app.text_input(key='suite_search_query').input('fixture signal')
        self.button('Buscar').click().run()
        self.assert_clean()
        self.assertEqual(self.app.session_state['suite_search_total'], 1)
        self.assertTrue(any('1 en total' in item.value
                            for item in self.app.caption))
        # Facet pickers carry counts.
        severity = self.app.multiselect(key='suite_search_severities')
        self.assertTrue(any('(1)' in option for option in severity.options))
        self.app.radio(key='suite_search_view').set_value('entities').run()
        self.assert_clean()
        self.assertTrue(any('example.test' in item.label
                            for item in self.app.expander))
        self.app.radio(key='suite_search_view').set_value('results').run()
        # Save, search something else, then load the saved search back.
        self.app.text_input(key='suite_search_save_name').input('Fixture')
        self.button('Guardar').click().run()
        self.assert_clean()
        saved_file = self.root / 'suite' / 'saved_searches.json'
        self.assertTrue(saved_file.is_file())
        self.app.text_input(key='suite_search_query').input('no-match-xyz')
        self.button('Buscar').click().run()
        self.assertEqual(self.app.session_state['suite_search_total'], 0)
        self.app.selectbox(key='suite_search_saved').set_value('Fixture')
        self.button('Cargar').click().run()
        self.assert_clean()
        self.assertEqual(self.app.session_state['suite_search_total'], 1)
        self.assertEqual(
            self.app.session_state['suite_search_params']['query'],
            'fixture signal')

    def test_start_and_stop_controls_only_call_mocked_manager(self):
        self.button('Preparar e iniciar todas').click().run()
        self.assert_clean()
        self.assertEqual({call.args[0] for call in self.start.call_args_list}, set(APPS))
        self.assertEqual({call.args[0] for call in self.prepare.call_args_list}, set(APPS))
        self.status.side_effect = lambda name: {'app': name, 'port': APPS[name], 'running': True, 'port_busy': True, 'managed': name == 'CaseHunter', 'pid': 12345}
        self.app.run()
        self.assertTrue(self.button('Detener aplicaciones gestionadas').disabled)
        next(field for field in self.app.checkbox if field.label == 'Confirmar detener las gestionadas').check().run()
        self.assert_clean()
        self.assertFalse(self.button('Detener aplicaciones gestionadas').disabled)
        self.button('Detener aplicaciones gestionadas').click().run()
        self.assert_clean()
        self.stop.assert_called_once_with('CaseHunter')

    def test_monitoring_controls_use_explicit_synthetic_mode_and_mocked_worker(self):
        self.navigate('watch')
        next(field for field in self.app.checkbox if field.label == 'Usar únicamente demo sintética sin red').check()
        self.button('Iniciar vigilancia').click().run()
        self.assert_clean()
        self.assertTrue(any(call.args == ('start', 1800, ['cert_eu'], True) for call in self.watcher.call_args_list))
        self.button('Detener vigilancia').click().run()
        self.assert_clean()
        self.assertTrue(any(call.args == ('stop',) for call in self.watcher.call_args_list))

    def test_prepare_backup_uses_real_temporary_sqlite_snapshots_and_excludes_secrets(self):
        for member, path in backup_targets().items():
            self.assertTrue(path.resolve().is_relative_to(self.root.resolve()))
            path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(path)) as database, database:
                database.execute('CREATE TABLE IF NOT EXISTS backup_fixture (marker TEXT)')
                database.execute('INSERT INTO backup_fixture VALUES (?)', ('synthetic-snapshot-' + member,))
        for name in APPS:
            folder = self.root / 'apps' / name
            folder.mkdir(parents=True, exist_ok=True)
            (folder / '.env').write_text('FAKE_API_KEY=excluded-test-only-secret', encoding='utf-8')
            (folder / 'raw.log').write_text('excluded-test-only-raw-log', encoding='utf-8')
        self.navigate('backups')
        with patch('huntersuite.backups.create_backup', wraps=backups.create_backup) as create:
            self.button('Preparar copia de la suite').click().run()
            create.assert_called_once_with()
        self.assert_clean()
        raw = self.app.session_state['suite_backup']
        self.assertIsInstance(raw, bytes)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            self.assertEqual(set(names), set(backup_targets()) | {'manifest.json'})
            self.assertFalse(any('.env' in name or name.endswith('.log') for name in names))
            self.assertNotIn(b'excluded-test-only-secret', b''.join(archive.read(name) for name in names))
            case_bytes = archive.read('CaseHunter/casehunter.db')
            self.assertTrue(case_bytes.startswith(b'SQLite format 3\0'))
            staged = self.root / 'snapshot-check.sqlite3'
            staged.write_bytes(case_bytes)
            with closing(sqlite3.connect(staged)) as database:
                self.assertEqual(database.execute('PRAGMA quick_check').fetchone()[0], 'ok')
                self.assertEqual(database.execute('SELECT marker FROM backup_fixture').fetchone()[0], 'synthetic-snapshot-CaseHunter/casehunter.db')
        self.assertTrue(self.app.get('download_button'))
        self.assertFalse(any(button.label == 'Restaurar datos' for button in self.app.button))
        self.start.assert_not_called()
        self.stop.assert_not_called()


if __name__ == '__main__':
    unittest.main()
