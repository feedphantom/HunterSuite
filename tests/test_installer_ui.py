"""Installer actions stay explicit and finish before a managed app is started."""
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from huntersuite.config import APPS


class InstallerInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(os.environ, {
            'HUNTER_SUITE_DIR': str(self.root / 'suite'),
            'HUNTER_SUITE_APPS_ROOT': str(self.root / 'apps'),
        }))
        self.states = {
            name: {'state': 'ready', 'downloaded': True, 'ready': True,
                   'path': str(self.root / 'apps' / name),
                   'repository': f'https://github.com/feedphantom/{name}.git'}
            for name in APPS
        }
        self.events = []
        self.installation = self.stack.enter_context(patch('huntersuite.installer.installation_status', side_effect=lambda name: dict(self.states[name])))
        self.prepare = self.stack.enter_context(patch('huntersuite.installer.prepare', side_effect=self.prepare_application))
        self.health = self.stack.enter_context(patch('huntersuite.manager.health', return_value=False))
        self.port_busy = self.stack.enter_context(patch('huntersuite.manager.port_busy', return_value=False))
        self.status = self.stack.enter_context(patch('huntersuite.manager.status', side_effect=lambda name: {'running': False, 'port_busy': False, 'managed': False}))
        self.start = self.stack.enter_context(patch('huntersuite.manager.start', side_effect=lambda name: self.events.append(('start', name))))
        self.stop = self.stack.enter_context(patch('huntersuite.manager.stop'))
        self.network = self.stack.enter_context(patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('UI tests must stay offline')))

    def prepare_application(self, name, *, progress=None):
        self.events.append(('prepare', name))
        if progress:
            progress('Etapa sintética completada', 'Synthetic stage complete')
        self.states[name].update(state='ready', downloaded=True, ready=True)
        return dict(self.states[name])

    def open(self, language='es'):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'app.py'), default_timeout=30)
        app.session_state['ui_language'] = language
        app.run()
        self.assertFalse(app.exception)
        return app

    def assert_clean(self, app):
        self.assertFalse(app.exception, [item.message for item in app.exception])
        self.assertFalse(app.error, [item.value for item in app.error])

    def test_missing_apps_are_described_without_starting_installation_on_entry(self):
        self.states['InfoHunter'].update(state='missing', downloaded=False, ready=False)
        app = self.open()
        self.assert_clean(app)
        self.assertEqual(app.button(key='start_InfoHunter').label, 'Descargar e iniciar')
        self.assertTrue(any(item.value == 'Sin descargar' for item in app.caption))
        self.assertIn('https://github.com/feedphantom/InfoHunter', [item.proto.url for item in app.get('link_button')])
        self.prepare.assert_not_called()
        self.start.assert_not_called()
        self.network.assert_not_called()

    def test_individual_start_prepares_missing_existing_and_unprepared_apps_first(self):
        for state, label in [('missing', 'Descargar e iniciar'), ('needs_environment', 'Preparar e iniciar'), ('ready', 'Iniciar')]:
            with self.subTest(state=state):
                self.states['InfoHunter'].update(state=state, downloaded=state != 'missing', ready=state == 'ready')
                self.events.clear()
                app = self.open()
                self.assertEqual(app.button(key='start_InfoHunter').label, label)
                app.button(key='start_InfoHunter').click().run()
                self.assert_clean(app)
                self.assertEqual(self.events, [('prepare', 'InfoHunter'), ('start', 'InfoHunter')])

    def test_failed_preparation_shows_error_and_never_starts_app(self):
        self.states['InfoHunter'].update(state='missing', downloaded=False, ready=False)
        self.prepare.side_effect = ValueError('GitHub repository unavailable: InfoHunter')
        app = self.open()
        app.button(key='start_InfoHunter').click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any('GitHub repository unavailable' in item.value for item in app.markdown))
        self.start.assert_not_called()

    def test_prepare_all_does_not_start_applications(self):
        app = self.open()
        app.button(key='prepare_all_apps').click().run()
        self.assert_clean(app)
        self.assertEqual(self.events, [('prepare', name) for name in APPS])
        self.start.assert_not_called()

    def test_prepare_all_preserves_running_or_busy_applications(self):
        self.health.side_effect = lambda name: name == 'InfoHunter'
        self.port_busy.side_effect = lambda port: port == APPS['CaseHunter']
        app = self.open()
        app.button(key='prepare_all_apps').click().run()
        self.assert_clean(app)
        self.assertEqual({name for action, name in self.events}, set(APPS) - {'InfoHunter', 'CaseHunter'})
        self.start.assert_not_called()

    def test_busy_port_and_conflicting_folder_disable_individual_start(self):
        self.status.side_effect = lambda name: {'running': False, 'port_busy': name == 'InfoHunter', 'managed': False}
        self.states['CaseHunter'].update(state='conflict', downloaded=False, ready=False)
        app = self.open()
        self.assertTrue(app.button(key='start_InfoHunter').disabled)
        self.assertTrue(app.button(key='start_CaseHunter').disabled)
        self.assertTrue(any('no contiene una aplicación válida' in item.value for item in app.warning))
        self.prepare.assert_not_called()

    def test_missing_app_controls_are_translated(self):
        self.states['InfoHunter'].update(state='missing', downloaded=False, ready=False)
        app = self.open('en')
        self.assertEqual(app.button(key='start_InfoHunter').label, 'Download and start')
        self.assertEqual(app.button(key='prepare_all_apps').label, 'Prepare all applications')
        self.assertTrue(any(item.value == 'Not downloaded' for item in app.caption))


if __name__ == '__main__':
    unittest.main()
