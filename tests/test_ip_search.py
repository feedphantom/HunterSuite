"""Global IP search offers a local handoff without querying external providers."""
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from streamlit.testing.v1 import AppTest

from huntersuite.config import APPS


class IPSearchTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(os.environ, {
            'HUNTER_SUITE_DIR': str(root / 'suite'),
            'HUNTER_SUITE_APPS_ROOT': str(root / 'apps'),
            'ABUSEIPDB_API_KEY': '',
        }))
        self.search = self.stack.enter_context(patch('hunter_bridge.search_index', return_value=[]))
        self.index_stats = self.stack.enter_context(patch('hunter_bridge.index_stats', return_value=[]))
        self.start = self.stack.enter_context(patch('huntersuite.manager.start'))
        self.health = self.stack.enter_context(patch('huntersuite.manager.health'))
        self.status = self.stack.enter_context(patch('huntersuite.manager.status'))
        self.watcher = self.stack.enter_context(patch('huntersuite.manager.watcher'))
        self.network = self.stack.enter_context(patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('Tests must stay offline')))
        self.app = None

    def open_search(self, language='es'):
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'app.py'), default_timeout=30)
        self.app.session_state['hub_view'] = 'search'
        self.app.session_state['ui_language'] = language
        self.app.run()
        self.assert_clean()
        return self.app

    def assert_clean(self):
        self.assertFalse(self.app.exception, [item.message for item in self.app.exception])
        self.assertFalse(self.app.error, [item.value for item in self.app.error])

    def submit(self, query, *, apps=None):
        self.app.text_input(key='suite_search_query').input(query)
        if apps is not None:
            self.app.multiselect(key='suite_search_apps').set_value(apps)
        next(button for button in self.app.button if button.label in {'Buscar', 'Search'}).click().run()
        self.assert_clean()

    def reputation_links(self):
        return [item for item in self.app.get('link_button') if 'section=ip-reputation' in item.proto.url]

    def assert_no_external_action(self):
        self.network.assert_not_called()
        self.start.assert_not_called()
        self.health.assert_not_called()
        self.status.assert_not_called()
        self.watcher.assert_not_called()

    def test_empty_ip_search_has_a_canonical_ipv6_handoff_without_network(self):
        self.open_search()
        self.assertEqual(self.reputation_links(), [])
        expanded = '2606:4700:4700:0:0:0:0:1111'
        self.submit(' ' + expanded + ' ')
        self.assertEqual(self.app.session_state['search_results'], [])
        self.assertEqual(self.app.session_state['suite_search_context'], {'query': expanded, 'apps': list(APPS)})
        self.assertTrue(any('No hay coincidencias' in item.value for item in self.app.markdown))
        links = self.reputation_links()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].proto.label, 'Consultar reputación de esta IP en InfoHunter ↗')
        parts = urlsplit(links[0].proto.url)
        self.assertEqual((parts.scheme, parts.netloc, parts.path), ('http', '127.0.0.1:8504', '/'))
        self.assertEqual(parse_qs(parts.query), {'section': ['ip-reputation'], 'ip': ['2606:4700:4700::1111'], 'lang': ['es']})
        self.assertIn('%3A', parts.query)
        self.search.assert_called_once()
        self.assert_no_external_action()

    def test_no_selected_applications_is_explained_without_running_a_search(self):
        self.open_search()
        self.submit('1.1.1.1', apps=[])
        self.assertEqual(self.app.session_state['suite_search_context'], {'query': '1.1.1.1', 'apps': []})
        self.assertEqual(self.app.session_state['search_results'], [])
        self.assertTrue(any('Selecciona' in item.value for item in self.app.warning))
        self.search.assert_not_called()
        self.assert_no_external_action()

    def test_private_ip_urls_hosts_and_commands_never_receive_an_ip_handoff(self):
        self.open_search()
        for value in ['10.0.0.1', '127.0.0.1', '203.0.113.1', '::1', 'ff02::1', 'fe80::1%12', 'https://1.1.1.1/payload', 'example.com', 'cmd /c echo 1.1.1.1']:
            with self.subTest(value=value):
                self.submit(value)
                self.assertEqual(self.reputation_links(), [])
        self.assert_no_external_action()

    def test_editing_form_does_not_change_the_last_search_or_its_handoff(self):
        self.open_search()
        self.submit('1.1.1.1')
        previous = self.reputation_links()[0].proto.url
        self.app.text_input(key='suite_search_query').input('8.8.8.8').run()
        self.assert_clean()
        self.assertEqual(self.app.session_state['suite_search_context']['query'], '1.1.1.1')
        self.assertEqual(self.reputation_links()[0].proto.url, previous)
        self.search.assert_called_once()
        self.submit('8.8.8.8')
        self.assertEqual(parse_qs(urlsplit(self.reputation_links()[0].proto.url).query)['ip'], ['8.8.8.8'])
        self.assertEqual(self.search.call_count, 2)
        self.assert_no_external_action()

    def test_english_search_passes_the_selected_language_to_infohunter(self):
        self.open_search('en')
        self.submit('1.1.1.1')
        self.assertTrue(any('No saved matches' in item.value for item in self.app.markdown))
        link = self.reputation_links()[0]
        self.assertEqual(link.proto.label, 'Check this IP in InfoHunter ↗')
        self.assertEqual(parse_qs(urlsplit(link.proto.url).query)['lang'], ['en'])
        self.assert_no_external_action()


if __name__ == '__main__':
    unittest.main()
