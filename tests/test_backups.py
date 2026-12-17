"""Backup/restore regression checks against disposable application databases.

No real application, worker, user database, credential or restore target is used.
"""
from contextlib import ExitStack, closing
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

from huntersuite import backups
from huntersuite.config import APPS, app_root, backup_targets, data_root


PDF_ORIGINAL = b'%PDF-1.4\n% Synthetic backup fixture only\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'
PDF_CHANGED = b'%PDF-1.4\n% Changed synthetic fixture\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n'


def archive_with_members(members):
    manifest = {'schema': 'hunter.backup/v1', 'created_at': '2026-01-15T10:00:00+00:00', 'files': [
        {'path': name, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} for name, raw in members.items()
    ]}
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in members.items():
            archive.writestr(name, raw)
        archive.writestr('manifest.json', json.dumps(manifest))
    return output.getvalue()


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        settings = {'HUNTER_SUITE_APPS_ROOT': str(self.root / 'apps'), 'HUNTER_SUITE_DIR': str(self.root / 'suite')}
        settings.update({name.upper() + '_DATA_DIR': str(self.root / 'apps' / name / 'data') for name in APPS})
        self.stack.enter_context(patch.dict(os.environ, settings))
        self.targets = backup_targets()
        for member, path in self.targets.items():
            self.assertTrue(path.resolve().is_relative_to(self.root.resolve()))
            path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(path)) as database, database:
                database.execute('CREATE TABLE fixture (value TEXT NOT NULL)')
                database.execute('INSERT INTO fixture VALUES (?)', ('snapshot-original:' + member,))
        self.report = app_root('InfoHunter') / 'reports' / 'synthetic report.pdf'
        self.report.parent.mkdir(parents=True, exist_ok=True)
        self.report.write_bytes(PDF_ORIGINAL)

    def values(self, path):
        with closing(sqlite3.connect(path)) as database:
            self.assertEqual(database.execute('PRAGMA quick_check').fetchone()[0], 'ok')
            return [row[0] for row in database.execute('SELECT value FROM fixture ORDER BY rowid')]

    def change_all_targets(self):
        for member, path in self.targets.items():
            with closing(sqlite3.connect(path)) as database, database:
                database.execute('UPDATE fixture SET value=?', ('before-restore:' + member,))
        self.report.write_bytes(PDF_CHANGED)

    def assert_all_changed_targets_survive(self):
        for member, path in self.targets.items():
            self.assertEqual(self.values(path), ['before-restore:' + member])
        self.assertEqual(self.report.read_bytes(), PDF_CHANGED)

    def test_snapshot_includes_committed_wal_and_pdf_but_excludes_runtime_and_secrets(self):
        case = self.targets['CaseHunter/casehunter.db']
        writer = self.stack.enter_context(closing(sqlite3.connect(case)))
        self.assertEqual(writer.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('INSERT INTO fixture VALUES (?)', ('committed-in-wal',))
        writer.commit()
        self.assertTrue(Path(str(case) + '-wal').exists())
        excluded = [app_root('InfoHunter') / '.env', data_root('WatchHunter') / 'scheduler.sqlite3', data_root('WatchHunter') / 'raw-events.log', self.root / 'suite' / 'processes.json']
        for path in excluded:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('EXCLUDED_SYNTHETIC_SECRET_OR_RUNTIME', encoding='utf-8')
        raw = backups.create_backup()
        manifest = backups.inspect_backup(raw)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            self.assertEqual(set(names), set(self.targets) | {'InfoHunter/reports/synthetic report.pdf', 'manifest.json'})
            self.assertEqual(archive.read('InfoHunter/reports/synthetic report.pdf'), PDF_ORIGINAL)
            self.assertNotIn(b'EXCLUDED_SYNTHETIC_SECRET_OR_RUNTIME', b''.join(archive.read(name) for name in names))
            snapshot = self.root / 'wal-snapshot.sqlite3'
            snapshot.write_bytes(archive.read('CaseHunter/casehunter.db'))
        self.assertEqual(self.values(snapshot), ['snapshot-original:CaseHunter/casehunter.db', 'committed-in-wal'])
        self.assertEqual(len(manifest['files']), 5)
        self.assertTrue(Path(str(case) + '-wal').exists(), 'Reading a snapshot must preserve the live WAL')

    def test_digest_tampering_is_rejected_before_restore_changes_any_database(self):
        raw = backups.create_backup()
        modified = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw)) as original, zipfile.ZipFile(modified, 'w') as archive:
            for name in original.namelist():
                content = original.read(name)
                if name == 'CaseHunter/casehunter.db':
                    content += b'TAMPERED'
                archive.writestr(name, content)
        with self.assertRaises(ValueError):
            backups.inspect_backup(modified.getvalue())
        with patch.object(backups, 'assert_stopped') as guard:
            with self.assertRaises(ValueError):
                backups.restore_backup(modified.getvalue(), confirm=True)
            guard.assert_not_called()
        self.assertEqual(self.values(self.targets['CaseHunter/casehunter.db']), ['snapshot-original:CaseHunter/casehunter.db'])

    def test_archive_path_traversal_and_escaping_pdf_names_are_rejected(self):
        members = ['../outside.pdf', 'InfoHunter/reports/../outside.pdf', 'InfoHunter/reports/..\\outside.pdf', 'InfoHunter/reports/C:outside.pdf', '/InfoHunter/reports/absolute.pdf', 'InfoHunter/reports/.hidden.pdf', 'InfoHunter/reports/extension.exe', 'InfoHunter/reports/nested/outside.pdf']
        for member in members:
            with self.subTest(member=member):
                raw = archive_with_members({member: PDF_ORIGINAL})
                with self.assertRaises(ValueError):
                    backups.inspect_backup(raw)
                with patch.object(backups, 'assert_stopped') as guard:
                    with self.assertRaises(ValueError):
                        backups.restore_backup(raw, confirm=True)
                    guard.assert_not_called()
        self.assertFalse((self.root / 'outside.pdf').exists())
        self.assertFalse((app_root('InfoHunter') / 'outside.pdf').exists())

    def test_incomplete_pdf_and_manifest_mismatch_are_not_accepted(self):
        with self.assertRaises(ValueError):
            backups.inspect_backup(archive_with_members({'InfoHunter/reports/incomplete.pdf': b'%PDF-1.4\nnot finished'}))
        raw = backups.create_backup()
        bad = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw)) as original, zipfile.ZipFile(bad, 'w') as archive:
            for name in original.namelist():
                if name != 'InfoHunter/reports/synthetic report.pdf':
                    archive.writestr(name, original.read(name))
        with self.assertRaises(ValueError):
            backups.inspect_backup(bad.getvalue())

    def test_restore_roundtrip_uses_sqlite_api_and_preserves_a_live_wal_connection(self):
        raw = backups.create_backup()
        self.change_all_targets()
        case = self.targets['CaseHunter/casehunter.db']
        writer = self.stack.enter_context(closing(sqlite3.connect(case)))
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('UPDATE fixture SET value=?', ('before-restore:CaseHunter/casehunter.db',))
        writer.commit()
        inode = case.stat().st_ino
        unlinked = []
        original_unlink = Path.unlink

        def guarded_unlink(path, *args, **kwargs):
            self.assertFalse(str(path).endswith(('-wal', '-shm', '-journal')), 'Restore must never unlink live SQLite journals')
            unlinked.append(path)
            return original_unlink(path, *args, **kwargs)

        with patch.object(backups, 'assert_stopped') as guard, patch.object(Path, 'unlink', autospec=True, side_effect=guarded_unlink):
            result = backups.restore_backup(raw, confirm=True)
        self.assertTrue(guard.called)
        self.assertEqual(set(result['restored']), set(self.targets) | {'InfoHunter/reports/synthetic report.pdf'})
        self.assertEqual(case.stat().st_ino, inode)
        self.assertEqual(writer.execute('SELECT value FROM fixture').fetchone()[0], 'snapshot-original:CaseHunter/casehunter.db')
        for member, path in self.targets.items():
            self.assertEqual(self.values(path), ['snapshot-original:' + member])
        self.assertEqual(self.report.read_bytes(), PDF_ORIGINAL)
        self.assertTrue(unlinked, 'Staging and rollback files should be cleaned after a successful restore')

    def test_second_partial_install_failure_rolls_back_every_changed_target(self):
        raw = backups.create_backup()
        self.change_all_targets()
        install = backups._install
        calls = []

        def fail_second_install(source, destination):
            calls.append(destination)
            install(source, destination)
            if len(calls) == 2:
                raise OSError('Synthetic failure after second database was written')

        with patch.object(backups, 'assert_stopped'), patch.object(backups, '_install', side_effect=fail_second_install):
            with self.assertRaisesRegex(OSError, 'Synthetic failure'):
                backups.restore_backup(raw, confirm=True)
        self.assertGreaterEqual(len(calls), 4, 'Both partially installed databases must be rolled back')
        self.assert_all_changed_targets_survive()
        self.assertEqual(list(self.root.rglob('hunter-restore-*')), [])
        self.assertEqual(list(self.root.rglob('hunter-rollback-*')), [])

    def test_restore_requires_confirmation_before_guard_or_write(self):
        raw = backups.create_backup()
        self.change_all_targets()
        with patch.object(backups, 'assert_stopped') as guard:
            with self.assertRaises(ValueError):
                backups.restore_backup(raw, confirm=False)
            guard.assert_not_called()
        self.assert_all_changed_targets_survive()

    def test_restore_blocks_open_app_or_identified_background_writer(self):
        raw = backups.create_backup()
        self.change_all_targets()
        with patch.object(backups.manager, 'port_busy', side_effect=lambda port: port == APPS['CaseHunter']), patch.object(backups.manager, 'active_writers', return_value=[], create=True):
            with self.assertRaises(ValueError):
                backups.restore_backup(raw, confirm=True)
        with patch.object(backups.manager, 'port_busy', return_value=False), patch.object(backups.manager, 'active_writers', return_value=[{'pid': 4242, 'app': 'WatchHunter'}], create=True):
            with self.assertRaises(ValueError):
                backups.restore_backup(raw, confirm=True)
        self.assert_all_changed_targets_survive()

    def test_reverse_has_no_backup_member_but_its_port_blocks_restore(self):
        # Stateless tool: no ReverseHunter/... member, and the manifest scope
        # says its findings ride only in the exchange database, samples excluded.
        self.assertFalse(any(name.startswith('ReverseHunter/') for name in backup_targets()))
        raw = backups.create_backup()
        manifest = backups.inspect_backup(raw)
        self.assertIn('ReverseHunter has no database of its own', manifest['scope'])
        self.assertIn('analysed samples', manifest['scope'])
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertFalse(any(name.startswith('ReverseHunter/') for name in archive.namelist()))
        self.change_all_targets()
        with patch.object(backups.manager, 'port_busy', side_effect=lambda port: port == APPS['ReverseHunter']), patch.object(backups.manager, 'active_writers', return_value=[], create=True):
            with self.assertRaisesRegex(ValueError, 'ReverseHunter'):
                backups.restore_backup(raw, confirm=True)
        self.assert_all_changed_targets_survive()

    def test_restore_blocks_fresh_active_collector_lease_without_launching_worker(self):
        raw = backups.create_backup()
        self.change_all_targets()
        runtime = data_root('WatchHunter') / 'scheduler.sqlite3'
        with closing(sqlite3.connect(runtime)) as database, database:
            database.execute('CREATE TABLE scheduler (id INTEGER PRIMARY KEY, payload TEXT, heartbeat REAL)')
            database.execute('INSERT INTO scheduler VALUES (1, ?, ?)', (json.dumps({'state': 'running'}), time.time()))
        with patch.object(backups.manager, 'port_busy', return_value=False), patch.object(backups.manager, 'active_writers', return_value=[], create=True):
            with self.assertRaises(ValueError):
                backups.restore_backup(raw, confirm=True)
            with closing(sqlite3.connect(runtime)) as database, database:
                database.execute('UPDATE scheduler SET payload=?,heartbeat=? WHERE id=1', (json.dumps({'state': 'stopped'}), time.time()))
            backups.assert_stopped()
        self.assert_all_changed_targets_survive()

    def test_sqlite_failure_during_rollback_preserves_recovery_copies(self):
        raw=backups.create_backup()
        self.change_all_targets()
        install=backups._install
        calls=[]
        def fail_restore_and_one_rollback(source,destination):
            calls.append(destination)
            if len(calls)==2: raise OSError('Synthetic install failure')
            if len(calls)==3: raise sqlite3.OperationalError('Synthetic rollback write failure')
            return install(source,destination)
        with patch.object(backups,'assert_stopped'),patch.object(backups,'_install',side_effect=fail_restore_and_one_rollback):
            with self.assertRaisesRegex(RuntimeError,'hunter-rollback'):
                backups.restore_backup(raw,confirm=True)
        self.assertGreaterEqual(len(calls),4,'A failed rollback must not stop restoring other targets')
        recovered=list(self.root.rglob('hunter-rollback-*'))
        self.assertTrue(recovered,'Keep recovery copies when any rollback fails')
        self.assertTrue(all(path.stat().st_size>0 for path in recovered))

    def test_many_reports_create_a_backup_that_its_own_inspector_accepts(self):
        for number in range(400):
            name='synthetic-'+str(number)+'-'+'a'*120+'.pdf'
            (self.report.parent/name).write_bytes(PDF_ORIGINAL)
        raw=backups.create_backup()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertGreater(archive.getinfo('manifest.json').file_size,65536)
        self.assertEqual(len(backups.inspect_backup(raw)['files']),405)

    def test_manifest_date_is_validated_before_any_restore_write(self):
        raw=backups.create_backup()
        modified=io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw)) as source,zipfile.ZipFile(modified,'w') as archive:
            for name in source.namelist():
                content=source.read(name)
                if name=='manifest.json':
                    metadata=json.loads(content); metadata.pop('created_at'); content=json.dumps(metadata).encode()
                archive.writestr(name,content)
        with patch.object(backups,'assert_stopped') as guard:
            with self.assertRaises(ValueError): backups.restore_backup(modified.getvalue(),confirm=True)
            guard.assert_not_called()


if __name__ == '__main__':
    unittest.main()
