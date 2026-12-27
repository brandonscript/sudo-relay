import json
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch

import mac_registration as reg


class Registration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        for name in ('BASE', 'STATE', 'DAEMONS'):
            directory = base / name
            directory.mkdir()
            self.start(patch.object(reg, name, directory))
        self.start(patch.object(reg, 'protected'))
        self.start(patch.object(reg.os, 'getuid', return_value=0))
        self.start(patch.object(reg.os, 'geteuid', return_value=0))
        self.data = dict(machine='example', pins={})
        for root in (reg.BASE, reg.STATE):
            path = root / '.trial'
            path.write_text('example')
            path.chmod(0o600)
        self.audit = reg.STATE / 'audit'
        self.audit.write_bytes(b'preserve')
        (reg.BASE/'enrollment.json').write_text(json.dumps(dict(command_policy='id-only',
            signing_key_id='human', machine_id='example')))
        for role in reg.ORDER:
            path = reg.BASE / (role+'.plist')
            path.write_bytes(plistlib.dumps(dict(Label=reg.LABEL+role,
                ProgramArguments=[str(reg.BASE/'mac-console'),role],
                UserName='root' if role=='broker' else '_sudorelay')))
            self.data['pins'][path.name] = reg.digest(path.read_bytes())

    def start(self, mock):
        mock.start()
        self.addCleanup(mock.stop)

    def assert_state(self, registered):
        self.assertEqual(self.audit.read_bytes(), b'preserve')
        for folder in (reg.BASE,reg.STATE):
            self.assertEqual((folder/'.trial').exists(), not registered)
            self.assertEqual((folder/'.registered').exists(), registered)
        self.assertEqual(len(list(reg.DAEMONS.iterdir())), 2 if registered else 0)

    def test_loaded_job_blocks_transition(self):
        with patch.object(reg,'service_loaded',return_value=True), self.assertRaisesRegex(RuntimeError,'Drain'):
            reg.transition(self.data)
        self.assert_state(False)

    def test_ordinary_account_cannot_register(self):
        with patch.object(reg.os,'getuid',return_value=501), self.assertRaises(PermissionError):
            reg.transition(self.data)
        self.assert_state(False)

    def test_marker_mismatch_blocks_changes(self):
        (reg.STATE/'.trial').write_text('other')
        with self.assertRaisesRegex(ValueError, 'markers'):
            reg._change_files(self.data)
        self.assert_state(False)

    def test_round_trip(self):
        reg._change_files(self.data)
        self.assert_state(True)
        reg._change_files(self.data, revert=True)
        self.assert_state(False)

    def test_second_registration_failure(self):
        write = reg.write_exclusive
        def fail(path, content):
            if path.name.endswith('agent.plist'):
                raise OSError('full disk')
            write(path, content)
        with patch.object(reg, 'write_exclusive', fail), self.assertRaises(OSError):
            reg._change_files(self.data)
        self.assert_state(False)

    def test_foreign_registration(self):
        path = next(iter(reg.registration_files(self.data)))
        path.symlink_to('missing')
        with self.assertRaises(FileExistsError):
            reg._change_files(self.data)
        self.assertTrue(path.is_symlink())
        self.assertTrue((reg.STATE/'.trial').exists())

    def test_changed_registration_preserved(self):
        reg._change_files(self.data)
        path = next(iter(reg.DAEMONS.iterdir()))
        path.write_bytes(b'unexpected')
        with self.assertRaises(ValueError):
            reg._change_files(self.data,revert=True)
        self.assertEqual(path.read_bytes(),b'unexpected')
        self.assert_state(True)

    def test_wrong_policy_and_pin(self):
        self.data['pins']['broker.plist'] = 'invalid'
        with self.assertRaisesRegex(ValueError,'changed'):
            reg._change_files(self.data)
        (reg.BASE/'enrollment.json').write_text('{"command_policy":"other"}')
        with self.assertRaisesRegex(ValueError,'ID-only'):
            reg._change_files(self.data)
        self.assert_state(False)
