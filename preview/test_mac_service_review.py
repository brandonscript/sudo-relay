from datetime import datetime, timezone
import plistlib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import mac_service_review as service


class ServiceReview(unittest.TestCase):
    def setUp(self):
        self.now = datetime.fromtimestamp(1000, timezone.utc)
        self.plists = {role + '.plist': plistlib.dumps(dict(
            Label=service.LABEL + role, ProgramArguments=[str(service.BASE/'mac-console'), role],
            UserName='root' if role == 'broker' else '_sudorelay')) for role in service.ORDER}
        self.data = dict(uid=501, number=399, expires=5000,
                         pins={k:service.digest(v) for k,v in self.plists.items()})
        self.info = SimpleNamespace(st_mode=0o40750, st_uid=0, st_gid=399)
        for key, mock in {
            'health': patch.object(service, 'check', return_value=dict(
                sockets_connected=True, reloaded=False, execution_requested=False)),
            'profile': patch.object(service, 'signed', return_value=(None,'1970-01-02T00:00:00+00:00')),
            'protected': patch.object(service, 'protected'),
            'collision': patch('os.path.lexists', return_value=False),
            'directory': patch.object(service.Path, 'lstat', return_value=self.info),
            'read': patch.object(service.Path, 'read_bytes', autospec=True,
                                 side_effect=lambda p:self.plists[p.name]),
            'run': patch('subprocess.run', side_effect=AssertionError),
        }.items():
            setattr(self, key, mock.start())
            self.addCleanup(mock.stop)

    def test_report_only(self):
        review = service.review(self.data, self.now)
        self.health.assert_called_once_with(self.data, recover=False)
        self.assertEqual(review['allowed_argv'], ['/usr/bin/id', '-u'])
        self.assertEqual([item['user'] for item in review['proposed_jobs']], ['root','_sudorelay'])
        self.assertFalse(review['authorization_changed'] or review['registration_changed'])
        self.run.assert_not_called()

    def test_no_overwrite(self):
        self.collision.return_value = True
        with self.assertRaises(FileExistsError):
            service.review(self.data, self.now)

    def test_fail_if_profile_too_short_or_policy_expired(self):
        for self.data['expires'] in (1000, 99999):
            with self.assertRaises(ValueError):
                service.review(self.data, self.now)

    def test_refuse_changed_plist_and_role(self):
        self.plists['agent.plist'] = self.plists['broker.plist']
        with self.assertRaisesRegex(ValueError, 'changed'):
            service.review(self.data, self.now)
        self.data['pins']['agent.plist'] = service.digest(self.plists['agent.plist'])
        with self.assertRaisesRegex(ValueError, 'role'):
            service.review(self.data, self.now)

    def test_refuse_open_directory(self):
        self.info.st_mode = 0o40755
        with self.assertRaises(PermissionError):
            service.review(self.data, self.now)
