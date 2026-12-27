import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import mac_signing_review as check


class SigningReview(unittest.TestCase):
    def test_group_and_debug_entitlements(self):
        team, bundle = 'ABC1234567', 'example.reviewer'
        info = {'CFBundleIdentifier': bundle}
        group = team+'.'+bundle
        claims = {'com.apple.application-identifier': group,
                  'com.apple.developer.team-identifier': team, 'keychain-access-groups': [group]}
        self.assertEqual(check.identity(info, claims), (team, bundle))
        for changes in [{'com.apple.security.get-task-allow': True},
                        {'keychain-access-groups': [group, 'other']},
                        {'com.apple.application-identifier': group+'x'}]:
            with self.assertRaises(ValueError):
                check.identity(info, {**claims, **changes})

    def test_expiry_boundary(self):
        now = datetime.now(timezone.utc)
        profile = dict(TeamIdentifier=['TEAM'], ExpirationDate=now.replace(tzinfo=None))
        with self.assertRaises(ValueError):
            check.expiry(profile, 'TEAM', now)
        with self.assertRaises(ValueError):
            check.expiry(profile, 'OTHER', now-timedelta(seconds=1))
        self.assertEqual(check.expiry(profile, 'TEAM', now-timedelta(seconds=1)), now.isoformat())

    @patch.object(check, 'protected')
    @patch.object(check, 'info', return_value={'CFBundleIdentifier':'example.reviewer'})
    @patch.object(check, 'signed')
    def test_mismatched_reviewers(self, signed, info, protected):
        valid = (('ABC1234567','example.reviewer'), 'date')
        other = (('ZZZ1234567','example.reviewer'), 'date')
        targets = [str(uuid4()), str(uuid4())]
        for values in ([valid,other], [valid,valid,other]):
            signed.side_effect = values
            with self.assertRaises(ValueError):
                check.review(Path('candidate'), targets, True)
        signed.side_effect = [valid,valid]
        self.assertFalse(check.review(Path('candidate'), targets)['candidate_signature_checked'])
        signed.side_effect = [valid,valid]
        info.return_value = {'CFBundleIdentifier':'other.reviewer'}
        with self.assertRaises(ValueError):
            check.review(Path('candidate'), targets)
