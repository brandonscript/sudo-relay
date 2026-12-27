import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, call

import trial_health as health


class TrialHealth(unittest.TestCase):
    def setUp(self):
        self.data = dict(uid=501, expires=int(time.time()) + 600)
        self.loaded = set()
        for name in ['verify', 'service_loaded', 'connected', 'subprocess.run', 'time.sleep']:
            mock = patch('trial_health.'+name)
            setattr(self, name.split('.')[-1], mock.start())
            self.addCleanup(mock.stop)
        self.service_loaded.side_effect = self.loaded.__contains__
        self.connected.return_value = True

    def test_running_never_reloads_even_if_socket_fails(self):
        self.loaded.update(health.ORDER)
        self.assertFalse(health.check(self.data, True)['reloaded'])
        self.connected.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'listener unavailable'):
            health.check(self.data, True)
        self.run.assert_not_called()

    def test_missing_or_partial_does_not_authenticate(self):
        with self.assertRaisesRegex(RuntimeError, 'unloaded'):
            health.check(self.data)
        for which in health.ORDER:
            self.loaded.add(which)
            with self.assertRaisesRegex(RuntimeError, 'Partial'):
                health.check(self.data, True)
            self.loaded.clear()
        self.run.assert_not_called()

    def test_rechecks_expiry_and_state_after_authentication(self):
        self.verify.side_effect = [None, ValueError('Expired')]
        with self.assertRaisesRegex(ValueError, 'Expired'):
            health.check(self.data, True)
        self.run.assert_called_once_with(['/usr/bin/sudo','-v'], check=True)
        self.verify.side_effect = None
        self.run.side_effect = lambda *a, **kw: self.loaded.add('broker')
        with self.assertRaisesRegex(RuntimeError, 'state changed'):
            health.check(self.data, True)
        self.assertEqual(self.run.call_count, 2)

    def test_only_bootstraps_fixed_plists_once_and_checks_socket_readiness(self):
        def start(args, check):
            if 'bootstrap' in args:
                self.loaded.update(health.ORDER)
        self.run.side_effect = start
        self.connected.side_effect = [False, True, True]
        self.assertEqual(health.check(self.data, True), dict(reloaded=True,
            sockets_connected=True, expires=self.data['expires'], execution_requested=False))
        self.assertEqual(self.run.call_args_list, [
            call(['/usr/bin/sudo','-v'], check=True),
            call(['/usr/bin/sudo','-n','/bin/launchctl','bootstrap','system',
                  str(health.BASE/'broker.plist'), str(health.BASE/'agent.plist')], check=True)])
        self.sleep.assert_called_once()

    def test_manifest_is_data_only_and_rejects_extra_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp)/'trial.py'
            marker = Path(tmp)/'unexpected'
            pins = dict.fromkeys([*health.APP_MODES, *health.MODES, 'mac_mcp.py', 'policy.json',
                                  'adapter.json', 'enrollment.json', 'agent.plist', 'broker.plist'], 'old')
            def write():
                f.write_text(f'open({str(marker)!r}, "w")\nrefresh({dict(pins=pins,new={"mac-console":"new"})!r}, source)')
            write()
            self.assertEqual(health.manifest(f)['pins']['mac-console'],'new')
            pins['../foreign'] = 'other'
            write()
            with self.assertRaises(ValueError):
                health.manifest(f)
            self.assertFalse(marker.exists())
