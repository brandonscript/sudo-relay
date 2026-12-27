from pathlib import Path
import tempfile, unittest
from unittest.mock import patch
import mac_trial_admin as admin


class Trial(unittest.TestCase):
    def test_pins(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            path=root/'test'
            path.write_bytes(b'ok')
            pins={'test':admin.digest(b'ok')}
            self.assertEqual(admin.read_inputs(root,pins),{'test':b'ok'})
            path.write_bytes(b'changed')
            with self.assertRaises(ValueError):admin.read_inputs(root,pins)
            path.unlink()
            path.symlink_to('/dev/null')
            with self.assertRaises(OSError):admin.read_inputs(root,pins)
            with self.assertRaises(ValueError):admin.read_inputs(root,{'../other':'bad'})

    def test_cleanup_wrong_identity(self):
        with patch.object(admin,'run') as call:
            call.return_value.stdout=b'GeneratedUID: unexpected'
            with self.assertRaises(ValueError):admin.cleanup({'user_guid':'expected'},{'Users'})
            self.assertEqual(call.call_count,1)
            self.assertIn('-read',call.call_args.args)

    def test_missing_service_is_quiet_but_other_errors_stop_setup(self):
        import subprocess
        with patch.object(subprocess,'run') as call:
            call.return_value=subprocess.CompletedProcess([],113,stderr=b'Bad request. Could not find service')
            self.assertFalse(admin.service_loaded('broker'))
            self.assertTrue(call.call_args.kwargs['capture_output'])
            call.return_value=subprocess.CompletedProcess([],1,stderr=b'permission denied')
            with self.assertRaises(subprocess.CalledProcessError):admin.service_loaded('agent')
            call.return_value=subprocess.CompletedProcess([],0)
            self.assertTrue(admin.service_loaded('agent'))

    def test_identity_conflict(self):
        with self.assertRaises(ValueError):admin.names_free(0)

    def test_bootout_before_removal(self):
        with patch.object(admin,'run') as call,patch.object(admin,'service_loaded',return_value=True):
            admin.cleanup({}, {'agent','broker'})
            self.assertEqual([c.args[-1] for c in call.call_args_list],
                ['system/'+admin.LABEL+x for x in ('agent','broker')])
