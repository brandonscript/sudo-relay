import contextlib
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import mac_trial_refresh as trial


class Refresh(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root/'trial'
        self.base.mkdir()
        self.db = self.root/'state.sqlite3'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.executescript("CREATE TABLE requests(id TEXT, state TEXT); INSERT INTO requests VALUES ('c330df1a-cbea-46df-b60a-d08d2e4af558','complete');"
                             "CREATE TABLE audit(seq INTEGER PRIMARY KEY); INSERT INTO audit VALUES (7);")
        self.before = self.db.read_bytes()
        self.installed = {}
        self.candidate = {}
        for name in trial.MODES:
            (self.base/name).write_bytes(name.encode())
            self.installed[name] = trial.digest(name.encode())
            self.candidate[name] = ('new '+name).encode()
        self.loaded = set(trial.ORDER)
        self.operations = []
        def stop(which):
            self.operations.append('stop '+which)
            self.loaded.discard(which)
        def start(which, ipc):
            self.operations.append('start '+which)
            self.loaded.add(which)
        for name, value in [('BASE', self.base), ('service_loaded',self.loaded.__contains__),
                            ('stop_service',stop), ('start_service',start)]:
            p = patch.object(trial,name,value)
            p.start()
            self.addCleanup(p.stop)

    def update(self):
        return trial.swap(self.installed, self.candidate, self.db, self.root, time.time()+600)

    def test_policy_upgrade_only_swaps_broker_and_renewal_pin(self):
        from mac_policy_upgrade import repin
        helper = b"plan={'machine':'m','destination_only':True,'pins':{'mac-console':'old'}}\n"
        with self.assertRaises(ValueError):
            repin(helper,'m','bad','new')
        changed=repin(helper,'m','old','new')
        self.assertIn(b"'new'",changed)
        (self.base/'renew.py').write_bytes(helper)
        pins={'renew.py':trial.digest(helper),'mac-console':self.installed['mac-console']}
        data={'renew.py':changed,'mac-console':b'updated'}
        def update():
            return trial.swap(pins,data,self.db,self.root,time.time()+600,policy_upgrade=True)
        with patch.object(trial,'start_service',side_effect=[RuntimeError('failed start'),None,None]):
            with self.assertRaises(RuntimeError):
                update()
        self.assertEqual((self.base/'renew.py').read_bytes(),helper)
        self.assertEqual((self.base/'mac-console').read_bytes(),b'mac-console')
        self.loaded.update(trial.ORDER)
        self.assertEqual(update(),(1,7))
        self.assertEqual((self.base/'renew.py').read_bytes(),changed)
        self.assertEqual((self.base/'mac-console').read_bytes(),b'updated')
        self.assertEqual((self.base/'mcp-server').read_bytes(),b'mcp-server')
        self.assertEqual(self.db.read_bytes(),self.before)

    def test_preserves_audit_and_reverses(self):
        self.assertEqual(self.update(), (1,7))
        self.assertEqual(self.operations,['stop agent','stop broker','start broker','start agent'])
        trial.swap({k:trial.digest(v) for k,v in self.candidate.items()},
                   {k:k.encode() for k in trial.MODES},self.db,self.root,time.time()+600)
        self.assert_original()
        self.assertEqual(set(self.root.iterdir()), {self.base,self.db})

    def assert_original(self):
        self.assertEqual(self.db.read_bytes(),self.before)
        self.assertEqual(self.loaded,set(trial.ORDER))
        for name in trial.MODES:
            self.assertEqual((self.base/name).read_bytes(),name.encode())

    def test_unfinished_requests_block_before_stop(self):
        for state in ['pending','running','consumed','uncertain','unknown',None]:
            with contextlib.closing(sqlite3.connect(self.db)) as db:
                db.execute('UPDATE requests SET state=?',(state,))
                db.commit()
            with self.assertRaisesRegex(RuntimeError, 'execution_status for c330df1a'):
                self.update()
            self.assertFalse(self.operations)

    def test_stops_on_audit_drift(self):
        with patch.object(trial,'check_idle',side_effect=[(1,7),(2,8)]),self.assertRaises(RuntimeError):
            self.update()
        self.assert_original()

    def test_rollback_after_failed_start(self):
        start = trial.start_service
        def fail(which, ipc):
            if which=='agent' and (self.base/'mac-console').read_bytes()==self.candidate['mac-console']:
                raise RuntimeError('fixture failure')
            start(which,ipc)
        with patch.object(trial,'start_service',fail),self.assertRaises(RuntimeError):
            self.update()
        self.assert_original()

    def test_wrong_digest_restores_partial_swap(self):
        self.installed['remote_session.py'] = 'wrong'
        with self.assertRaises(ValueError):
            self.update()
        self.assert_original()

    def test_extra_payload_rejected(self):
        self.candidate['policy.json'] = b'{}'
        with self.assertRaises(ValueError):
            self.update()
        self.assertFalse(self.operations)
        self.assert_original()

    def add_reviewer(self):
        for name in trial.APP_MODES:
            path = self.base/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            self.installed[name] = trial.digest(name.encode())
            self.candidate[name] = (name if name==trial.PROFILE else 'new '+name).encode()

    def test_app_and_services_reverse_together(self):
        self.add_reviewer()
        with patch.object(trial,'run') as verify:
            self.update()
            self.assertEqual(verify.call_count,2)
            for name,mode in trial.APP_MODES.items():
                self.assertEqual((self.base/name).read_bytes(),self.candidate[name])
                self.assertEqual((self.base/name).stat().st_mode & 0o777,mode)
            trial.swap({k:trial.digest(v) for k,v in self.candidate.items()},
                       {k:k.encode() for k in self.installed},self.db,self.root,time.time()+600)
        self.assert_original()
        trial.read_inputs(self.base,self.installed)
        self.assertEqual(set(self.root.iterdir()), {self.base,self.db})

    def test_app_refused_before_stop(self):
        self.add_reviewer()
        with patch.object(trial,'run',side_effect=RuntimeError('invalid signature')), self.assertRaises(RuntimeError):
            self.update()
        self.candidate[trial.PROFILE]=b'changed'
        with self.assertRaisesRegex(ValueError,'profile'):
            self.update()
        del self.candidate[trial.PROFILE]
        with self.assertRaises(ValueError):
            self.update()
        self.assertFalse(self.operations)
        self.assert_original()

    def test_verification_failure_after_move_restores_both(self):
        self.add_reviewer()
        with patch.object(trial,'run',side_effect=[None,RuntimeError('invalid signature')]), self.assertRaises(RuntimeError):
            self.update()
        trial.read_inputs(self.base,self.installed)
        self.assert_original()
