import json,runpy,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
cli=runpy.run_path(str(Path(__file__).parent/'sudo-relay'))
class Routes(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'routes.json'
        self.route=dict(destination='Box',machine_id=str(uuid.uuid4()),account='user',policy='id-only',approver=__import__('os').uname().nodename,key_id='human',key_sha256='a'*64,request_from=['Laptop','Box'])
    def write(self,*routes):
        self.path.write_text(json.dumps(dict(version=1,routes=list(routes))))
    def test_routes(self):
        self.write(self.route)
        self.assertTrue(cli['config_check'](self.path,False)['ok'])
        for bad in [dict(key_sha256='x'),dict(request_from=[]),dict(approver='*'),dict(account='-root'),dict(extra=True),dict(policy='all'),dict(request_from=['Box','box'])]:
            self.write({**self.route,**bad})
            with self.assertRaises(ValueError):cli['load_config'](self.path)
        self.write(self.route,self.route)
        with self.assertRaises(ValueError):cli['load_config'](self.path)
        self.path.write_text('{"version":1,"version":1,"routes":[]}')
        with self.assertRaises(ValueError):cli['load_config'](self.path)
    def test_pin_drift(self):
        self.write(self.route)
        check=cli['config_check']
        with patch.dict(check.__globals__,config_routes=lambda:dict(routes=[dict(self.route,key_sha256='b'*64)])):
            with self.assertRaises(ValueError):check(self.path,True)
    def test_bounds(self):
        for days in [0,-1,31]:
            with self.assertRaises(ValueError):cli['renewal'](days,False)
    def test_label_is_optional_and_never_changes_identity(self):
        self.write(dict(self.route,name="Office Mac"))
        check=cli['config_check']
        with patch.dict(check.__globals__,config_routes=lambda:dict(routes=[self.route])):
            self.assertTrue(check(self.path,True)['pairings_checked'])
        for bad in (""," mac","host\nother","x"*65,False):
            self.write(dict(self.route,name=bad))
            with self.assertRaises(ValueError):cli['load_config'](self.path)
    def test_mac_comparison(self):
        fields=dict(machine_id=self.route['machine_id'],machine_name='Box',account='user',command_policy='id-only',
                    signing_key_id='human',signing_key='p256-sha256:04'+'aa'*64,purpose='mac-console-v1')
        compare=cli['comparison']
        left=compare(fields)
        self.assertRegex(left,r'^[0-9A-F]{4}-[0-9A-F]{4}$')
        self.assertEqual(left,compare(dict(fields,purpose='mac-remote-v1',approver_uid=502)))
        for k,v in [('machine_id',str(uuid.uuid4())),('account','other'),('command_policy','other'),('signing_key','p256-sha256:04'+'bb'*64)]:
            self.assertNotEqual(left,compare(dict(fields,**{k:v})))
