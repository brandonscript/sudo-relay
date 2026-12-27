import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

import package_mac_review as kit


class ReviewKit(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.app = self.root/'xcode/Build/Products/Release'/kit.APP
        for path in [self.root/'approval.html', *(self.root/'cargo/release'/x for x in kit.SERVICES),
                     *(self.app/x for x in kit.APP_FILES)]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture')

    def test_exact_manifest_and_fresh_names(self):
        (self.root/'enrollment.json').write_text('private')
        first = kit.assemble(self.root, self.root)
        second = kit.assemble(self.root, self.root)
        self.assertNotEqual(first, second)
        with zipfile.ZipFile(first) as archive:
            prefix = first.stem+'/'
            files = {'REVIEW.md','approval.html',*kit.SERVICES,*kit.BRIDGE,
                     *(kit.APP+x for x in kit.APP_FILES)}
            self.assertCountEqual(archive.namelist(), [prefix+x for x in files|{'SHA256SUMS'}])
            expected = ''.join(hashlib.sha256(archive.read(prefix+x)).hexdigest()+'  '+x+'\n'
                               for x in sorted(files))
            self.assertEqual(archive.read(prefix+'SHA256SUMS').decode(), expected)

    def test_signed_or_redirected_app_refused(self):
        profile = self.app/'embedded.provisionprofile'
        profile.write_bytes(b'profile')
        with self.assertRaises(ValueError):
            kit.assemble(self.root,self.root)
        profile.unlink()
        binary = self.app/'MacOS/sudo-relay'
        binary.unlink()
        binary.symlink_to(self.root/'approval.html')
        with self.assertRaises(ValueError):
            kit.assemble(self.root,self.root)

    def test_snapshot_requires_external_pin(self):
        from verified_review import reviewed_files
        archive = kit.assemble(self.root,self.root)
        pin = hashlib.sha256(archive.read_bytes()).hexdigest()
        snapshot = reviewed_files(archive,pin)
        archive.write_bytes(b'replaced')
        self.assertEqual(snapshot['mac-console'],b'fixture')
        with self.assertRaisesRegex(ValueError,'Unexpected review archive'):
            reviewed_files(archive,pin)

    def test_repacked_archive_refused(self):
        from verified_review import reviewed_files
        for change in ('manifest','link','extra','missing'):
            with self.subTest(change=change):
                archive = kit.assemble(self.root,self.root)
                with zipfile.ZipFile(archive) as z:
                    members = [(m,z.read(m)) for m in z.infolist()]
                with zipfile.ZipFile(archive,'w') as z:
                    for m,data in members:
                        if m.filename.endswith('/mac-console'):
                            if change=='manifest': data=b'changed'
                            if change=='link': m.external_attr=0o120777 << 16
                            if change=='missing': continue
                        z.writestr(m,data)
                    if change=='extra': z.writestr('../other',b'other')
                with self.assertRaises(ValueError):
                    reviewed_files(archive,hashlib.sha256(archive.read_bytes()).hexdigest())

    def test_sign_only_staged_app_and_keep_reviewed_service_bytes(self):
        import package_mac_trial as trial
        from unittest.mock import patch
        from verified_review import reviewed_files
        archive = kit.assemble(self.root,self.root)
        snapshot = reviewed_files(archive,hashlib.sha256(archive.read_bytes()).hexdigest())
        profile = self.root/'target'/kit.APP/'embedded.provisionprofile'
        profile.parent.mkdir(parents=True)
        profile.write_bytes(b'profile')
        def fake_sign(args,**kwargs):
            app = Path(args[-1])/'Contents'
            self.assertEqual((app/'MacOS/sudo-relay').read_bytes(),b'fixture')
            (app/'MacOS/sudo-relay').write_bytes(b'signed')
            (app/'_CodeSignature').mkdir()
            (app/'_CodeSignature/CodeResources').write_bytes(b'resources')
            (app.parent.parent/'mac-console').write_bytes(b'substituted')
        with patch.object(trial,'BASE',self.root/'base'), patch.object(trial,'review'), \
                patch.object(trial,'plist',return_value={}), patch.object(trial.subprocess,'run',side_effect=fake_sign):
            _,data=trial.sign_review(self.root/'stage',snapshot,['target','other'],'a'*40)
            self.assertEqual(data[kit.APP+'MacOS/sudo-relay'],b'signed')
            self.assertEqual(data['mac-console'],b'fixture')
            self.assertEqual(snapshot[kit.APP+'MacOS/sudo-relay'],b'fixture')
