"""Produce a local, short-lived ID-only trial using the existing biometric pairing."""
import re
import plistlib,subprocess
from pathlib import Path
from mac_trial_admin import BASE
from mac_signing_review import review, plist
from package_mac_review import APP,APP_FILES

HERE=Path(__file__).resolve().parent


def sign_review(source, snapshot, targets, identity):
    if not re.fullmatch('[0-9a-fA-F]{40}', identity):
        raise ValueError('Select one signing certificate by fingerprint')
    app = source/'sudo-relay.app'
    for name in APP_FILES:
        path = source/(APP+name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(snapshot[APP+name])
    binary = APP+'MacOS/sudo-relay'
    (source/binary).chmod(0o700)
    review(app,targets)
    existing = BASE.parent/targets[0]/'sudo-relay.app'
    profile = APP+'embedded.provisionprofile'
    profile_bytes = (existing/'Contents/embedded.provisionprofile').read_bytes()
    (source/profile).write_bytes(profile_bytes)
    entitlements = source/'claims.plist'
    entitlements.write_bytes(plistlib.dumps(plist('/usr/bin/codesign','-d','--entitlements','-','--xml',str(existing))))
    subprocess.run(['/usr/bin/codesign','--force','--sign',identity,'--options','runtime',
                    '--timestamp=none','--entitlements',str(entitlements),str(app)],check=True,timeout=120)
    result = review(app,targets,True)
    if (source/profile).read_bytes()!=profile_bytes or any(
            (source/(APP+n)).read_bytes()!=snapshot[APP+n] for n in APP_FILES if APP+n!=binary):
        raise ValueError('Reviewer resources changed while signing')
    signed = {binary:(source/binary).read_bytes(),profile:profile_bytes,
              APP+'_CodeSignature/CodeResources':(source/(APP+'_CodeSignature/CodeResources')).read_bytes()}
    return result, {**snapshot, **signed}
