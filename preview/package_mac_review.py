"""Assemble a review-only archive. No signing, live settings, or key material."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
APP = 'sudo-relay.app/Contents/'
APP_FILES = ('Info.plist', 'PkgInfo', 'MacOS/sudo-relay', 'Resources/sudo-relay.icns')
SERVICES = ('mac-console', 'mcp-server')
BRIDGE = ('mac_mcp.py', 'mcp_bridge.py')


def assemble(build, destination):
    sources = {name: build/'cargo/release'/name for name in SERVICES}
    sources.update({name: HERE/name for name in BRIDGE})
    sources.update({APP+name: build/'xcode/Build/Products/Release'/APP/name for name in APP_FILES})
    sources['approval.html'] = build/'approval.html'
    sources['REVIEW.md'] = HERE/'mac-console-review.md'
    for path in sources.values():
        if not stat.S_ISREG(path.lstat().st_mode) or not path.stat().st_size:
            raise ValueError('Missing, empty, or redirected build input: '+path.name)
    app = build/'xcode/Build/Products/Release/sudo-relay.app'
    for item in app.rglob('*'):
        if item.is_symlink() or (not item.is_dir() and item not in sources.values()):
            raise ValueError('Unexpected app member: '+item.name)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder = build/('sudo-relay-mac-review-'+stamp+'-'+uuid.uuid4().hex[:10])
    folder.mkdir(mode=0o700)
    manifest = []
    for name, source in sorted(sources.items()):
        target = folder/name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o700 if name in SERVICES or name == APP+'MacOS/sudo-relay' else 0o600)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest.append(f'{digest}  {name}\n')
    (folder/'SHA256SUMS').write_text(''.join(manifest))
    archive = destination/(folder.name+'.zip')
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as bundle:
        for name in sorted([*sources, 'SHA256SUMS']):
            bundle.write(folder/name, folder.name+'/'+name)
    return archive


if __name__ == '__main__':
    if sys.platform != 'darwin' or os.getuid() == 0:
        sys.exit('Build under the ordinary Mac account')
    os.umask(0o077)
    build = Path(sys.argv[1]).resolve(strict=True)
    subprocess.run(['node', 'build.mjs', '--review-output', str(build/'approval.html')],
                   cwd=HERE.parent/'ui', check=True)
    print(assemble(build, Path(os.environ.get('SUDO_RELAY_BUILD_OUTPUT',Path.home()/'Downloads'))))
