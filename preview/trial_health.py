"""Check an installed ID-only trial. Explicit recovery only reloads its two existing jobs."""
import argparse
import ast
import grp
import json
import os
from pathlib import Path
import plistlib
import pwd
import socket
import subprocess
import sys
import time

from mac_review_plan import plan
from mac_trial_admin import BASE, STATE, ROLE, OLD, protected, read_inputs, run, service_loaded
from mac_trial_refresh import APP_MODES, MODES, ORDER


def manifest(path):
    # Read data only. Never import or execute a downloaded installer.
    call = ast.parse(path.read_bytes()).body[-1].value
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
        raise ValueError('Expected a trial installer or refresh manifest')
    data = ast.literal_eval(call.args[0])
    if call.func.id == 'refresh':
        data['pins'].update(data['new'])
    elif call.func.id != 'main':
        raise ValueError('Unknown trial manifest')
    required = {*APP_MODES, *MODES, 'mac_mcp.py', 'policy.json', 'adapter.json',
                'enrollment.json', 'agent.plist', 'broker.plist'}
    if set(data['pins']) not in (required, required | {'renew.py'}):
        raise ValueError('Unexpected trial file list')
    return data


def verify(data):
    uid, number = data['uid'], data['number']
    if (sys.platform != 'darwin' or uid < 501 or os.getuid() != uid or os.geteuid() != uid
            or os.stat('/dev/console').st_uid != uid or pwd.getpwuid(uid).pw_name != data['account']):
        raise PermissionError('Use the original ordinary Mac console account')
    if time.time() + 120 >= data['expires']:
        raise ValueError('Trial expired or too close to expiry')
    agent = pwd.getpwnam(ROLE)
    if (agent.pw_uid != number or agent.pw_gid != number or grp.getgrnam(ROLE).gr_gid != number
            or set(os.getgrouplist(ROLE, number)) & {0, 80} or number not in os.getgroups()):
        raise PermissionError('Check the trial role and group membership')
    for path in (OLD, STATE / 'ipc' / str(uid), *(BASE / name for name in data['pins'])):
        protected(path)
    if OLD.stat().st_mode & 0o777 != 0o600:
        raise PermissionError('Earlier reviewer must stay disabled')
    files = read_inputs(BASE, data['pins'])
    enrollment = json.loads(files['enrollment.json'])
    expected = plan(uid, number, number, data['account'], data['expires'], 'human',
                    data['machine'], enrollment['signing_key'], int(time.time()))
    for name, value in expected.items():
        actual = (plistlib.loads if name.endswith('.plist') else json.loads)(files[name])
        if actual != value:
            raise ValueError('Unexpected trial configuration in '+name)
    run('/usr/bin/codesign', '--verify', '--strict', str(BASE/'sudo-relay.app'))


def connected(uid, which):
    path = STATE/'ipc'/str(uid)/(which+'.sock')
    try:
        if not path.is_socket() or path.is_symlink() or path.stat().st_uid != 0:
            return False
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(1)
            stream.connect(str(path))
            return True
    except OSError:
        return False


def check(data, recover=False):
    verify(data)
    loaded = [which for which in ORDER if service_loaded(which)]
    if loaded and len(loaded) != len(ORDER):
        raise RuntimeError('Partial service configuration. Nothing changed. Inspect both jobs.')
    if not loaded:
        if not recover:
            raise RuntimeError('Both jobs are unloaded. Review the trial before using --recover.')
        # Authenticate separately so a delayed password prompt cannot skip an expiry recheck.
        subprocess.run(['/usr/bin/sudo', '-v'], check=True)
        verify(data)
        if any(service_loaded(which) for which in ORDER):
            raise RuntimeError('Service state changed. Run the check again.')
        subprocess.run(['/usr/bin/sudo', '-n', '/bin/launchctl', 'bootstrap', 'system',
                        *(str(BASE/(which+'.plist')) for which in ORDER)], check=True)
    for _ in range(10 if not loaded else 1):
        if all(service_loaded(which) and connected(data['uid'], which) for which in ORDER):
            return dict(reloaded=not loaded, sockets_connected=True, expires=data['expires'],
                        execution_requested=False)
        time.sleep(0.25)
    raise RuntimeError('Trial listener unavailable. Inspect both jobs before taking further action.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('--recover', action='store_true', help='Reload only if both jobs are absent')
    args = parser.parse_args()
    try:
        print(json.dumps(check(manifest(args.manifest), args.recover), indent=2))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
