"""Read-only migration review for a verified, running Mac ID-only trial."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys

from mac_signing_review import signed
from mac_trial_admin import BASE, STATE, LABEL, protected, digest
from mac_trial_refresh import ORDER
from trial_health import check, manifest

DAEMONS = Path('/Library/LaunchDaemons')


def review(data, now):
    health = check(data, recover=False)
    if health['reloaded'] or not health['sockets_connected'] or health['execution_requested']:
        raise RuntimeError('Expected existing connected services')
    _, profile = signed(BASE / 'sudo-relay.app', now)
    deadline = datetime.fromtimestamp(data['expires'], timezone.utc)
    if deadline <= now or deadline > datetime.fromisoformat(profile):
        raise ValueError('Reviewer profile must cover the entire authorization')
    protected(DAEMONS)
    ipc = STATE / 'ipc' / str(data['uid'])
    info = ipc.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o750
            or info.st_uid != 0 or info.st_gid != data['number']):
        raise PermissionError('Unexpected IPC owner, role, or mode')
    jobs = []
    for role in ORDER:
        source = BASE / (role + '.plist')
        destination = DAEMONS / (LABEL + role + '.plist')
        if os.path.lexists(destination):
            raise FileExistsError('Existing registration requires review: ' + str(destination))
        content = source.read_bytes()
        if digest(content) != data['pins'][source.name]:
            raise ValueError('Service definition changed during review')
        spec = plistlib.loads(content)
        if (spec['Label'] != LABEL + role or spec['ProgramArguments'] != [str(BASE / 'mac-console'), role]
                or spec['UserName'] != ('root' if role == 'broker' else '_sudorelay')):
            raise ValueError('Wrong service role or command')
        jobs.append(dict(label=spec['Label'], user=spec['UserName'], sha256=digest(content),
                         proposed_path=str(destination)))
    return dict(review_only=True, execution_requested=False, registration_changed=False,
                authorization_changed=False, authorized_until=deadline.isoformat(),
                signing_profile_expires=profile, allowed_argv=['/usr/bin/id', '-u'],
                current_sockets_connected=True, proposed_jobs=jobs,
                requires_admin_review=['drain requests and preserve audit',
                                       'verify rollback and guard the trial remover',
                                       'verify restart and expiry after reboot'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('latest_manifest', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(review(manifest(args.latest_manifest), datetime.now(timezone.utc)), indent=2))
    except subprocess.CalledProcessError as error:
        sys.exit('System verification failed in ' + Path(error.cmd[0]).name +
                 '. Run from the ordinary Mac console account outside the agent sandbox.')
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
