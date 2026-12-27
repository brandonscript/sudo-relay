"""Read-only compatibility check for a Mac broker build and existing paired reviewers."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
from uuid import UUID

from mac_mcp import protected
ROOT = Path('/Library/Application Support/sudo-relay')


def plist(*args):
    output = subprocess.run(args, check=True, capture_output=True, timeout=15).stdout
    return plistlib.loads(output)


def identity(info, claims):
    bundle = info['CFBundleIdentifier']
    if not re.fullmatch(r'[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*', bundle):
        raise ValueError('Invalid bundle identifier')
    team = claims['com.apple.developer.team-identifier']
    if not re.fullmatch('[A-Z0-9]{10}', team):
        raise ValueError('Invalid signing team')
    group = team+'.'+bundle
    expected = {'com.apple.application-identifier': group, 'keychain-access-groups': [group],
                'com.apple.developer.team-identifier': team}
    if claims != expected:
        raise ValueError('Unexpected entitlements or Keychain group')
    return team, bundle


def expiry(profile, team, now):
    if profile['TeamIdentifier'] != [team]:
        raise ValueError('Profile team mismatch')
    ends = profile['ExpirationDate']
    if ends.tzinfo is None:
        ends = ends.replace(tzinfo=timezone.utc)
    if ends <= now:
        raise ValueError('Provisioning profile expired')
    return ends.isoformat()


def info(app):
    value = plistlib.loads((app/'Contents/Info.plist').read_bytes())
    binary = app/'Contents/MacOS/sudo-relay'
    if value['CFBundleExecutable'] != 'sudo-relay' or not binary.is_file() or binary.is_symlink():
        raise ValueError('Missing or redirected reviewer')
    return value


def signed(app, now):
    claims = plist('/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', str(app))
    team, bundle = identity(info(app), claims)
    requirement = f'=anchor apple generic and identifier "{bundle}" and certificate leaf[subject.OU] = "{team}"'
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R', requirement, str(app)],
                   check=True, capture_output=True, timeout=15)
    profile = plist('/usr/bin/security', 'cms', '-D', '-i', str(app/'Contents/embedded.provisionprofile'))
    return (team, bundle), expiry(profile, team, now)


def review(candidate, targets, check_signed=False):
    now = datetime.now(timezone.utc)
    if not targets or len(set(targets)) != len(targets):
        raise ValueError('Distinct paired targets required')
    identities = set()
    deadlines = []
    for target in targets:
        if str(UUID(target)) != target:
            raise ValueError('Expected a paired target UUID')
        app = ROOT/target/'sudo-relay.app'
        protected(app)
        signer, deadline = signed(app, now)
        identities.add(signer)
        deadlines.append(deadline)
    if len(identities) != 1:
        raise ValueError('Existing reviewers use different signing identities')
    expected, = identities
    if info(candidate)['CFBundleIdentifier'] != expected[1]:
        raise ValueError('Build bundle ID differs from installed reviewers')
    result = dict(installed_reviewers=len(targets), installed_expiry_utc=deadlines,
                  bundle_matches=True, candidate_signature_checked=False)
    if check_signed:
        signer, deadline = signed(candidate, now)
        if signer != expected:
            raise ValueError('Candidate team differs from installed reviewers')
        result.update(candidate_signature_checked=True, candidate_expiry_utc=deadline)
    return result


if __name__ == '__main__':
    if sys.platform != 'darwin' or os.getuid() == 0:
        sys.exit('Run in the ordinary Mac account')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('targets', nargs='+', help='Existing target UUIDs')
    parser.add_argument('--signed', action='store_true', help='Also verify the candidate signature and profile expiry')
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.candidate.absolute(), args.targets, args.signed), indent=2))
    except subprocess.CalledProcessError as error:
        sys.exit(f'{Path(error.cmd[0]).name} failed. Check permissions, signature, and profile in a local Terminal.')
    except (KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f'Signing check stopped. {error}')
