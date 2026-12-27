"""Registration file transaction for review. No command line or service control.

The caller must hold the installation lock, drain both services, and verify
the pinned trial (including role ownership, policy, profile, and database).
Only the two reviewed plists move into the launchd registry. No authorization
deadline or command is changed. No account, key, or audit file is removed.
"""
import json
import os
import fcntl
import time
import plistlib
import stat
import tempfile

from mac_trial_admin import BASE, STATE, LABEL, protected, digest, read_inputs, service_loaded, run
from mac_trial_refresh import ORDER, check_idle
from mac_service_review import DAEMONS


def registration_files(data):
    enrollment = json.loads((BASE / 'enrollment.json').read_bytes())
    if (enrollment['command_policy'] != 'id-only' or enrollment['signing_key_id'] != 'human'
            or enrollment['machine_id'] != data['machine']):
        raise ValueError('Expected original biometric ID-only enrollment')
    result = {}
    for role in ORDER:
        source = BASE / (role + '.plist')
        protected(source)
        raw = source.read_bytes()
        if digest(raw) != data['pins'][source.name]:
            raise ValueError('Trial job changed')
        item = plistlib.loads(raw)
        if (item['Label'] != LABEL + role or
                item['ProgramArguments'] != [str(BASE / 'mac-console'), role] or
                item['UserName'] != ('root' if role == 'broker' else '_sudorelay')):
            raise ValueError('Unexpected service definition')
        result[DAEMONS / (LABEL + role + '.plist')] = raw
    return result


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_exclusive(path, content):
    # A partial plist must never become visible at its final path.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.sr-') as staged:
        staged.write(content)
        staged.flush()
        os.fchmod(staged.fileno(), 0o644)
        os.fsync(staged.fileno())
        os.link(staged.name, path, follow_symlinks=False)


def transition(data, *, revert=False):
    if os.getuid() or os.geteuid():
        raise PermissionError('Administrator context required')
    marker = BASE / ('.registered' if revert else '.trial')
    protected(marker)
    with marker.open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not os.path.samestat(os.fstat(lock.fileno()), marker.lstat()):
            raise RuntimeError('Registration changed before lock acquisition')
        if any(service_loaded(role) for role in ORDER):
            raise RuntimeError('Drain and stop both jobs before changing their registration')
        uid = data['uid']
        if uid < 501 or os.environ.get('SUDO_UID') != str(uid) or os.stat('/dev/console').st_uid != uid:
            raise PermissionError('Expected original console administrator')
        for name in data['pins']:
            protected(BASE / name)
        files = read_inputs(BASE, data['pins'])
        policy = json.loads(files['policy.json'])
        if (policy['config']['machine_id'] != data['machine'] or policy['config']['approver_uid'] != uid or
                policy['key_id'] != 'human' or policy['authorized_until'] != data['expires']):
            raise ValueError('Wrong installed policy')
        if not revert and time.time() + 120 >= data['expires']:
            raise ValueError('Registration cannot extend an expired or expiring trial')
        database = STATE / str(uid) / 'state.sqlite3'
        protected(database)
        check_idle(database)
        if not revert and not data.get('destination_only'):
            run('/usr/bin/codesign', '--verify', '--strict', str(BASE / 'sudo-relay.app'))
        _change_files(data, revert=revert)


def _change_files(data, *, revert=False):
    if os.getuid() or os.geteuid():
        raise PermissionError('Administrator context required')
    for parent in (BASE, STATE, DAEMONS):
        protected(parent)
    files = registration_files(data)
    markers = []
    for root in (BASE, STATE):
        old, new = root / '.trial', root / '.registered'
        if revert:
            old, new = new, old
        protected(old)
        info = old.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) != 0o600 or old.read_text() != data['machine']
                or os.path.lexists(new)):
            raise ValueError('Installation markers changed')
        markers.append((old, new))
    for path, content in files.items():
        if revert:
            protected(path)
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    stat.S_IMODE(info.st_mode) != 0o644 or path.read_bytes() != content):
                raise ValueError('Registration changed. Preserve it for review.')
        elif os.path.lexists(path):
            raise FileExistsError(path)

    # Invalidate the original trial remover before registering either job.
    # Restore the markers last on reversal. Interrupted states fail preflight.
    moved, changed = [], []

    def move_markers():
        for old, new in markers:
            old.rename(new)
            moved.append((old, new))
            sync_directory(old.parent)

    try:
        if not revert:
            move_markers()
        for path in reversed(files) if revert else files:
            if revert:
                path.unlink()
            else:
                write_exclusive(path, files[path])
            changed.append(path)
            sync_directory(path.parent)
        if revert:
            move_markers()
    except BaseException:
        for path in reversed(changed):
            if revert:
                write_exclusive(path, files[path])
            elif path.read_bytes() == files[path]:
                path.unlink()
            else:
                raise RuntimeError('Unexpected registration during rollback. Preserve markers.')
            sync_directory(path.parent)
        for old, new in reversed(moved):
            new.rename(old)
            sync_directory(old.parent)
        raise
