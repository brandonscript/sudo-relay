"""Refresh the broker, adapters, and card in a running, unexpired ID-only trial."""
import contextlib
import fcntl
import sqlite3
import shutil
import tempfile
import socket as local_socket

if __name__ != '__main__':
    from mac_trial_admin import (BASE, STATE, OLD, ENV, LABEL, protected, read_inputs, run,
                                 service_loaded, digest, os, sys, stat, time, Path, json)

MODES = {'mac-console': 0o755, 'mcp-server': 0o755, 'remote_session.py': 0o644, 'mcp_bridge.py': 0o644,
         'approval.html': 0o644}
APP = 'sudo-relay.app'
PROFILE = APP+'/Contents/embedded.provisionprofile'
APP_MODES = {APP+'/Contents/'+name: 0o755 if name=='MacOS/sudo-relay' else 0o644
             for name in ('Info.plist','PkgInfo','MacOS/sudo-relay','Resources/sudo-relay.icns',
                          '_CodeSignature/CodeResources','embedded.provisionprofile')}
ORDER = ('broker', 'agent')


def check_idle(database):
    with contextlib.closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        blocked = db.execute("SELECT id,state FROM requests WHERE state IS NULL OR state NOT IN "
                             "('complete','denied','cancelled','expired') LIMIT 1").fetchone()
        if blocked:
            import uuid
            try:
                reference = str(uuid.UUID(blocked[0]))
            except (ValueError, AttributeError, TypeError):
                raise RuntimeError('Invalid request reference. Update stopped.') from None
            raise RuntimeError('Update stopped. Check execution_status for '+reference+
                               ' before retrying. Do not resubmit the command.')
        return db.execute('SELECT count(*), coalesce(max(seq),0) FROM audit').fetchone()


def stop_service(which):
    if service_loaded(which):
        run('/bin/launchctl','bootout','system/'+LABEL+which)
    for _ in range(50):
        if not service_loaded(which):
            return
        time.sleep(0.1)
    raise RuntimeError('Service still loaded: '+which)


def start_service(which, ipc):
    socket = ipc/(which+'.sock')
    run('/bin/launchctl','bootstrap','system',str(BASE/(which+'.plist')))
    for _ in range(60):
        if socket.is_socket() and not socket.is_symlink() and socket.stat().st_uid == 0 and service_loaded(which):
            if which == 'agent':
                return
            # The broker socket may still exist after bootout. Require a live listener.
            with local_socket.socket(local_socket.AF_UNIX) as connection:
                connection.settimeout(0.25)
                try:
                    connection.connect(str(socket))
                    return
                except OSError:
                    pass
        time.sleep(0.1)
    raise RuntimeError('Service did not start: '+which)


def swap(original, candidate, database, ipc, expires, *, policy_upgrade=False):
    service_modes = {'mac-console': 0o755, 'renew.py': 0o644} if policy_upgrade else MODES
    initial = check_idle(database)
    replace_app = not policy_upgrade and set(candidate) == set(MODES) | set(APP_MODES)
    modes = {**MODES, **APP_MODES} if replace_app else service_modes
    if replace_app and digest(candidate[PROFILE]) != original[PROFILE]:
        raise ValueError('Provisioning profile change requires separate review')
    if set(candidate) != set(modes) or not all(service_loaded(w) for w in ORDER):
        raise ValueError('Expected both running trial services and the exact refresh files')
    stage = Path(tempfile.mkdtemp(dir=BASE.parent, prefix='.trial-refresh-'))
    try:
        for name, mode in modes.items():
            file = stage/name
            for parent in reversed(file.parents):
                if not parent.exists():
                    parent.mkdir()
                    parent.chmod(0o755)
            file.write_bytes(candidate[name])
            file.chmod(mode)
            if file.read_bytes() != candidate[name]:
                raise ValueError('Staging failed')
        prior_app = stage/'previous.app'
        if replace_app:
            run('/usr/bin/codesign','--verify','--strict',str(stage/APP))
        changed = []
        try:
            for which in reversed(ORDER):
                stop_service(which)
            if check_idle(database) != initial or time.time() >= expires:
                raise RuntimeError('Trial expired or audit changed during update')
            for name in service_modes:
                target = BASE/name
                if digest(target.read_bytes()) != original[name]:
                    raise ValueError('Installed file changed')
                os.link(target, stage/(name+'.prior'))
                (stage/name).replace(target)
                changed.append(name)
            if replace_app:
                read_inputs(BASE, {name:original[name] for name in APP_MODES})
                (BASE/APP).rename(prior_app)
                (stage/APP).rename(BASE/APP)
                run('/usr/bin/codesign','--verify','--strict',str(BASE/APP))
            for which in ORDER:
                start_service(which, ipc)
        except BaseException:
            if changed:
                for which in reversed(ORDER):
                    stop_service(which)
                if prior_app.exists():
                    if (BASE/APP).exists():
                        (BASE/APP).rename(stage/APP)
                    prior_app.rename(BASE/APP)
                for name in reversed(changed):
                    (stage/(name+'.prior')).replace(BASE/name)
            for which in ORDER:
                if not service_loaded(which):
                    start_service(which, ipc)
            raise
    except BaseException:
        print('Private recovery files retained at',stage,file=sys.stderr)
        raise
    else:
        for name in service_modes:
            (stage/(name+'.prior')).unlink()
        if replace_app:
            shutil.rmtree(prior_app)
        stage.rmdir()
    return initial


def refresh(plan, source):
    uid = plan['uid']
    if (sys.platform != 'darwin' or os.getuid() or os.geteuid() or uid < 501
            or os.environ.get('SUDO_UID') != str(uid) or os.stat('/dev/console').st_uid != uid):
        raise PermissionError('Use the original console account')
    os.umask(0o077)
    database = STATE/str(uid)/'state.sqlite3'
    for path in (BASE, STATE, OLD, database, BASE/'.trial', STATE/'.trial'):
        protected(path)
    with (BASE/'.trial').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for root in (BASE, STATE):
            if (root/'.trial').read_text() != plan['machine']:
                raise ValueError('Wrong trial')
        if stat.S_IMODE(OLD.stat().st_mode) != 0o600 or digest(OLD.read_bytes()) != plan['old']:
            raise ValueError('Legacy reviewer changed')
        for name in plan['pins']:
            protected(BASE/name)
        installed = read_inputs(BASE,plan['pins'])
        policy = json.loads(installed['policy.json'])
        enrollment = json.loads(installed['enrollment.json'])
        expires = policy['authorized_until']
        if (expires != plan['expires'] or time.time()+120 >= expires or policy['key_id'] != 'human'
                or enrollment['command_policy'] != 'id-only' or enrollment['machine_id'] != plan['machine']
                or policy['config']['approver_uid'] != uid or policy['config']['machine_id'] != plan['machine']):
            raise ValueError('Expected original unexpired biometric ID-only policy')
        run('/usr/bin/codesign','--verify','--strict',str(BASE/'sudo-relay.app'))
        candidate = read_inputs(source,plan['new'])
        audit = swap(plan['pins'], candidate, database, STATE/'ipc'/str(uid), expires)
        print(json.dumps(dict(updated=True, reviewer_updated=PROFILE in candidate, audit_rows_before=audit[0], expires=expires,
                              execution_requested=False, restart_clients=True), indent=2))
