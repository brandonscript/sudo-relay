"""One Mac, one restricted trial. Invoked from a hash-checked setup kit."""
import grp, hashlib, json, os, pwd, shutil, stat, subprocess, sys, time
from pathlib import Path

BASE = Path('/Library/Application Support/sudo-relay/mac-console')
OLD = BASE.parent/'console/local-review'
STATE = Path('/private/var/db/sudo-relay')
ROLE = '_sudorelay'
LABEL = 'com.brandonscript.sudo-relay.'
ENV = {'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':'/var/root','LANG':'C'}
DS = '/usr/bin/dscl'


def run(*args, check=True):
    return subprocess.run(args, cwd='/', env=ENV, stdin=subprocess.DEVNULL,
                          check=check, timeout=20, stdout=subprocess.PIPE)


def protected(path):
    for component in (path,*path.parents):
        meta = component.lstat()
        if meta.st_uid or meta.st_mode & 0o022 or stat.S_ISLNK(meta.st_mode):
            raise PermissionError(component)
        if b'+' in run('/bin/ls','-lde',str(component)).stdout.split()[0]:
            raise PermissionError(component)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_inputs(source, pins):
    files = {}
    for name, expected in pins.items():
        if name.startswith('/') or '..' in Path(name).parts:
            raise ValueError('Unexpected filename')
        path = source/name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_size>64000000:
                raise ValueError(name)
            data = stream.read(64000001)
        if digest(data)!=expected:
            raise ValueError('Package file changed: '+name)
        files[name]=data
    return files


def write(path,data,mode):
    with path.open('xb') as file:
        file.write(data)
    path.chmod(mode)


def directory(path, mode, group=0):
    path.mkdir(mode=0o700)
    os.chown(path,0,group)
    path.chmod(mode)


def names_free(number):
    for lookup, key in [(grp.getgrgid,number),(grp.getgrnam,ROLE),(pwd.getpwuid,number),(pwd.getpwnam,ROLE)]:
        try:lookup(key)
        except KeyError:continue
        raise ValueError('Trial identity already exists')


def service_loaded(which):
    status=subprocess.run(['/bin/launchctl','print','system/'+LABEL+which],cwd='/',env=ENV,
                          capture_output=True,stdin=subprocess.DEVNULL,timeout=20)
    if status.returncode==113 and b'Could not find service' in status.stderr:
        return False
    status.check_returncode()
    return True


def cleanup(plan, steps):
    for which in ('agent','broker'):
        if which in steps and service_loaded(which):
            run('/bin/launchctl','bootout','system/'+LABEL+which)
    if 'old' in steps:
        if digest(OLD.read_bytes())!=plan['old']:raise ValueError('Original reviewer changed')
        OLD.chmod(0o755)
    for kind, guid in [('Users','user_guid'),('Groups','group_guid')]:
        if kind in steps:
            record='/'+kind+'/'+ROLE
            if plan[guid] not in run(DS,'.','-read',record,'GeneratedUID').stdout.decode().split():
                raise ValueError('Trial account changed')
            run(DS,'.','-delete',record)
    if 'state' in steps:shutil.rmtree(STATE)
    if 'base' in steps:shutil.rmtree(BASE)


def main(plan, source, action):
    uid, number = plan['uid'], plan['number']
    if sys.platform!='darwin' or os.getuid()!=0 or os.geteuid()!=0 or uid<501 or str(uid)!=os.environ.get('SUDO_UID'):
        raise PermissionError('Run through sudo from the original Mac account')
    os.umask(0o077)
    remote=plan.get('destination_only') is True
    if remote and action=='install' and not os.path.lexists(BASE.parent):
        if os.stat('/dev/console').st_uid!=uid or os.uname().nodename!=plan['hostname']:
            raise PermissionError('Wrong destination or console account')
        protected(BASE.parent.parent)
        directory(BASE.parent,0o755)
    protected(BASE.parent)
    protected(STATE.parent)
    if remote:
        if os.path.lexists(OLD) or os.uname().nodename!=plan['hostname']:
            raise ValueError('Unexpected local reviewer or incorrect destination')
    else:
        protected(OLD)
        if digest(OLD.read_bytes())!=plan['old']:raise ValueError('Original reviewer changed')
    if action=='remove':
        for path in (BASE,STATE):
            protected(path)
            if (path/'.trial').read_text()!=plan['machine']:raise ValueError('Trial ID mismatch')
        cleanup(plan,{'agent','broker','Users','Groups','state','base'} | (set() if remote else {'old'}))
        print('Restricted trial removed.')
        return
    if action!='install' or os.stat('/dev/console').st_uid!=uid or pwd.getpwuid(uid).pw_name!=plan['account']:
        raise PermissionError('Wrong console account')
    if int(time.time())>=plan['expires']:raise ValueError('Expired trial kit')
    if (not remote and stat.S_IMODE(OLD.stat().st_mode)!=0o755) or any(os.path.lexists(p) for p in (BASE,STATE)):
        raise FileExistsError('Trial or previous installation present')
    if any(service_loaded(s) for s in ('broker','agent')):raise FileExistsError('Service already loaded')
    names_free(number)
    files=read_inputs(source,plan['pins'])
    enrollment=json.loads(files['enrollment.json'])
    if enrollment['signing_key_id']!='human' or enrollment['command_policy']!='id-only':
        raise ValueError('Biometric ID-only enrollment required')
    if remote:
        expected={'mac-console','mcp-server','approval.html','broker.plist','agent.plist','policy.json','enrollment.json','renew.py'}
        if set(files)!=expected or enrollment['machine_name']!=plan['hostname'] or enrollment['machine_id']!=plan['machine']:
            raise ValueError('Invalid remote package')
    steps=set()
    try:
        directory(BASE,0o755);steps.add('base')
        directory(STATE,0o755);steps.add('state')
        for path in (BASE,STATE):write(path/'.trial',plan['machine'].encode(),0o600)
        for name,data in files.items():
            target=BASE/name
            for parent in reversed(target.parents):
                if not parent.exists():directory(parent,0o755)
            executable=name in ('mac-console','mcp-server','sudo-relay.app/Contents/MacOS/sudo-relay')
            write(target,data,0o755 if executable else 0o644)
        if not remote:
            run('/usr/bin/codesign','--verify','--strict',str(BASE/'sudo-relay.app'))
            protected(BASE/'sudo-relay.app')
        for path in (BASE,BASE/'mac-console',BASE/'mcp-server'):protected(path)
        private=STATE/str(uid)
        directory(private,0o700);directory(private/'keys',0o700)
        write(private/'keys/human.pub',enrollment['signing_key'].encode(),0o600)
        directory(STATE/'ipc',0o755)
        ipc=STATE/'ipc'/str(uid)
        directory(ipc,0o750,number)
        for kind, guid, attrs in [
            ('Groups','group_guid',{'PrimaryGroupID':str(number),'GroupMembership':plan['account'],'Password':'*'}),
            ('Users','user_guid',{'UniqueID':str(number),'PrimaryGroupID':str(number),
                                  'UserShell':'/usr/bin/false','NFSHomeDirectory':'/var/empty',
                                  'IsHidden':'1','Password':'*'})]:
            record='/'+kind+'/'+ROLE
            run(DS,'.','-create',record,'GeneratedUID',plan[guid])
            steps.add(kind)
            for attr,value in attrs.items():run(DS,'.','-create',record,attr,value)
        if pwd.getpwnam(ROLE).pw_uid!=number or grp.getgrnam(ROLE).gr_gid!=number:
            raise ValueError('Trial identity mismatch')
        if set(os.getgrouplist(ROLE,number)) & {0,80}:raise PermissionError('Agent has elevated group')
        if number not in os.getgrouplist(plan['account'],pwd.getpwuid(uid).pw_gid):
            raise PermissionError('Missing sponsor socket access')
        if not remote:OLD.chmod(0o600);steps.add('old')
        if remote:
            # A remote destination starts locked until its first origin and reviewer are confirmed.
            blank=json.dumps(dict(machine_id=plan['machine'],revision=1,origins=[],approvers=[])).encode()
            subprocess.run([str(BASE/'mac-console'),'access-apply'],input=blank,check=True,timeout=15,
                           cwd='/',env=ENV,stdout=subprocess.PIPE)
        for which in ('broker','agent'):
            run('/bin/launchctl','bootstrap','system',str(BASE/(which+'.plist')))
            steps.add(which)
            for _ in range(60):
                if (ipc/(which+'.sock')).is_socket():break
                time.sleep(.1)
            else:raise RuntimeError('No socket for '+which)
        print(json.dumps(dict(trial_installed=True,command=['/usr/bin/id','-u'],
                              execution_requested=False,expires=plan['expires']),indent=2))
    except BaseException:
        cleanup(plan,steps)
        raise
