"""Bundle a protected local renewal helper for an existing Mac trial."""

from pathlib import Path
import hashlib, json
from mac_trial_admin import read_inputs

ROOT = Path(__file__).parent


def helper(plan):
    code = "\n".join(
        (ROOT / name).read_text()
        for name in ("mac_trial_admin.py", "mac_trial_refresh.py", "mac_renew.py")
    )
    reg = (ROOT / "mac_registration.py").read_text()
    code += (
        '\nimport plistlib\nDAEMONS=Path("/Library/LaunchDaemons")\n'
        + reg[reg.index("def registration_files") :]
    )
    code += (
        "\nplan="
        + repr(plan)
        + """
if len(sys.argv)!=4 or plan['machine']!=sys.argv[1]:
    raise ValueError('Wrong target')
previous=int(sys.argv[2])
if previous < plan['expires']:raise ValueError('Stale trial')
protected(BASE/'policy.json')
data=(BASE/'policy.json').read_bytes()
policy=json.loads(data)
if policy['authorized_until']!=previous:raise ValueError('Changed deadline')
policy['authorized_until']=plan['expires']
if digest(json.dumps(policy,indent=2).encode())!=plan['pins']['policy.json']:
    raise ValueError('Unexpected change to policy')
plan['pins']['policy.json']=digest(data)
plan['expires']=previous
if sys.argv[3] in ('register','unregister'):
    revert=sys.argv[3]=='unregister'
    if os.geteuid()!=0 or os.environ.get('SUDO_UID')!=str(plan['uid']) or os.stat('/dev/console').st_uid!=plan['uid']:
        raise PermissionError('Use the console administrator')
    root=STATE/'ipc'/str(plan['uid'])
    check_idle(STATE/str(plan['uid'])/'state.sqlite3')
    previous_jobs=[r for r in ORDER if service_loaded(r)]
    changed=False
    try:
        for r in reversed(previous_jobs):stop_service(r)
        transition(plan,revert=revert)
        changed=True
        for r in ORDER:start_service(r,root)
    except BaseException:
        if changed:
            for r in reversed(ORDER):stop_service(r)
            transition(plan,revert=not revert)
        for r in previous_jobs:
            if not service_loaded(r):start_service(r,root)
        raise
else:
    renew(plan,int(sys.argv[3]))
"""
    )
    compile(code, "renew.py", "exec")
    return code.encode()


def verify_inputs(root, plan):
    # Only a deadline renewal can legitimately change the original policy.
    pins = dict(plan["pins"])
    original = pins.pop("policy.json")
    read_inputs(root, pins)
    raw = (root / "policy.json").read_bytes()
    policy = json.loads(raw)
    deadline = policy["authorized_until"]
    if (
        type(deadline) is not int
        or deadline < plan["expires"]
        or json.dumps(policy, indent=2).encode() != raw
    ):
        raise ValueError("Unexpected installed policy or deadline")
    policy["authorized_until"] = plan["expires"]
    if hashlib.sha256(json.dumps(policy, indent=2).encode()).hexdigest() != original:
        raise ValueError("Unexpected change to policy")
