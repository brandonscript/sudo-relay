"""Package separate remote Mac broker and approving Mac adapter installations."""

import re, sys, json, os, plistlib, tempfile, time, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mac_trial_admin import BASE, digest
from mac_review_plan import plan
from package_mac_trial import sign_review
from package_renew_helper import helper
from verified_review import reviewed_files

HERE = Path(__file__).parent


def dump(obj):
    return json.dumps(obj, indent=2).encode()


def stage(folder, files, role, config):
    folder.mkdir(mode=0o700)
    pins = {}
    for name, data in files.items():
        path = folder / "payload" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        pins[name] = digest(data)
    for module in ("mac_trial_admin.py", "install_remote_adapter.py"):
        (folder / module).write_bytes((HERE / module).read_bytes())
    raw = dump(dict(version=1, role=role, config=dict(config, pins=pins)))
    (folder / "manifest.json").write_bytes(raw)
    print(f"{role} SHA-256  {digest(raw)}")


def build(
    archive,
    sha,
    targets,
    identity,
    host,
    account,
    uid,
    number,
    hostkey,
    public,
    *,
    key_id="human",
    existing=None,
    destination=None,
):
    if (
        not re.fullmatch(r"human|device-[A-Za-z0-9_-]{1,57}", key_id)
        or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", host)
        or type(uid) != int
        or type(number) != int
        or not 401 <= number <= 499
        or not 501 <= uid < 2**31
        or not isinstance(targets, list)
        or not targets
        or any(str(uuid.UUID(t)) != t for t in targets)
    ):
        raise ValueError(
            "Invalid target, console UID, service ID, or approval identity"
        )
    snapshot = reviewed_files(archive, sha)
    now = int(time.time())
    if existing is not None and (
        str(uuid.UUID(existing)) != existing or key_id == "human"
    ):
        raise ValueError(
            "An additional reviewer needs the destination UUID and a distinct device- key ID"
        )
    machine = existing or str(uuid.uuid4())
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
    name = "sudo-relay-remote-" + stamp
    out = (destination or Path.home() / "Downloads") / name
    key = json.loads((BASE / "enrollment.json").read_bytes())["signing_key"]
    expiry = now + 30 * 86400
    spec = plan(uid, number, number, account, expiry, "human", machine, key, now)
    e = spec["enrollment.json"]
    e["machine_name"] = host
    if (
        not hostkey.startswith("ssh-ed25519 ")
        or not public.startswith(("ssh-rsa ", "ssh-ed25519 "))
        or len(public.splitlines()) != 1
        or len(hostkey.splitlines()) != 1
    ):
        raise ValueError("Invalid SSH route")
    files = {n: snapshot[n] for n in ["mac-console", "mcp-server", "approval.html"]}
    files.update(
        {
            n: plistlib.dumps(v) if n.endswith(".plist") else dump(v)
            for n, v in spec.items()
            if n != "adapter.json"
        }
    )
    data = dict(
        uid=uid,
        number=number,
        account=account,
        hostname=host,
        destination_only=True,
        expires=expiry,
        machine=machine,
        user_guid=str(uuid.uuid4()).upper(),
        group_guid=str(uuid.uuid4()).upper(),
        pins={k: digest(v) for k, v in files.items()},
    )
    files["renew.py"] = helper(data)
    fingerprint = digest(bytes.fromhex(key.split(":")[1]))
    with tempfile.TemporaryDirectory() as tmp:
        result, signed = sign_review(Path(tmp), snapshot, targets, identity)
    out.mkdir(mode=0o700)
    if existing is None:
        stage(out / (name + "-destination"), files, "destination", data)
    root = BASE.parent / machine
    remote = dict(
        e,
        signing_key_id=key_id,
        purpose="mac-remote-v1",
        approver_uid=os.getuid(),
        port=22,
        ssh_user=account,
        known_hosts=str(root / "known_hosts"),
        identity=str(root / "identity.pub"),
    )
    ssh = [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-T",
        "-oBatchMode=yes",
        "-oIdentitiesOnly=yes",
        "-oStrictHostKeyChecking=yes",
        "-oHostKeyAlias=sudo-relay-mac",
        "-oGlobalKnownHostsFile=/dev/null",
        '-oUserKnownHostsFile="' + str(root / "known_hosts") + '"',
        "-oForwardAgent=no",
        "-oClearAllForwardings=yes",
        "-oControlPath=none",
        "-oConnectTimeout=45",
        "-i",
        str(root / "identity.pub"),
        account + "@" + host + ".local",
        "exec /usr/bin/nc -U /private/var/db/sudo-relay/ipc/"
        + str(uid)
        + "/agent.sock",
    ]
    adapter = dict(
        version=1,
        mcp_command=ssh,
        reviewer=str(root / "sudo-relay.app/Contents/MacOS/sudo-relay"),
        enrollment=str(root / "enrollment.json"),
    )
    local = {
        n: v
        for n, v in signed.items()
        if n.startswith("sudo-relay.app/") or n in ("mac_mcp.py", "mcp_bridge.py")
    }
    local.update(
        {
            "adapter.json": dump(adapter),
            "enrollment.json": dump(remote),
            "identity.pub": (public + "\n").encode(),
            "known_hosts": ("sudo-relay-mac " + hostkey + "\n").encode(),
        }
    )
    stage(
        out / (name + "-approver"),
        local,
        "approver",
        dict(machine=machine, hostname=host, account=account, uid=os.getuid()),
    )
    print("Approval key SHA-256", fingerprint)
    print(machine, result["candidate_expiry_utc"])
    return out
