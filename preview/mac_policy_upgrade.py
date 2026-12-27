"""Upgrade an existing paired Mac in place. Runs with the pinned trial admin and refresh modules."""

import ast
import uuid

if __name__ != "__main__":
    from mac_trial_admin import (
        BASE,
        STATE,
        os,
        sys,
        protected,
        run,
        time,
        json,
        digest,
        read_inputs,
        write,
        Path,
    )
    from mac_trial_refresh import APP, APP_MODES, PROFILE, fcntl, swap, tempfile


def repin(helper, machine, current, replacement):
    lines = helper.decode().splitlines(keepends=True)
    (index,) = [i for i, line in enumerate(lines) if line.startswith("plan=")]
    record = ast.literal_eval(lines[index][5:])
    if (
        record["machine"] != machine
        or not record.get("destination_only")
        or record["pins"]["mac-console"] != current
    ):
        raise ValueError("Renewal helper does not match the current destination")
    record["pins"]["mac-console"] = replacement
    lines[index] = "plan=" + repr(record) + "\n"
    return "".join(lines).encode()


def replace_reviewer(root, files):
    if set(files) != set(APP_MODES):
        raise ValueError("Unexpected reviewer contents")
    app = root / APP
    for name in APP_MODES:
        protected(root / name)
    if files[PROFILE] != (root / PROFILE).read_bytes():
        raise ValueError("Changing provisioning profiles requires separate review")
    stage = Path(tempfile.mkdtemp(dir=root.parent, prefix=".reviewer-upgrade-"))
    candidate = stage / APP
    for name, mode in APP_MODES.items():
        path = stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write(path, files[name], mode)
        for parent in path.parents:
            if parent == stage:
                break
            parent.chmod(0o755)

    def verify(path):
        run("/usr/bin/codesign", "--verify", "--strict", str(path))
        return run("/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", str(path)).stdout

    if verify(candidate) != verify(app):
        raise ValueError("Reviewer entitlements differ")
    previous = stage / "previous.app"
    app.rename(previous)
    try:
        candidate.rename(app)
        verify(app)
    except BaseException:
        if app.exists():
            app.rename(candidate)
        previous.rename(app)
        raise
    return str(previous)


def upgrade_policy(spec, source):
    uid = int(os.environ["SUDO_UID"])
    if (
        sys.platform != "darwin"
        or os.getuid()
        or os.geteuid()
        or uid < 501
        or os.stat("/dev/console").st_uid != uid
    ):
        raise PermissionError("Use the original console administrator")
    os.umask(0o077)
    mid = str(uuid.UUID(spec["target"]))
    destination = spec["role"] == "destination"
    root = BASE if destination else BASE.parent / mid
    protected(root / "enrollment.json")
    with (root / (".trial" if destination else "enrollment.json")).open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raw = (root / "enrollment.json").read_bytes()
        enrollment = json.loads(raw)
        if (
            digest(raw) != spec["enrollment"]
            or enrollment["machine_id"] != mid
            or enrollment["approver_uid"] != uid
            or enrollment["command_policy"] != "id-only"
            or enrollment["signing_key_id"] != "human"
            or enrollment["machine_name"] != spec["name"]
        ):
            raise ValueError("Pairing or scope changed")
        expected = {"mac-console"} if destination else set(APP_MODES)
        if set(spec["pins"]) != expected:
            raise ValueError("Unexpected upgrade files")
        files = read_inputs(source, spec["pins"])
        result = dict(target=mid, role=spec["role"], execution_requested=False)
        if destination:
            for name in ("mac-console", "renew.py", "policy.json", "broker.plist", "agent.plist", ".trial"):
                protected(BASE / name)
            db = STATE / str(uid) / "state.sqlite3"
            protected(db)
            policy = json.loads((BASE / "policy.json").read_bytes())
            if (
                lock.read().decode() != mid
                or policy["config"]["machine_id"] != mid
                or policy["config"]["approver_uid"] != uid
                or time.time() + 120 >= policy["authorized_until"]
                or os.uname().nodename != spec["name"]
                or (BASE / "adapter.json").exists()
            ):
                raise ValueError("Wrong or expired destination")
            old = {name: digest((BASE / name).read_bytes()) for name in ("mac-console", "renew.py")}
            if old["mac-console"] != spec["previous"]:
                raise ValueError("Broker changed since staging")
            files["renew.py"] = repin(
                (BASE / "renew.py").read_bytes(), mid, old["mac-console"], spec["pins"]["mac-console"]
            )
            audit = swap(
                old, files, db, STATE / "ipc" / str(uid), policy["authorized_until"], policy_upgrade=True
            )
            result.update(audit_rows_before=audit[0], services_restarted=True)
        else:
            if digest((root / APP / "Contents/MacOS/sudo-relay").read_bytes()) != spec["previous"]:
                raise ValueError("Installed reviewer changed")
            result["backup"] = replace_reviewer(root, files)
        print(json.dumps(dict(result, updated=True), indent=2))
