"""Renew only the deadline of a pinned, ID-only console trial."""

if __name__ != "__main__":
    from mac_trial_admin import (
        BASE,
        STATE,
        OLD,
        protected,
        service_loaded,
        read_inputs,
        run,
        os,
        sys,
        time,
        json,
        stat,
        digest,
    )
    from mac_trial_refresh import check_idle, start_service, stop_service, ORDER, fcntl, tempfile


def renewed(files, plan, now, deadline):
    p = json.loads(files["policy.json"])
    e = json.loads(files["enrollment.json"])
    if not (
        p["authorized_until"] == plan["expires"]
        and max(plan["expires"], now + 120) < deadline <= now + 30 * 86400
        and p["config"]["machine_id"] == e["machine_id"] == plan["machine"]
        and p["config"]["approver_uid"] == e["approver_uid"] == plan["uid"]
        and p["sponsor"] == e["account"] == plan["account"]
        and p["key_id"] == e["signing_key_id"] == "human"
        and e["command_policy"] == "id-only"
        and e["purpose"] == "mac-console-v1"
    ):
        raise ValueError("Expected biometric ID-only trial and a future deadline within 30 days")
    p["authorized_until"] = deadline
    return json.dumps(p, indent=2).encode()


def renew(plan, deadline):
    uid = plan["uid"]
    if (
        sys.platform != "darwin"
        or os.getuid()
        or os.geteuid()
        or uid < 501
        or os.environ.get("SUDO_UID") != str(uid)
        or os.stat("/dev/console").st_uid != uid
    ):
        raise PermissionError("Use the original console administrator")
    os.umask(0o077)
    db = STATE / str(uid) / "state.sqlite3"
    ipc = STATE / "ipc" / str(uid)
    remote = plan.get("destination_only") is True
    if not remote:
        protected(OLD)
    marker = ".registered" if (BASE / ".registered").exists() else ".trial"
    for path in [db, BASE / marker, STATE / marker, *(BASE / n for n in plan["pins"])]:
        protected(path)
    with (BASE / marker).open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any((d / marker).read_text() != plan["machine"] for d in (BASE, STATE)):
            raise ValueError("Wrong trial")
        if not remote and (
            digest(OLD.read_bytes()) != plan["old"] or stat.S_IMODE(OLD.stat().st_mode) != 0o600
        ):
            raise ValueError("Legacy adapter changed")
        files = read_inputs(BASE, plan["pins"])
        new = renewed(files, plan, int(time.time()), deadline)
        if not remote:
            run("/usr/bin/codesign", "--verify", "--strict", str(BASE / "sudo-relay.app"))
        audit = check_idle(db)
        loaded = [r for r in ORDER if service_loaded(r)]
        policy = BASE / "policy.json"
        backup = BASE / ("previous-" + str(plan["expires"]) + ".json")
        with tempfile.NamedTemporaryFile(dir=BASE, delete=False) as tmp:
            tmp.write(new)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
        changed = False
        try:
            for r in reversed(loaded):
                stop_service(r)
            if check_idle(db) != audit or policy.read_bytes() != files["policy.json"]:
                raise ValueError("Trial changed")
            os.link(policy, backup)
            os.replace(tmp.name, policy)
            changed = True
            for r in ORDER:
                start_service(r, ipc)
        except BaseException:
            if changed:
                for r in reversed(ORDER):
                    stop_service(r)
                os.replace(backup, policy)
            for r in loaded:
                if not service_loaded(r):
                    start_service(r, ipc)
            raise
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)
        print(json.dumps(dict(renewed=True, authorized_until=deadline, execution_requested=False), indent=2))
