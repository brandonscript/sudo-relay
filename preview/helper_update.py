"""Replace one verified trial helper without loading any target Python code."""

import fcntl
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile


def snapshot(path, owner):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        st = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != owner
            or st.st_nlink != 1
            or st.st_mode & 0o022
            or st.st_size > 1048576
        ):
            raise PermissionError("Unexpected file ownership, type, or mode")
        return source.read()


def update(root, candidate, previous, owner=0):
    target = root / "renew.py"
    if not candidate or len(candidate) > 1048576:
        raise ValueError("Invalid helper size")
    compile(candidate, "renew.py", "exec")
    with tempfile.NamedTemporaryFile(dir=root) as stage:
        stage.write(candidate)
        stage.flush()
        os.fchmod(stage.fileno(), 0o644)
        os.fsync(stage.fileno())
        if previous == "absent":
            os.link(stage.name, target)
            return
        before = snapshot(target, owner)
        if hashlib.sha256(before).hexdigest() != previous:
            raise ValueError("Installed helper changed")
        if before == candidate:
            return
        backup = root / ("renew-before-" + previous + ".bak")
        if not os.path.lexists(backup):
            with backup.open("xb") as saved:
                saved.write(before)
                saved.flush()
                os.fsync(saved.fileno())
        elif snapshot(backup, owner) != before:
            raise ValueError("Unexpected recovery copy")
        replacement = root / (".renew-" + os.urandom(12).hex())
        os.link(stage.name, replacement)
        try:
            os.replace(replacement, target)
        finally:
            replacement.unlink(missing_ok=True)


def main(machine, uid, expected, previous):
    root = Path("/Library/Application Support/sudo-relay/mac-console")
    if (
        sys.platform != "darwin"
        or os.getuid()
        or os.geteuid()
        or int(uid) < 501
        or os.getenv("SUDO_UID") != uid
        or os.stat("/dev/console").st_uid != int(uid)
    ):
        raise PermissionError("Use the original console administrator")
    os.umask(0o077)
    for path in (root, *root.parents):
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise PermissionError("Unsafe installation directory")
    marker = root / ".trial"
    with marker.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (
            not os.path.samestat(marker.lstat(), os.fstat(lock.fileno()))
            or snapshot(marker, 0) != machine.encode()
        ):
            raise ValueError("Trial changed")
        data = snapshot(Path("renew.py"), int(uid))
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Helper changed")
        update(root, data, previous)
    print("Renewal helper ready. Authorization unchanged.")


if __name__ == "__main__":
    main(*sys.argv[1:])
