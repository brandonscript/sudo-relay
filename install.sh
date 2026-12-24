#!/bin/sh
# Install only the user CLI from a reviewed checkout or release.
set -eu
private=no
if [ "${1:-}" = --private ]; then private=yes; shift; fi
case "${1:-}" in
  -h|--help) echo "Usage: sh install.sh [--private] [--upgrade|--uninstall]"; exit 0 ;;
  ''|--upgrade|--uninstall) ;;
  *) echo "Unknown operation" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2
[ "$(id -u)" != 0 ] || { echo "Run without sudo" >&2; exit 1; }
[ -f "$0" ] || { echo "Save and review install.sh before running it" >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python 3.8+ at /usr/bin/python3" >&2; exit 1; }
exec /usr/bin/python3 -I - "$0" "${1:-install}" "$private" <<'PY'
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile

if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or later required")
if os.geteuid() == 0:
    sys.exit("Run without sudo")

os.umask(0o077)
base = Path(sys.argv[1]).resolve().parent
operation = sys.argv[2]
digest = "SOURCE_TREE"
embedded = None
home = Path.home()
if not home.is_absolute():
    sys.exit("Absolute HOME required")
prefix = home / (".sudo-relay-cli" if sys.argv[3] == "yes" else ".local")
directory = prefix / "bin"
target = directory / "sudo-relay"
for path in (home, prefix, directory):
    if operation == "--uninstall" and not os.path.lexists(path):
        sys.exit(0)
    if not path.exists() and operation != "--uninstall":
        path.mkdir(mode=0o755)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        sys.exit("Expected a user-owned directory without group or other write access: " + str(path))

def checksum(data):
    return hashlib.sha256(data).hexdigest()

exists = os.path.lexists(target)
if exists:
    info = target.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o022:
        sys.exit("Refusing to replace an unsafe file")
    body, marker, saved = target.read_bytes().rpartition(b"\n# sudo-relay install sha256 ")
    if not marker or saved != (checksum(body) + "\n").encode():
        sys.exit("Existing CLI is unmanaged or modified. Preserve it and review manually.")
if operation == "--uninstall":
    if exists:
        target.unlink()
    print("CLI removed. Pairings and services unchanged.")
    sys.exit(0)
payload = embedded if embedded is not None else (base / "packaging/sudo-relay").read_bytes()
if digest != "SOURCE_TREE" and checksum(payload) != digest:
    sys.exit("CLI checksum mismatch")
if not payload.startswith(b"#!/usr/bin/python3 -I\n# sudo-relay user CLI\n"):
    sys.exit("Unexpected CLI format")
compile(payload, "sudo-relay", "exec")
if exists and payload != body and operation != "--upgrade":
    sys.exit("A different version is installed. Review it before using --upgrade.")
with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
    staged = Path(temp.name)
    try:
        temp.write(payload + b"\n# sudo-relay install sha256 " + checksum(payload).encode() + b"\n")
        temp.flush()
        os.fchmod(temp.fileno(), 0o755)
        os.fsync(temp.fileno())
        if not os.access(staged, os.X_OK):
            sys.exit("This filesystem blocks execution. Choose an executable home directory.")
        if exists:
            os.replace(staged, target)
        else:
            os.link(staged, target)
    finally:
        staged.unlink(missing_ok=True)
print("Installed", target)
print('Run "$HOME/' + prefix.name + '/bin/sudo-relay" doctor to check this machine.')
PY
