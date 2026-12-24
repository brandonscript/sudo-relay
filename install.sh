#!/bin/sh
# Install only the user CLI from a reviewed checkout or release.
set -eu
private=no
if [ "${1:-}" = --private ]; then private=yes; shift; fi
with_origin=no
if [ "${1:-}" = --with-origin ]; then with_origin=yes; shift; fi
case "${1:-}" in
  -h|--help) echo "Usage: sh install.sh [--private] [--with-origin] [--upgrade|--uninstall]"; exit 0 ;;
  ''|--upgrade|--uninstall) ;;
  *) echo "Unknown operation" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2
[ "$(id -u)" != 0 ] || { echo "Run without sudo" >&2; exit 1; }
[ -f "$0" ] || { echo "Save and review install.sh before running it" >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python 3.8+ at /usr/bin/python3" >&2; exit 1; }
exec /usr/bin/python3 -I - "$0" "${1:-install}" "$private" "$with_origin" <<'PY'
import hashlib
import subprocess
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
helper = directory / "sudo-relay-origin"
managed = False
if exists:
    marker = b"\n# managed origin sha256 "
    if marker in body:
        body, _, expected = body.rpartition(marker)
        info = helper.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o022 or checksum(helper.read_bytes()).encode() != expected):
            sys.exit("Origin helper changed. Refusing to overwrite or remove it.")
        managed = True
if operation == "--uninstall":
    if managed:
        helper.unlink()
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
def stage(path, data, replace):
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
        staged = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fchmod(temp.fileno(), 0o755)
            os.fsync(temp.fileno())
            if not os.access(staged, os.X_OK):
                sys.exit("Choose an executable home directory.")
            if replace:
                os.replace(staged, path)
            else:
                os.link(staged, path)
        finally:
            staged.unlink(missing_ok=True)

build = sys.argv[4] == "yes" or managed
if build:
    if not managed and os.path.lexists(helper):
        sys.exit("Unmanaged origin helper. Refusing to replace it.")
    manifest = base / "packaging/origin/Cargo.toml"
    if embedded is not None or not manifest.is_file():
        sys.exit("Use the verified release archive to install or upgrade the origin helper.")
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path",
                        str(manifest), "--target-dir", work], cwd=base, check=True)
        binary = (Path(work) / "release/sudo-relay-origin").read_bytes()
    payload += b"\n# managed origin sha256 " + checksum(binary).encode()
    previous = helper.read_bytes() if managed else None
    stage(helper, binary, managed)
try:
    stage(target, payload + b"\n# sudo-relay install sha256 " + checksum(payload).encode() + b"\n", exists)
except BaseException:
    if build:
        if managed:
            stage(helper, previous, True)
        else:
            helper.unlink()
    raise
print("Installed", target)
print('Run "$HOME/' + prefix.name + '/bin/sudo-relay" doctor to check this machine.')
PY
