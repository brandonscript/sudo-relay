"""Prepare separate Mac roles from a reviewed checkout using pinned SSH and the console user's signer."""

import base64, hashlib, json, os, re, runpy, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "preview"))
from package_remote_mac import build
from mac_trial_admin import BASE

CLI = runpy.run_path(str(ROOT / "packaging/sudo-relay"))
SSH = [
    "/usr/bin/ssh",
    "-T",
    "-oBatchMode=yes",
    "-oStrictHostKeyChecking=yes",
    "-oClearAllForwardings=yes",
    "-oForwardAgent=no",
    "-oControlPath=none",
    "-oConnectTimeout=15",
    "-oPermitLocalCommand=no",
]
REMOTE = 'exec "$HOME/.sudo-relay-cli/bin/sudo-relay" setup '


def identity(host):
    config = subprocess.check_output([*SSH, "-G", host], text=True, timeout=20)
    agent = {
        tuple(line.split()[:2])
        for line in subprocess.check_output(["/usr/bin/ssh-add", "-L"], text=True, timeout=10).splitlines()
    }
    keys = set()
    for line in config.splitlines():
        if not line.startswith("identityfile "):
            continue
        path = Path(line.split(" ", 1)[1]).expanduser()
        if path.suffix != ".pub":
            path = Path(str(path) + ".pub")
        if not path.is_file():
            continue
        key = tuple(path.read_text().split()[:2])
        if key in agent and key[0] in ("ssh-ed25519", "ssh-rsa"):
            keys.add(key)
    if len(keys) != 1:
        raise ValueError("Configure one SSH IdentityFile whose public key is available in your agent")
    return " ".join(keys.pop())


def route(host, work):
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host):
        raise ValueError("Invalid SSH host")
    key = identity(host)
    facts = json.loads(subprocess.check_output([*SSH, host, REMOTE + "--describe-mac --json"], timeout=40))
    if (
        set(facts) != set("host hostkey uid number account".split())
        or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9-]{0,62}", facts["host"])
        or not re.fullmatch("[a-zA-Z0-9_.][a-zA-Z0-9._-]*", facts["account"])
    ):
        raise ValueError("Unexpected remote Mac identity")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", facts["hostkey"]):
        raise ValueError("Invalid SSH host key")
    known = work / "known_hosts"
    known.write_text("sudo-relay-mac " + facts["hostkey"] + "\n")
    pub = work / "identity.pub"
    pub.write_text(key + "\n")
    cmd = SSH + [
        "-F",
        "/dev/null",
        "-oIdentitiesOnly=yes",
        "-oHostKeyAlias=sudo-relay-mac",
        "-oGlobalKnownHostsFile=/dev/null",
        '-oUserKnownHostsFile="' + str(known) + '"',
        "-i",
        str(pub),
        facts["account"] + "@" + facts["host"] + ".local",
    ]
    if json.loads(subprocess.check_output([*cmd, REMOTE + "--describe-mac --json"], timeout=40)) != facts:
        raise ValueError("Pinned SSH route disagrees with the requested host")
    return cmd, dict(facts, public=key)


def contents(folder):
    return {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def prepare(host):
    if sys.platform != "darwin" or os.getuid() < 501 or os.getuid() != os.stat("/dev/console").st_uid:
        raise PermissionError("Use your ordinary Mac console account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cmd, facts = route(host, work)
        targets = [
            x["target"]
            for x in CLI["inventory"](False)
            if "mcp" in x and (BASE.parent / x["target"] / "sudo-relay.app").is_dir()
        ]
        if len(targets) < 2:
            raise ValueError("Two existing reviewer installations are required for this development build")
        subprocess.run(
            ["/usr/bin/codesign", "-d", "--extract-certificates", str(BASE / "sudo-relay.app")],
            cwd=work,
            check=True,
        )
        cert = hashlib.sha1((work / "codesign0").read_bytes()).hexdigest()
        print("Destination", facts["host"], facts["account"], "UID", facts["uid"], flush=True)
        CLI["confirm"]("Build and sign a reviewer for this Mac?")
        subprocess.run(
            ["/bin/sh", "preview/build-mac-review.sh"],
            cwd=ROOT,
            env=dict(os.environ, SUDO_RELAY_BUILD_OUTPUT=tmp, TMPDIR=tmp),
            check=True,
        )
        (archive,) = work.glob("sudo-relay-mac-review-*.zip")
        out = build(
            archive,
            hashlib.sha256(archive.read_bytes()).hexdigest(),
            targets,
            cert,
            destination=work,
            **facts,
        )
        local = CLI["save_mac_role"](contents(out / (out.name + "-approver")), "approver")
        destination = contents(out / (out.name + "-destination"))
        message = json.dumps(
            {k: base64.b64encode(v).decode("ascii") for k, v in destination.items()}
        ).encode()
        reply = json.loads(
            subprocess.check_output([*cmd, REMOTE + "--receive-mac --json"], input=message, timeout=120)
        )
        if (
            reply["sha256"] != hashlib.sha256(destination["manifest.json"]).hexdigest()
            or reply["target"] != local["target"]
        ):
            raise ValueError("Destination receipt disagrees with the signed setup. Do not install.")
        print("Approver setup SHA-256", local["sha256"])
        print("Destination setup SHA-256", reply["sha256"])
        print("On each Mac run sudo-relay setup --install-mac", facts["host"], "--apply")


if __name__ == "__main__":
    prepare(sys.argv[1])
