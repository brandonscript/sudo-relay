import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from release import BASE, ROOT, build, main_alpha

CLI = ROOT / "packaging/sudo-relay"


class Packaging(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="sudo relay ")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.archive = build(self.base / "release")
        with tarfile.open(self.archive) as tar:
            tar.extractall(self.base, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
        self.cwd = self.base / self.archive.name[:-7]
        self.exe = self.base / ".local/bin/sudo-relay"

    def install(self, *args, success=True):
        proc = subprocess.run(["sh", "install.sh", *args], cwd=self.cwd,
                              env=dict(os.environ, HOME=str(self.base),
                                       CARGO_HOME=os.getenv("CARGO_HOME",str(Path.home()/".cargo")),
                                       RUSTUP_HOME=os.getenv("RUSTUP_HOME",str(Path.home()/".rustup"))), capture_output=True)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)

    def test_brew_upgrade_preview(self):
        from types import SimpleNamespace
        upgrade = runpy.run_path(str(CLI))["upgrade"]
        exe = self.base/"Cellar/sudo-relay/0.1/bin/sudo-relay"
        with patch.dict(upgrade.__globals__,__file__=str(exe)),patch("subprocess.run",side_effect=AssertionError):
            result=upgrade(SimpleNamespace(archive=None,sha256=None,apply=False))
            self.assertEqual(result["command"],[str(self.base/"bin/brew"),"upgrade","brandonscript/tap/sudo-relay"])

    def test_upgrade_archive(self):
        read = runpy.run_path(str(CLI))["upgrade_archive"]
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        version,files = read(self.archive,digest,"0.1.0-alpha.2")
        self.assertEqual(files["packaging/sudo-relay"],CLI.read_bytes())
        with self.assertRaises(ValueError): read(self.archive,digest,version)
        with self.assertRaises(ValueError): read(self.archive,"0"*64,"0.1.0-alpha.2")
        with tarfile.open(self.archive,"w:gz") as tar:
            tar.addfile(tarfile.TarInfo("../escape"))
        with self.assertRaises(ValueError):
            read(self.archive, hashlib.sha256(self.archive.read_bytes()).hexdigest(),"0.1.0-alpha.2")
        self.assertFalse((self.base/"escape").exists())

    def test_main_alpha(self):
        for history, number in [(["a", BASE], 3), (["b", "a", BASE], 4)]:
            with patch("subprocess.check_output", return_value="\n".join(history)):
                self.assertEqual(main_alpha(), number)
        with patch("subprocess.check_output", return_value="shallow"):
            with self.assertRaises(ValueError):
                main_alpha()

    def test_next_alpha_matches_archive_and_installer(self):
        archive = build(self.base / "next", 10)
        read = runpy.run_path(str(CLI))["upgrade_archive"]
        version, files = read(archive, hashlib.sha256(archive.read_bytes()).hexdigest(), "0.1.0-alpha.9")
        self.assertEqual(version, "0.1.0-alpha.10")
        self.assertIn(version, (archive.parent / "Formula/sudo-relay.rb").read_text())
        self.assertIn(version, (archive.parent / "install.sh").read_text())
        self.assertIn(hashlib.sha256(files["packaging/sudo-relay"]).hexdigest().encode(), files["install.sh"])

    def test_reproducible(self):
        self.assertEqual(self.archive.read_bytes(), build(self.base / "second").read_bytes())
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.assertIn(digest, (self.archive.parent / "Formula/sudo-relay.rb").read_text())
        self.assertIn(digest, Path(str(self.archive) + ".sha256").read_text())

    def test_foreign_helper(self):
        self.install()
        helper = self.exe.with_name("sudo-relay-origin")
        helper.write_bytes(b"existing")
        self.install("--with-origin", "--upgrade", success=False)
        self.install("--uninstall")
        self.assertEqual(helper.read_bytes(), b"existing")

    @unittest.skipUnless(os.getenv("SR_TEST_ORIGIN"), "set SR_TEST_ORIGIN for the archive build")
    def test_signed_origin_lifecycle(self):
        self.install()
        self.install("--with-origin", "--upgrade")
        helper = self.exe.with_name("sudo-relay-origin")
        key = self.base / "testing.key"
        def public(op):
            return json.loads(subprocess.check_output([self.exe, "origin", op, "--key", str(key), "--json"]))["public_key"]
        value = public("generate")
        self.assertEqual(len(value),64)
        self.assertEqual(public("public"),value)
        self.install("--upgrade")
        self.assertEqual(public("public"),value)
        original=helper.read_bytes()
        helper.write_bytes(b"changed")
        self.install("--uninstall",success=False)
        self.assertTrue(self.exe.exists())
        helper.write_bytes(original)
        self.install("--uninstall")
        self.assertFalse(helper.exists())
        self.assertTrue(key.exists())

    def test_lifecycle(self):
        self.install()
        self.install()
        self.assertEqual(subprocess.check_output([self.exe, "--version"]),
                         subprocess.check_output([CLI, "--version"]))
        old = CLI.read_bytes().replace(b"alpha.3", b"alpha.2")
        self.exe.write_bytes(old + b"\n# sudo-relay install sha256 " + hashlib.sha256(old).hexdigest().encode() + b"\n")
        self.install(success=False)
        self.install("--upgrade")
        self.assertTrue(self.exe.read_bytes().startswith(CLI.read_bytes()))
        self.install("--uninstall")
        self.assertFalse(self.exe.exists())

    def test_private_standalone(self):
        self.cwd = self.archive.parent
        local = self.base / ".local"
        local.mkdir()
        local.chmod(0o777)
        self.install(success=False)
        self.install("--private")
        exe = self.base / ".sudo-relay-cli/bin/sudo-relay"
        self.assertEqual(subprocess.check_output([exe, "--version"]), subprocess.check_output([CLI, "--version"]))
        self.install("--private", "--uninstall")
        self.assertFalse(exe.exists())
        self.assertEqual(local.stat().st_mode & 0o777, 0o777)

    def test_tamper(self):
        self.install()
        original = self.exe.read_bytes()
        (self.cwd / "packaging/sudo-relay").write_bytes(CLI.read_bytes() + b"# changed")
        self.install("--upgrade", success=False)
        self.assertEqual(self.exe.read_bytes(), original)

    def test_foreign_file_and_symlink(self):
        self.exe.parent.mkdir(parents=True)
        self.exe.write_text("other")
        self.install("--uninstall", success=False)
        self.install("--upgrade", success=False)
        self.assertEqual(self.exe.read_text(), "other")
        self.exe.unlink()
        self.exe.symlink_to(self.archive)
        self.install("--upgrade", success=False)
        self.install("--uninstall", success=False)
        self.assertTrue(self.exe.is_symlink())

    def test_cli_errors_are_json(self):
        for args in (["setup", "--target", "../x"], ["setup", "--keys", ".", "--physical-host"],
                     ["uninstall"], ["pair", "bad"], ["setup", "--route", "foo,exec"]):
            result = subprocess.run([CLI, "--json", *args], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(json.loads(result.stdout)["ok"])

    def test_plans_do_not_execute(self):
        main = runpy.run_path(str(CLI))["main"]
        for action, expected in ((["pair", "p256-sha256:04" + "ab"*64], "pair"),
                                 (["unpair"], "revoke"), (["uninstall", "--destination"], "remove")):
            with patch.dict(main.__globals__, OS="Linux", protected=lambda p: None), \
                    patch.object(sys, "argv", ["sudo-relay", "--json", *action]), \
                    patch("subprocess.run", side_effect=AssertionError), patch("builtins.print") as output:
                self.assertEqual(main(), 0)
                result = json.loads(output.call_args.args[0])
                self.assertEqual(result["mode"], "review")
                self.assertEqual(result["command"][4], expected)

    def test_channel_roles(self):
        cli = runpy.run_path(str(CLI))
        with patch.dict(cli["keys"].__globals__, OS="Darwin"):
            result = cli["keys"](self.base)
        folder = Path(result["directory"])
        pub = cli["transport_keys"](folder)
        self.assertNotEqual(pub[0], pub[1])
        for role in ("agent", "review"):
            fingerprint = subprocess.check_output(["/usr/bin/ssh-keygen", "-lf", folder / (role + ".pub")]).split()[1]
            self.assertEqual(fingerprint.decode(), result["fingerprints"][role])
        (folder / "agent.pub").write_text(pub[1])
        with self.assertRaises(ValueError):
            cli["transport_keys"](folder)

    def test_vm_checkout_rejects_unavailable_options(self):
        main = runpy.run_path(str(CLI))["main"]
        for name in main.__globals__["DESTINATION_FILES"]:
            path = self.cwd / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        for extra in ([], ["--physical-host"], ["--dsm-plan", "plan"], ["--authorized-until", "2099-01-01T00:00:00Z"]):
            args = ["cli", "setup", "--source", str(self.cwd), "--json", *extra]
            with patch.dict(main.__globals__, OS="Linux"), patch.object(sys, "argv", args), \
                    patch("subprocess.run", side_effect=AssertionError), patch("builtins.print") as output:
                self.assertEqual(main(), 2 if extra else 0)
                result = json.loads(output.call_args.args[0])
                if extra:
                    self.assertNotIn("command", result)
                else:
                    self.assertEqual(result["command"][4:], ["install"])

    def test_ubuntu_and_dsm(self):
        main = runpy.run_path(str(CLI))["main"]
        files = main.__globals__
        for name in files["DESTINATION_FILES"] + files["EXTENDED_FILES"] + files["DSM_FILES"]:
            file = self.cwd / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.touch()
        def public_key(value):
            data = bytes.fromhex("0000000b7373682d6564323535313900000020") + value * 32
            return "ssh-ed25519 " + base64.b64encode(data).decode()
        (self.cwd / "plan.json").write_text(json.dumps(dict(
            identity_manifest=dict(probe_only=True, sponsor_uid=os.getuid()),
            agent_transport_public_key=public_key(b"a"), review_transport_public_key=public_key(b"b"),
            approval_public_key="p256-sha256:04" + "ab"*64)))
        for extra, expected in (([], ["install"]), (["--physical-host"], ["install", "--physical-host"]),
                                (["--dsm-plan", str(self.cwd / "plan.json")], ["install-dsm", str(self.cwd / "plan.json")])):
            deadline = ["--authorized-until", "2099-01-01T00:00:00Z"]
            args = ["cli", "setup", "--source", str(self.cwd), "--json", *extra, *deadline]
            with patch.dict(main.__globals__, OS="Linux"), patch.object(sys, "argv", args), \
                    patch("subprocess.run", side_effect=AssertionError), patch("builtins.print") as output:
                self.assertEqual(main(), 0)
                self.assertEqual(json.loads(output.call_args.args[0])["command"][4:], expected + deadline)

    def test_expired_mac_has_no_mcp_config(self):
        read = runpy.run_path(str(CLI))["mac_target"]
        target = "01234567-1234-1234-1234-123456789abc"
        location = self.cwd / "mac-console"
        location.mkdir()
        (location / "enrollment.json").write_text(json.dumps(dict(machine_id=target, machine_name="Mac", approver_uid=os.getuid())))
        (location / "policy.json").write_text(json.dumps(dict(config=dict(machine_id=target), authorized_until=123)))
        with patch.dict(read.__globals__, protected=lambda p: None):
            result = read(location, False)
        self.assertEqual(result["state"], "expired")
        self.assertNotIn("mcp", result)


if __name__ == "__main__":
    unittest.main()
