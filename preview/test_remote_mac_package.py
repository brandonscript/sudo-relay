from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import tempfile, uuid, json, hashlib, subprocess, sys
from mac_review_plan import plan
from package_renew_helper import helper
from package_remote_mac import stage


class RemoteMac(TestCase):
    def test_generated_helper_and_mismatched_target(self):
        machine = str(uuid.uuid4())
        spec = plan(501, 499, 499, "tester", 200, "human", machine, "p256-sha256:04" + "a" * 128, 100)
        files = {
            name: json.dumps(spec[name], indent=2).encode() for name in ("policy.json", "enrollment.json")
        }
        pins = {n: hashlib.sha256(v).hexdigest() for n, v in files.items()}
        code = helper(
            dict(uid=501, machine=machine, account="tester", expires=200, pins=pins, destination_only=True)
        )
        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "renew.py"
            script.write_bytes(code)
            proc = subprocess.run([sys.executable, "-I", script, "wrong", "200", "500"], capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b"Wrong target", proc.stderr)

    def test_installer_does_not_accept_replaced_payload(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "stage"
            stage(folder, {"payload.bin": b"approved"}, "destination", {})
            self.assertFalse(list(folder.glob("*.command")))
            self.assertFalse((folder / "setup.py").exists())
            pins = json.loads((folder / "manifest.json").read_text())["config"]["pins"]
            from mac_trial_admin import read_inputs

            self.assertEqual(read_inputs(folder / "payload", pins)["payload.bin"], b"approved")
            (folder / "payload/payload.bin").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                read_inputs(folder / "payload", pins)

    def test_separate_kits_and_additional_reviewer(self):
        import package_remote_mac as kits

        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            (home / "Downloads").mkdir()
            (home / "enrollment.json").write_text(json.dumps(dict(signing_key="p256-sha256:04" + "a" * 128)))
            snapshot = {
                n: b"fixture"
                for n in ("mac-console", "mcp-server", "approval.html", "mac_mcp.py", "mcp_bridge.py")
            }
            args = (
                home / "review.zip",
                "0" * 64,
                [str(uuid.uuid4())],
                "a" * 40,
                "Office-Mac",
                "tester",
                501,
                490,
                "ssh-ed25519 fixture",
                "ssh-ed25519 fixture",
            )
            with (
                patch.object(kits, "BASE", home),
                patch.object(Path, "home", return_value=home),
                patch.object(kits, "reviewed_files", return_value=snapshot),
                patch.object(
                    kits, "sign_review", return_value=({"candidate_expiry_utc": "fixture"}, snapshot)
                ),
            ):
                kits.build(*args)
                (destination,) = home.glob("Downloads/*/*-destination")
                (approver,) = home.glob("Downloads/*/*-approver")

                def enrollment(folder):
                    return json.loads((folder / "payload/enrollment.json").read_bytes())

                mid = enrollment(destination)["machine_id"]
                self.assertEqual(mid, enrollment(approver)["machine_id"])
                self.assertTrue((destination / "payload/renew.py").is_file())
                kits.build(*args, key_id="device-second", existing=mid)
                self.assertEqual(len(list(home.glob("Downloads/*/*-destination"))), 1)
                (second,) = [f for f in home.glob("Downloads/*/*-approver") if f != approver]
                self.assertEqual(enrollment(second)["machine_id"], mid)
                self.assertEqual(enrollment(second)["signing_key_id"], "device-second")

    def test_managed_roles_verify_both_sides_before_privileged_actions(self):
        from mac_onboard import CLI, contents
        import os, time, types

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            machine = str(uuid.uuid4())
            uid = os.getuid()
            config = dict(machine=machine, hostname="office", uid=uid, account="tester")
            info = dict(
                machine_id=machine,
                machine_name="office",
                account="tester",
                approver_uid=uid,
                command_policy="id-only",
            )
            globals_ = CLI["save_mac_role"].__globals__
            with (
                patch.dict(globals_, OS="Darwin"),
                patch.object(Path, "home", return_value=home),
                patch.object(os, "uname", return_value=types.SimpleNamespace(nodename="office")),
                patch.object(os, "stat", wraps=os.stat) as stat,
            ):
                orig = stat._mock_wraps
                stat.side_effect = lambda path, *a, **kw: orig(
                    tmp if str(path) == "/dev/console" else path, *a, **kw
                )
                for role in ("destination", "approver"):
                    if role == "destination":
                        config.update(
                            destination_only=True,
                            expires=int(time.time()) + 300,
                            number=499,
                            user_guid=str(uuid.uuid4()).upper(),
                            group_guid=str(uuid.uuid4()).upper(),
                        )
                        names = "mac-console mcp-server approval.html agent.plist broker.plist policy.json renew.py".split()
                    else:
                        machine = str(uuid.uuid4())
                        config = dict(machine=machine, hostname="office", uid=uid, account="tester")
                        info["machine_id"] = machine
                        names = "identity.pub known_hosts mac_mcp.py mcp_bridge.py adapter.json".split()
                        names.extend(
                            "sudo-relay.app/Contents/" + n
                            for n in "Info.plist PkgInfo MacOS/sudo-relay Resources/sudo-relay.icns _CodeSignature/CodeResources embedded.provisionprofile".split()
                        )
                    folder = home / role
                    stage(
                        folder,
                        {**dict.fromkeys(names, b"fixture"), "enrollment.json": json.dumps(info).encode()},
                        role,
                        config,
                    )
                    payload = contents(folder)
                    with self.assertRaises(ValueError):
                        CLI["save_mac_role"](dict(payload, **{"../escape": b"x"}), role)
                    with self.assertRaises(ValueError):
                        CLI["save_mac_role"](dict(payload, **{"mac_trial_admin.py": b"changed"}), role)
                    result = CLI["save_mac_role"](payload, role)
                    self.assertFalse(result["applied"])
                    saved = CLI["saved_mac"](machine)
                    with self.assertRaises(ValueError):
                        CLI["mac_bundle"](saved, "install", "f" * 64, True)
                    with patch.dict(globals_, confirm=lambda _: None), patch.object(subprocess, "run") as run:
                        CLI["mac_bundle"](saved, "install", result["sha256"], True)
                        argv = run.call_args[0][0]
                        self.assertEqual(argv[:5], ["/usr/bin/sudo", "-k", "/usr/bin/python3", "-IB", "-c"])
                        compile(argv[5], "<installer>", "exec")
                    (saved / "payload/enrollment.json").write_bytes(b"changed")
                    with self.assertRaises(ValueError):
                        CLI["mac_bundle"](saved, "install", result["sha256"], True)
