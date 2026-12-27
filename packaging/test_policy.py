import io
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

cli = runpy.run_path(str(Path(__file__).with_name("sudo-relay")))
g = cli["command_policy"].__globals__
sample = """default: deny
allow:
  - command: /usr/bin/id
    args: ["-u"]
deny:
  - command: /usr/bin/su
    args: any
"""
rules = cli["parse_policy"](sample)
empty = dict(default="deny", allow=[], deny=[])


class PolicyTest(unittest.TestCase):
    def test_canonical_mac_plan(self):
        plan = {
            "access_revision": 2,
            "issued": 1700000000,
            "machine_id": "12345678-1234-4234-8234-123456789abc",
            "previous": "",
            "revision": 1,
            "rules": {"allow": [{"args": ["-u"], "command": "/usr/bin/id"}], "default": "deny", "deny": []},
        }
        self.assertEqual(
            cli["policy_hash"](plan), "63f26161f52e7d7b2efb28e28803f0b9db1025115156473b3f2a07f9a5e46f85"
        )

    def test_canonical(self):
        value = {
            "allow": [{"args": ["-u"], "command": "/usr/bin/id"}],
            "deny": [{"command": "/usr/bin/su", "args": "any"}],
            "default": "deny",
        }
        self.assertEqual(rules, value)
        self.assertEqual(cli["parse_policy"](json.dumps(value)), rules)
        self.assertEqual(cli["policy_hash"](rules), cli["policy_hash"](value))
        self.assertEqual(cli["parse_policy"]("default: deny\nallow: []\ndeny: []"), empty)
        self.assertEqual(cli["parse_policy"]("# ignored\n" + sample), rules)
        self.assertEqual(cli["parse_policy"](sample.replace('["-u"]', "[]"))["allow"][0]["args"], [])

    def test_strict(self):
        for text in [
            sample + "default: deny",
            sample + "other: []",
            sample.replace("deny", "allow", 1),
            sample.replace("any", "*alias"),
            sample.replace("any", "!!str any"),
            sample.replace("/usr/bin", "../bin"),
            sample.replace("any", "yes"),
            sample.replace('"-u"', "true"),
            sample.replace("args: any", ""),
            sample.replace("args: any", "args: any\n    args: []"),
            sample.replace("any", "[null]"),
            sample.replace("any", "[1]"),
            sample.replace("any", "[false]"),
            sample.replace("any", '["\\u001b"]'),
            '{"default":"deny","allow":[],"allow":[],"deny":[]}',
            sample.replace("/usr/bin/su", "/usr/../su"),
        ]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                cli["parse_policy"](text)
        with self.assertRaises(ValueError):
            cli["parse_policy"](sample, True)

    def test_restrict(self):
        restrict = cli["policy_restricts"]
        self.assertFalse(restrict(None, rules))
        self.assertTrue(restrict(None, empty))
        self.assertFalse(restrict(rules, dict(rules, deny=[])))
        self.assertTrue(restrict(rules, dict(rules, allow=[])))
        wide = cli["parse_policy"](sample.replace('["-u"]', "any"))
        self.assertFalse(restrict(rules, wide))
        self.assertTrue(restrict(wide, rules))

    def test_draft_cannot_apply(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(g, manage_access=lambda *_: self.fail("admin")),
        ):
            path = Path(tmp) / "config.yaml"
            path.write_text(sample)
            with patch.object(Path, "home", return_value=Path(tmp)):
                out = cli["command_policy"](
                    SimpleNamespace(operation="validate", file=path, value=None, local=False)
                )
                self.assertEqual(out["rules"], rules)

    def test_rollback_and_history(self):
        data = dict(machine_id="m", access_revision=3, entries=[])

        def append(r):
            entries = data["entries"]
            plan = dict(
                previous=cli["policy_hash"](entries[-1]) if entries else "",
                machine_id="m",
                revision=len(entries) + 1,
                rules=r,
            )
            entries.append(
                dict(change=dict(plan=plan, signature="", device=""), time=10, administrator="501")
            )

        append(rules)
        append(empty)
        args = SimpleNamespace(operation="rollback", value="1", file=None, local=False)
        with (
            patch.dict(g, manage_access=lambda op: data, confirm=lambda *_: None),
            patch.dict(g, policy_review=unittest.mock.Mock(side_effect=ValueError("no signature"))),
            patch("sys.stdout", io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "no signature"):
                cli["command_policy"](args)
            self.assertEqual(g["policy_review"].call_args.args[0]["revision"], 3)
        data["entries"][0]["administrator"] = "changed"
        with self.assertRaises(ValueError):
            cli["policy_log"](data)

    def test_local_forward_delivers_only_the_proposed_plan(self):
        import os
        import time
        import subprocess
        import sys
        from concurrent.futures import ThreadPoolExecutor

        plan = dict(machine_id="m", issued=int(time.time()), revision=2, rules=rules)
        with tempfile.TemporaryDirectory(dir="/tmp") as d, patch.object(Path, "home", return_value=Path(d)):
            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(cli["policy_review"], plan)
                path = Path(d) / ".sudo-relay-cli/policy.sock"
                for _ in range(100):
                    if path.exists() or pending.done():
                        break
                    time.sleep(0.01)
                response = {"device": "fixture", "signature": "invalid"}
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-IB",
                        str(Path(__file__).with_name("sudo-relay")),
                        "policy",
                        "forward",
                    ],
                    env=dict(os.environ, HOME=d),
                    input=json.dumps(response) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout.splitlines()[0]), plan)
                self.assertEqual(pending.result(timeout=2), response)
                self.assertFalse(path.exists())

    def test_mac_upgrade_checks_the_exact_admin_payload(self):
        folder = Path(__file__).resolve().parent.parent / "preview"
        files = {name: (folder / name).read_bytes() for name in cli["MAC_POLICY_MODULES"]}
        code = cli["policy_modules"](files)
        scope = {"__name__": "__main__"}
        exec(compile(code, "policy-installer", "exec"), scope)
        self.assertTrue(callable(scope["upgrade_policy"]))
        files["mac_policy_upgrade.py"] += b" "
        with self.assertRaises(ValueError):
            cli["policy_modules"](files)

    def test_init_never_overwrites_a_draft(self):
        args = SimpleNamespace(operation="init", file=None, value=None, local=False)
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(Path, "home", return_value=Path(d)),
            patch.dict(g, manage_access=lambda *_: self.fail("admin")),
        ):
            rules = cli["command_policy"](args)["rules"]
            self.assertEqual(
                rules["allow"], [{"command": str(Path("/usr/bin/id").resolve()), "args": ["-u"]}]
            )
            with self.assertRaises(ValueError):
                cli["command_policy"](args)


class TerminalOutputTest(unittest.TestCase):
    def render(self, result, *args):
        output = io.StringIO()
        with patch.dict(g, dispatch=lambda _: result), patch("os.geteuid", return_value=501), \
                patch("sys.argv", ["sudo-relay", *args]), patch("sys.stdout", output):
            self.assertEqual(cli["main"](), 0)
        return output.getvalue()

    def test_install_receipt(self):
        spec = dict(role="destination", target="abc", name="Office")
        receipt = dict(role="destination", target="abc", updated=True, execution_requested=False,
                       services_restarted=True, audit_rows_before=2)
        result = cli["policy_install_result"](json.dumps(receipt), spec)
        args = ("policy", "install", "Office")
        self.assertEqual(self.render(result, *args), "Updated the broker for Office.\n")
        parsed = json.loads(self.render(result, *args, "--json"))
        for key, value in receipt.items():
            self.assertEqual(parsed[key], value)
        for changes in [dict(role="approver"), dict(target="other"), dict(services_restarted=False),
                        dict(execution_requested=True), dict(updated=False)]:
            with self.assertRaises(ValueError):
                cli["policy_install_result"](json.dumps(dict(receipt, **changes)), spec)
        with self.assertRaises(ValueError):
            cli["policy_install_result"](b"partial", spec)

    def test_already_installed(self):
        result = dict(role="destination", target="abc", name="Office", sha256="abc", installed=True)
        self.assertEqual(self.render(result, "policy", "install", "Office"), "The broker for Office is up to date.\n")

    def test_profile_warning_once(self):
        routes = [dict(device=d, state="ready", profile_state="unverified") for d in ("Office", "Laptop")]
        text = self.render(dict(routes=routes, note=""), "doctor")
        self.assertEqual(text.count("Run sudo-relay doctor"), 1)
