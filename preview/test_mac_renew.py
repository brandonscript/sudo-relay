import json, unittest
from mac_renew import renewed


class Renewal(unittest.TestCase):
    def test_deadlines_and_pins(self):
        plan = dict(account="tester", machine="one", uid=501, expires=100)
        p = dict(
            authorized_until=100,
            sponsor="tester",
            key_id="human",
            config=dict(machine_id="one", approver_uid=501),
        )
        e = dict(
            account="tester",
            signing_key_id="human",
            machine_id="one",
            approver_uid=501,
            command_policy="id-only",
            purpose="mac-console-v1",
        )

        def check(end):
            return json.loads(
                renewed(
                    {"policy.json": json.dumps(p), "enrollment.json": json.dumps(e)},
                    plan,
                    100,
                    end,
                )
            )

        end = 100 + 30 * 86400
        self.assertEqual(check(end), dict(p, authorized_until=end))
        for bad in (99, 100, end + 1):
            with self.assertRaises(ValueError):
                check(bad)
        for k, v in [
            ("machine_id", "two"),
            ("signing_key_id", "human-owner"),
            ("command_policy", "approved-argv-v1"),
        ]:
            old = e[k]
            e[k] = v
            with self.assertRaises(ValueError):
                check(end)
            e[k] = old


class HelperMigration(unittest.TestCase):
    def test_only_matching_helper_is_replaced(self):
        from helper_update import update
        import hashlib, os, tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            old, new = b"print('old')", b"print('new')"
            digest = hashlib.sha256(old).hexdigest()
            target = root / "renew.py"
            update(root, old, "absent", os.getuid())
            with self.assertRaises(FileExistsError):
                update(root, new, "absent", os.getuid())
            with self.assertRaises(ValueError):
                update(root, new, "f" * 64, os.getuid())
            with self.assertRaises(SyntaxError):
                update(root, b"?", digest, os.getuid())
            self.assertEqual(target.read_bytes(), old)
            update(root, new, digest, os.getuid())
            self.assertEqual(target.read_bytes(), new)
            self.assertEqual(
                (root / ("renew-before-" + digest + ".bak")).read_bytes(), old
            )
            target.unlink()
            target.symlink_to(root / ("renew-before-" + digest + ".bak"))
            with self.assertRaises(OSError):
                update(root, new, digest, os.getuid())

    def test_migration_accepts_only_a_renewed_deadline(self):
        from package_renew_helper import verify_inputs
        from pathlib import Path
        import hashlib, tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            policy = root / "policy.json"

            def write(expiry, key="human"):
                policy.write_text(
                    json.dumps(dict(authorized_until=expiry, key_id=key), indent=2)
                )

            write(100)
            plan = dict(
                expires=100,
                pins={"policy.json": hashlib.sha256(policy.read_bytes()).hexdigest()},
            )
            verify_inputs(root, plan)
            write(150)
            verify_inputs(root, plan)
            for expiry, key in [(150, "other"), (80, "human"), (True, "human")]:
                write(expiry, key)
                with self.assertRaises(ValueError):
                    verify_inputs(root, plan)
