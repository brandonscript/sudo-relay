import json, os, runpy, sqlite3, subprocess, tempfile, time, unittest, uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
cli = runpy.run_path(str(ROOT / "packaging/sudo-relay"))
POINT = "p256-sha256:046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"


class Operations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.mid = str(uuid.uuid4())
        self.plan = dict(
            machine_id=self.mid,
            revision=1,
            origins=[dict(name="Laptop", public_key="a" * 64)],
            approvers=[
                dict(
                    key_id="human",
                    public_key=POINT,
                    scope="id-only",
                    expires=int(time.time()) + 600,
                    origins=["Laptop"],
                )
            ],
        )

    def test_policy_consistency(self):
        summarize = cli["policy_summary"]
        self.assertEqual(summarize(self.plan), summarize(dict(reversed(list(self.plan.items())))))
        self.assertNotEqual(summarize(self.plan)["sha256"], summarize(dict(self.plan, revision=2))["sha256"])
        for invalid in (
            dict(revision=False),
            dict(origins=[]),
            dict(approvers=self.plan["approvers"] * 2),
            dict(extra=True),
        ):
            with self.assertRaises(ValueError):
                summarize(dict(self.plan, **invalid))
        for invalid in (
            dict(expires=False),
            dict(scope="any"),
            dict(origins=["other"]),
            dict(key_id="../other"),
        ):
            with self.assertRaises(ValueError):
                summarize(dict(self.plan, approvers=[dict(self.plan["approvers"][0], **invalid)]))

    def test_amendment(self):
        path = self.dir / "status"
        path.write_text(json.dumps(dict(machine_id=self.mid, policy=self.plan)))
        amend = cli["amend_access"]
        plus = amend(path, allow=["human", "Server", "b" * 64])
        self.assertEqual(plus["approvers"][0]["origins"], ["Laptop", "Server"])
        self.assertEqual(amend(path, drop="Laptop")["approvers"], [])
        self.assertGreater(
            amend(path, extend=["human", "2"])["approvers"][0]["expires"],
            self.plan["approvers"][0]["expires"],
        )
        with self.assertRaises(ValueError):
            amend(path, extend=["human", "31"])
        empty = amend(path, revoke="human")
        self.assertEqual(empty["approvers"], [])
        self.assertEqual(empty["revision"], 2)
        other = POINT[:78] + "b" * 64
        rotated = amend(path, rotate=["human", other])
        self.assertEqual(rotated["approvers"][0]["public_key"], other)
        with self.assertRaises(ValueError):
            amend(path, revoke="device-absent")
        draft = self.dir / "new"
        draft.write_text(
            json.dumps(
                dict(
                    self.plan,
                    revision=2,
                    approvers=[dict(self.plan["approvers"][0], public_key=other, key_id="device-2")],
                )
            )
        )
        self.assertEqual(len(amend(path, add=draft)["approvers"]), 2)
        draft.write_text(json.dumps(self.plan))
        with self.assertRaises(ValueError):
            amend(path, add=draft)

    def test_offline_removal(self):
        from types import SimpleNamespace

        args = SimpleNamespace(
            operation="remove", target=self.mid, signer=None, origin=None, key=None, route="lab"
        )
        cmd = cli["client_command"]
        with patch.dict(cmd.__globals__, OS="Linux"):
            self.assertTrue(cmd(args)[-1].endswith("/lab"))
        with patch.dict(cmd.__globals__, OS="Darwin", MAC=self.dir):
            self.assertIn(self.mid, cmd(args)[-1])

    def test_client_roundtrip(self):
        edit = cli["edit_client"]
        name = "sudo-relay-example"
        entry = dict(command="/bin/example", args=["dir with spaces"])
        for fmt, raw in [("codex", '# preserve\n[other]\nvalue="a"\n'), ("json", '{"other":true}')]:
            new = edit(raw, fmt, name, entry, False)
            self.assertEqual(new, edit(new, fmt, name, entry, False))
            with self.assertRaises(ValueError):
                edit(new, fmt, name, dict(entry, args=[]), True)
            after = edit(new, fmt, name, entry, True)
            if fmt == "codex":
                self.assertEqual(after, raw)
            else:
                self.assertTrue(json.loads(after)["other"])
        with self.assertRaises(ValueError):
            edit("", "codex", "sudo-relay-../bad", entry, False)

    def test_private_backup_and_stale_write(self):
        p = self.dir / "settings"
        p.write_bytes(b"a")
        backup = Path(cli["write_client"](p, b"a", b"b"))
        self.assertEqual(backup.read_bytes(), b"a")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            cli["write_client"](p, b"a", b"c")
        self.assertEqual(p.read_bytes(), b"b")

    @unittest.skipUnless(os.getenv("SUDO_RELAY_MAC_BIN"), "build the ordinary-user development binaries")
    def test_real_probe_and_signed_request(self):
        base = Path(os.environ["SUDO_RELAY_MAC_BIN"]).resolve()
        db = self.dir / "state"
        c = self.dir / "config"
        sock = self.dir / "s"
        key = self.dir / "origin"
        card = self.dir / "card.html"
        card.write_text("fixture")
        broker = [str(base / "broker"), "--development"]
        uid = str(os.getuid())
        subprocess.run(
            [*broker, "init", c, db, sock, uid, uid, str(os.getgid())], check=True, capture_output=True
        )
        mid = json.loads(c.read_bytes())["machine_id"]
        origin = str(base / "sudo-relay-origin")
        public = subprocess.check_output([origin, "generate", key], text=True).strip()
        self.plan["machine_id"] = mid
        self.plan["origins"][0]["public_key"] = public
        path = self.dir / "policy"
        path.write_bytes(cli["access_bytes"](self.plan))
        subprocess.run([*broker, "access", c, path], check=True)
        proc = subprocess.Popen([*broker, "serve", c])
        try:
            for _ in range(120):
                if sock.is_socket():
                    break
                time.sleep(0.02)
            self.assertTrue(sock.is_socket())
            cmd = [str(base / "mcp-server"), str(sock), str(card)]
            wrapped = [origin, "proxy", str(key), "Laptop", mid, "mac", *cmd]
            probe = cli["probe_mcp"]
            with patch.dict(probe.__globals__, OS="Linux"):
                result = probe(wrapped, mid, 5)
                self.assertTrue(result["ok"], result)
                self.assertFalse(result["execution_requested"])
                self.assertFalse(probe(wrapped, self.mid, 5)["ok"])
                self.assertTrue(result["origin_verified"])
                self.assertFalse(probe(cmd, mid, 5)["ok"])
                self.assertFalse(probe(wrapped[:3] + ["Wrong"] + wrapped[4:], mid, 5)["ok"])
            with sqlite3.connect(db / "state.sqlite3") as con:
                self.assertEqual(con.execute("select count(*) from requests").fetchone(), (0,))

            def submit(command):
                msgs = [
                    dict(
                        id=1,
                        method="initialize",
                        params=dict(
                            protocolVersion="2025-11-25",
                            capabilities={},
                            clientInfo=dict(name="fixture", version="1"),
                        ),
                    ),
                    dict(method="notifications/initialized"),
                    dict(
                        id=2,
                        method="tools/call",
                        params=dict(
                            name="request_execution",
                            arguments=dict(
                                spec=dict(
                                    command=dict(kind="argv", argv=["/usr/bin/id", "-u"]), timeout_secs=5
                                )
                            ),
                        ),
                    ),
                ]
                with subprocess.Popen(
                    command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
                ) as child:
                    for msg in msgs:
                        child.stdin.write(json.dumps(dict(msg, jsonrpc="2.0")) + "\n")
                        child.stdin.flush()
                        if "id" in msg:
                            import select

                            if not select.select([child.stdout], [], [], 5)[0]:
                                child.kill()
                                self.fail("RPC timeout")
                            reply = json.loads(child.stdout.readline())
                    return reply["result"]

            self.assertTrue(submit(cmd)["isError"])
            self.assertEqual(submit(wrapped)["structuredContent"]["envelope"]["origin"], "Laptop")
            with sqlite3.connect(db / "state.sqlite3") as con:
                self.assertEqual(con.execute("select state from requests").fetchall(), [("pending",)])
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_cli_draft_round_trip(self):
        import sys

        file = self.dir / "active.json"
        file.write_bytes(cli["access_bytes"](self.plan))
        tool = [sys.executable, "-I", str(ROOT / "packaging/sudo-relay"), "access"]
        for change in [
            ["--extend", "human", "2"],
            ["--revoke", "human"],
            ["--allow-origin", "human", "Office", "b" * 64],
        ]:
            data = subprocess.check_output([*tool, "--amend", file, *change, "--json"])
            candidate = self.dir / "draft.json"
            candidate.write_bytes(data)
            result = json.loads(subprocess.check_output([*tool, "--plan", candidate, "--json"]))
            self.assertEqual(result["revision"], 2)
            self.assertEqual(result["target"], self.mid)
        bad = subprocess.run([*tool, "--plan", file, "--days", "4", "--json"], capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
