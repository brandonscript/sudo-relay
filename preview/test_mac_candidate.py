"""Check the Mac plan and socket handoff without installing services or requesting privilege."""
import json
import os
import plistlib
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import mac_review_plan

BIN = os.environ.get("SUDO_RELAY_MAC_BIN")


@unittest.skipUnless(BIN and sys.platform == "darwin", "set SUDO_RELAY_MAC_BIN to the Mac build directory")
class MacCandidate(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.getuid(), 0)
        self.bin = Path(BIN).resolve()

    def test_real_reviewer_decoder_and_plists(self):
        # Public fixture only. No local Keychain access or pairing.
        point = ("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                 "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        now = int(time.time())
        for key_id in ("human", "human-owner"):
            files = mac_review_plan.plan(501, 502, 503, "owner", now+600, key_id,
                                         str(uuid.uuid4()), "p256-sha256:"+point, now)
            for name in ("broker.plist", "agent.plist"):
                subprocess.run(["/usr/bin/plutil", "-lint", "-"], input=plistlib.dumps(files[name]),
                               capture_output=True, check=True)
            def check(candidate):
                return subprocess.run([self.bin/"mac-console", "check-plan"],
                                      input=json.dumps(candidate).encode(), capture_output=True, timeout=5)
            result = check(files)
            self.assertEqual(result.returncode, 0, result.stderr)
            for field, value in [("machine_id", str(uuid.uuid4())), ("machine_name", "other-"+os.uname().nodename),
                                 ("approver_uid", 504), ("account", "another"), ("signing_key_id", "human-owner" if key_id=="human" else "human"),
                                 ("signing_key", "p256-sha256:04"+"00"*64), ("port", 22)]:
                bad = {**files, "enrollment.json": {**files["enrollment.json"], field: value}}
                self.assertNotEqual(check(bad).returncode, 0, field)
            files["policy.json"]["authorized_until"] = now
            self.assertNotEqual(check(files).returncode, 0)

    def test_plan_writes_examples_only_after_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            downloads = Path(folder)/"Downloads"
            downloads.mkdir()
            args = [sys.executable, mac_review_plan.__file__, "--uid", "501", "--agent", "502",
                    "--gid", "503", "--expires", str(int(time.time())+600), "--sponsor", "owner",
                    "--key-id", "human", "--validator", self.bin/"mac-console", "--key"]
            def run(key):
                return subprocess.run([*args, "p256-sha256:"+key], env={**os.environ, "HOME": folder},
                                      capture_output=True, timeout=10)
            self.assertNotEqual(run("04"+"00"*64).returncode, 0)
            self.assertEqual(list(downloads.iterdir()), [])
            result = run("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                         "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            self.assertEqual(result.returncode, 0, result.stderr)
            [plan] = downloads.iterdir()
            self.assertEqual({p.name for p in plan.iterdir()}, {
                name+".example" for name in ("agent.plist","broker.plist","adapter.json","policy.json","enrollment.json")})

    def test_mcp_over_connected_socket(self):
        self.exercise_socket(False)

    def test_relay_hop_opens_one_review(self):
        self.exercise_socket(True)

    def exercise_socket(self, hop):
        # Model launchd's connected file descriptors. The test broker only records requests.
        with tempfile.TemporaryDirectory(dir="/private/tmp") as folder, socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as broker:
            root = Path(folder)
            card = root/"approval.html"
            card.write_text("<p>fixture</p>")
            for sock, name in ((listener, "agent"), (broker, "broker")):
                sock.bind(str(root/name))
                sock.listen(1)
                sock.settimeout(5)
            command = ["/usr/bin/nc", "-U", str(root/"agent")]
            if hop:
                module = Path(__file__).resolve().parent
                recorder = root/"recorder"
                recorder.write_text('#!/bin/sh\necho "$2" >> "$1"\n')
                recorder.chmod(0o700)
                config = dict(mcp_command=command, reviewer=str(recorder), enrollment=str(root/"references"))
                code = 'import runpy,json,sys;runpy.run_path(sys.argv[1])["forward"](json.loads(sys.argv[2]))'
                command = [sys.executable, "-I", str(module/"mcp_bridge.py"), "--relay-hop",
                           sys.executable, "-I", "-c", code, str(module/"mac_mcp.py"), json.dumps(config)]
            client = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.addCleanup(self.stop, client)
            def send(method, params, ident=None):
                msg = dict(jsonrpc="2.0", method=method, params=params)
                if ident is not None:
                    msg["id"] = ident
                client.stdin.write((json.dumps(msg)+"\n").encode())
                client.stdin.flush()
            def receive(ident):
                self.assertTrue(select.select([client.stdout], [], [], 5)[0], "MCP timed out")
                msg = json.loads(client.stdout.readline())
                self.assertEqual(msg["id"], ident)
                return msg["result"]
            send("initialize", dict(protocolVersion="2025-06-18", capabilities={}, clientInfo=dict(name="test",version="1")), 1)
            with listener.accept()[0] as conn:
                server = subprocess.Popen([self.bin/"mcp-server", root/"broker", card, "--mac-console"],
                                          stdin=conn, stdout=conn, env={})
                self.addCleanup(self.stop, server)
                self.assertEqual(receive(1)["serverInfo"]["name"], "sudo-relay-mac-console")
                send("notifications/initialized", {})
                send("tools/list", {}, 2)
                tools = [t["name"] for t in receive(2)["tools"]]
                expected = ["destination_info","execution_status","request_execution","cancel_execution","wait_execution"]
                if hop:
                    expected.append("sudo_relay_reconnect")
                self.assertCountEqual(tools, expected)
                reference = str(uuid.uuid4())
                for i, timeout in enumerate([None, 15, 60], 3):
                    spec = {"command": {"kind": "argv", "argv": ["/usr/bin/id","-u"]}}
                    if timeout is not None:
                        spec["timeout_secs"] = timeout
                    send("tools/call", dict(name="request_execution", arguments=dict(spec=spec)), i)
                    with broker.accept()[0] as channel, channel.makefile("rb") as reader:
                        channel.settimeout(5)
                        request = json.loads(reader.readline())
                        self.assertEqual(request["spec"]["timeout_secs"], 15 if timeout == 15 else 30)
                        self.assertEqual(request["spec"]["command"], spec["command"])
                        if hop and i > 3:
                            value = {"envelope":{"id":reference},"state":"pending"}
                            channel.sendall((json.dumps({"ok":True,"value":value})+"\n").encode())
                            self.assertEqual(receive(i)["structuredContent"]["envelope"]["id"],reference)
                            if i == 4:
                                deadline = time.monotonic()+3
                                while not (root/"references").exists() and time.monotonic() < deadline:
                                    time.sleep(0.01)
                                self.assertTrue((root/"references").exists())
                            continue
                        channel.sendall(b'{"ok":false,"error":"fixture refused execution"}\n')
                    self.assertTrue(receive(i)["isError"])
                if hop:
                    client.stdin.close()
                    client.wait(timeout=5)
                    self.assertEqual((root/"references").read_text().splitlines(), [reference])

    @staticmethod
    def stop(child):
        child.terminate()
        child.wait(timeout=5)
        for stream in (child.stdin, child.stdout):
            if stream:
                stream.close()
