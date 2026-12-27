import os, runpy, socket, time, unittest, uuid, tempfile, io, sys
from pathlib import Path
from unittest.mock import patch

cli = runpy.run_path(str(Path(__file__).resolve().parent / "sudo-relay"))
g = cli["check_offer"].__globals__


class Pairing(unittest.TestCase):
    def setUp(self):
        self.mid = str(uuid.uuid4())
        self.key = "p256-sha256:04" + "a" * 128
        self.e = dict(
            machine_id=self.mid,
            signing_key_id="human",
            signing_key=self.key,
            command_policy="id-only",
            approver_uid=os.getuid(),
            machine_name=os.uname().nodename,
            purpose="mac-remote-v1",
        )
        self.doc = dict(
            machine_id=self.mid,
            revision=2,
            origins=[dict(name="Laptop", public_key="1" * 64)],
            approvers=[
                dict(
                    key_id="human",
                    public_key=self.key,
                    origins=["Laptop"],
                    scope="id-only",
                    expires=int(time.time()) + 500,
                )
            ],
        )

    def test_address_uses_pinned_ssh_server(self):
        rows = [(0, 0, 0, "", ("fe80::1", 22, 0, 4)), (0, 0, 0, "", ("192.0.2.32", 22))]
        ssh = ["ssh", "pinned", "user@Office.local", "mcp"]
        with (
            patch.object(g["subprocess"], "run") as run,
            patch.object(socket, "getaddrinfo", return_value=rows),
        ):
            self.assertEqual(cli["mac_offer_address"](ssh, "Office"), "192.0.2.32")
            self.assertEqual(run.call_args.args[0], ["ssh", "pinned", "user@192.0.2.32", "true"])
            with self.assertRaises(ValueError):
                cli["mac_offer_address"](ssh, "192.0.2.33")
            rows.pop()
            self.assertEqual(cli["mac_offer_address"](ssh, "Office"), "fe80::1%4")

    def test_scope_and_identity(self):
        def check():
            return cli["check_offer"](self.doc, self.e, time.time() + 600)

        self.assertEqual(check()["revision"], 2)
        for obj, field, value in [
            (self.doc, "machine_id", str(uuid.uuid4())),
            (self.doc, "revision", 3),
            (self.doc["approvers"][0], "scope", "approved-argv-v1"),
            (self.doc["approvers"][0], "expires", 1),
            (self.doc["approvers"][0], "expires", int(time.time()) + 700),
            (self.doc["approvers"][0], "public_key", "p256-sha256:04" + "b" * 128),
        ]:
            with patch.dict(obj, {field: value}), self.assertRaises(ValueError):
                check()

    def test_aliases_do_not_replace_pins(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / self.mid).mkdir()
            rows = [dict(target=self.mid, device="Office", mcp=["pinned"])]
            with (
                patch.dict(g, MAC=Path(d), inventory=lambda _: rows, read_pairing=lambda _: self.e),
                patch.object(socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("192.0.2.1", 22))]),
            ):
                for name in ("Office", "Office.LOCAL", "office.example", "192.0.2.1", "::1", self.mid):
                    self.assertEqual(cli["mac_offer_route"](name)["mcp"], ["pinned"])
                rows.append(dict(rows[0], device="other"))
                for name in ("192.0.2.1", "--host", "name@host", "hello;cmd"):
                    with self.assertRaises(ValueError):
                        cli["mac_offer_route"](name)

    def test_names_and_addresses(self):
        records = [(0, 0, 0, "", ("192.0.2.34", 22))]
        with patch.object(socket, "getaddrinfo", return_value=records) as lookup:
            self.assertEqual(
                cli["requester_addresses"](["Laptop", "Laptop.local", "::1"]), {"192.0.2.34", "::1"}
            )
            self.assertTrue(all(c.args[0] == "Laptop.local" for c in lookup.call_args_list))
            with self.assertRaises(ValueError):
                cli["requester_addresses"](["--bad"])

    def test_aliases(self):
        for args, expected in [
            (["--enroll"], []),
            (["--enroll", "Office", "::1"], ["Office", "::1"]),
            (["--pair", "Office"], "Office"),
        ]:
            received = []
            with (
                patch.object(sys, "argv", ["sudo-relay", *args]),
                patch.dict(
                    g,
                    dispatch=lambda args: dict(note="ok", value=received.append(args.offer or args.listen)),
                ),
                patch.object(os, "geteuid", return_value=501),
                patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertEqual(cli["main"](), 0)
                self.assertEqual(received, [expected])

    def test_wrong_peer_ignored_then_matching_peer_received(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d, socket.socket(socket.AF_UNIX) as sock:
            path = d + "/pair.sock"
            sock.bind(path)
            sock.listen(2)
            with socket.socket(socket.AF_UNIX) as other, socket.socket(socket.AF_UNIX) as sender:
                for peer, ip in ((other, b"192.0.2.99"), (sender, b"192.0.2.2")):
                    peer.connect(path)
                    peer.sendall(ip + b"\n{}\n")
                conn, address, raw = cli["incoming_offer"](sock, {"192.0.2.2"})
                with conn:
                    self.assertEqual((address, raw), ("192.0.2.2", b"{}\n"))

    def test_cancelled_review_and_stale_file(self):
        import threading

        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            folder = Path(d)
            (folder / "pending-initial-grant").write_bytes(b"old")

            def send():
                with socket.socket(socket.AF_UNIX) as peer:
                    peer.settimeout(3)
                    for _ in range(100):
                        try:
                            peer.connect(d + "/pair.sock")
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            time.sleep(0.01)
                    peer.sendall(b"192.0.2.2\n" + cli["access_bytes"](self.doc) + b"\n")
                    self.assertEqual(peer.recv(1), b"")

            with (
                patch.dict(
                    g,
                    mac_pair_context=lambda: (self.e, time.time() + 590),
                    manage_access=lambda *a: self.fail("no grant"),
                ),
                patch.dict(os.environ, SSH_CONNECTION="192.0.2.2 40000 192.0.2.3 22"),
                patch.object(sys, "stdin", io.StringIO("\n")),
                patch.object(sys, "stdout", io.StringIO()),
                patch.object(sys.stdin, "isatty", return_value=True),
                patch.object(sys.stdout, "isatty", return_value=True),
                patch("select.select", return_value=([sys.stdin], [], [])),
            ):
                thread = threading.Thread(target=send)
                thread.start()
                with self.assertRaisesRegex(ValueError, "cancelled"):
                    cli["pair_socket"](folder, False)
                thread.join(4)
                self.assertFalse(thread.is_alive())
                self.assertFalse((folder / "pair.sock").exists())
                self.assertEqual((folder / "pending-initial-grant").read_bytes(), b"old")

    def test_countdown_expires(self):
        with socket.socket(socket.AF_UNIX) as sock, tempfile.TemporaryDirectory(dir="/tmp") as d:
            sock.bind(d + "/test.sock")
            sock.listen(1)
            with (
                patch.object(sys, "stdout", io.StringIO()) as output,
                self.assertRaisesRegex(ValueError, "timed out"),
            ):
                cli["incoming_offer"](sock, set(), seconds=0.05)
            self.assertIn("00:01 remaining", output.getvalue())

    def test_no_pipes_even_in_ssh(self):
        with (
            patch.dict(os.environ, SSH_CONNECTION="192.0.2.2 40000 192.0.2.3 22"),
            patch.object(sys, "stdin", io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "interactive"):
                cli["listen_mac"](None, "unused", [])

    def test_error_label_and_exit_status(self):
        with (
            patch.object(sys, "argv", ["sudo-relay", "--enroll"]),
            patch.dict(
                g,
                OS="Darwin",
                mac_pair_context=lambda: None,
                receive_mac=lambda *_: (_ for _ in ()).throw(ValueError("Listener did not start.")),
            ),
            patch.object(os, "geteuid", return_value=501),
            patch.object(sys, "stderr", io.StringIO()) as err,
        ):
            self.assertEqual(cli["main"](), 2)
            self.assertEqual(err.getvalue().strip(), "Error: Listener did not start.")
