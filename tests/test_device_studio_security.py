# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Device Studio network-posture security tests
===========================================================

Complements tests/test_studio_security.py (endpoint-level adversarial inputs)
and tests/test_adversarial_security.py (SSRF / package tampering) by pinning
the SERVER-LEVEL posture that makes those endpoint guards sufficient:

1. The Studio HTTP listener binds loopback ONLY, from a named constant, with
   no environment or flag that can move it to a wildcard address. QEMU's own
   listeners (monitor, serial, VNC) and the websockify bridge are likewise
   loopback-only in their argv.
2. Even a hypothetical wildcard bind could not be driven by a remote client:
   StudioAPIHandler._origin_allowed() refuses any request whose CLIENT
   ADDRESS is not loopback, independently of Host/Origin headers. This is
   proven at handler level with a forged non-loopback client address.
3. Privileged control routes stay unreachable cross-origin and state-changing
   GETs stay rejected (spawn/stop cannot be driven by a browser navigation).
4. Guest filesystem confinement: client-supplied paths are refused before any
   guest transport is touched (traversal, absolute non-data roots, writes
   outside the writable roots).
5. Guest serial injection bounds: newline/command-chaining and oversized
   commands are refused at the HTTP layer.
6. Request bodies are bounded before buffering: an advertised multi-megabyte
   Content-Length is answered 413 without the server reading the body.
7. No shell interpolation of client data anywhere in the server: every
   subprocess call is an argv list; "shell=True" and os.system do not appear.
8. The local developer workflow is preserved: a plain loopback request with
   no credentials is answered (the shipped frontend is same-origin and
   carries no token), and static frontend assets are served with traversal
   confinement.

WHY these are separate from test_studio_security.py: that suite proves each
endpoint's input guards; this suite proves the deployment posture those
guards rely on (loopback-only bind, client-address enforcement, no shell
interpolation) so a future edit that widens the bind or drops a guard fails
here with a name for the fault.
"""

import email.message
import email.parser
import json
import os
import socket
import socketserver
import threading
import time
import unittest

WORKSPACE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PATH = os.path.join(WORKSPACE_ROOT, "emulator", "server.py")
import sys
sys.path.insert(0, os.path.join(WORKSPACE_ROOT, "emulator"))

import server


def _read_server_source():
    with open(SERVER_PATH, "r", encoding="utf-8") as handle:
        return handle.read()


class LoopbackBindPostureTests(unittest.TestCase):
    """The Studio and every listener it starts must be loopback-only."""

    @classmethod
    def setUpClass(cls):
        cls.source = _read_server_source()

    def test_bind_host_constant_is_loopback(self):
        self.assertEqual(
            server.STUDIO_BIND_HOST, "127.0.0.1",
            "STUDIO_BIND_HOST must remain the loopback address; LAN exposure "
            "of the privileged control surface is not supported (see the "
            "security posture note in emulator/server.py).")

    def test_main_listener_binds_through_the_pinned_constant(self):
        self.assertIn(
            "ThreadedTCPServer((STUDIO_BIND_HOST, PORT)", self.source,
            "the __main__ listener must bind through STUDIO_BIND_HOST, not a "
            "restated literal, so the pinned constant is what actually serves")

    def test_no_wildcard_bind_anywhere_in_the_server(self):
        # WHY the quoted forms: "0.0.0.0/8" legitimately appears in the SSRF
        # deny-network table; a wildcard BIND would be the bare address.
        self.assertNotIn('"0.0.0.0"', self.source,
                         "server.py must never bind the wildcard address")
        self.assertNotIn('("", ', self.source,
                         "server.py must never bind the empty/wildcard address")
        self.assertNotIn("'0.0.0.0'", self.source,
                         "server.py must never bind the wildcard address")

    def test_qemu_own_listeners_are_loopback_only(self):
        # The QEMU process this Studio spawns must not expose its monitor,
        # serial console or VNC scanout beyond loopback.
        self.assertIn('"-monitor", f"tcp:127.0.0.1:{target_monitor_port}', self.source)
        self.assertIn('"-serial", f"tcp:127.0.0.1:{target_serial_port}', self.source)
        self.assertIn('"-vnc", f"127.0.0.1:{vnc_display}"', self.source)

    def test_websockify_bridge_listens_and_targets_loopback_only(self):
        cmd = server.build_websockify_cmd(ws_port=61801, vnc_port=61802, studio_port=61800)
        # argv: [python, -m, websockify, --auth-plugin=..., --auth-source=..., LISTEN, TARGET]
        self.assertEqual(cmd[2], "websockify")
        self.assertTrue(cmd[5].startswith("127.0.0.1:"),
                        f"websockify listen endpoint must be loopback: {cmd[5]}")
        self.assertTrue(cmd[6].startswith("127.0.0.1:"),
                        f"websockify VNC target must be loopback: {cmd[6]}")
        self.assertIn("--auth-plugin=ExpectOrigin", cmd)

    def test_no_shell_interpolation_of_client_data(self):
        self.assertNotIn("shell=True", self.source,
                         "no subprocess call may run through a shell")
        self.assertNotIn("os.system(", self.source,
                         "server.py must not spawn processes through os.system")


class RemoteClientDenialTests(unittest.TestCase):
    """A non-loopback CLIENT address is refused even with perfect headers.

    This is the second enforcement layer behind the loopback bind: if the
    bind ever widened accidentally, every route still refuses a remote peer
    because _origin_allowed() checks the connection's client address.
    """

    @staticmethod
    def _handler(client_ip, host_header, origin=None, command="GET", port=4300,
                 extra_headers=None):
        headers = email.message_from_string(
            f"Host: {host_header}\r\n"
            + (f"Origin: {origin}\r\n" if origin else "")
            + (extra_headers or ""))
        handler = object.__new__(server.StudioAPIHandler)
        handler.headers = headers
        handler.client_address = (client_ip, 51234)
        handler.command = command

        class _Server:
            server_address = ("127.0.0.1", port)

        handler.server = _Server()
        return handler

    def test_loopback_client_with_matching_headers_is_allowed(self):
        handler = self._handler("127.0.0.1", f"127.0.0.1:4300",
                                origin="http://127.0.0.1:4300")
        self.assertTrue(handler._origin_allowed())

    def test_non_loopback_client_is_refused_despite_perfect_host_and_origin(self):
        # The Host and Origin name the legitimate local origin, but the
        # connection itself comes from a LAN address: this is what a remote
        # attacker would send after any future (unsupported) wildcard bind.
        for remote_ip in ("192.168.1.50", "10.0.0.7", "172.16.0.99", "203.0.113.4"):
            handler = self._handler(remote_ip, "127.0.0.1:4300",
                                    origin="http://127.0.0.1:4300",
                                    command="POST")
            self.assertFalse(
                handler._origin_allowed(),
                f"a client at {remote_ip} must be refused even with loopback "
                "Host and Origin headers")

    def test_public_dns_name_resolving_to_loopback_is_not_a_client_escape(self):
        # Client-address check is on the IP, not on any name; a non-loopback
        # peer IP is refused whatever the headers claim.
        handler = self._handler("8.8.8.8", "127.0.0.1:4300")
        self.assertFalse(handler._origin_allowed())


class LiveLoopbackServerTests(unittest.TestCase):
    """End-to-end posture checks against the real handler on a live port."""

    @classmethod
    def setUpClass(cls):
        cls.httpd = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), server.StudioAPIHandler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.httpd.shutdown()
            cls.httpd.server_close()
        except Exception:
            pass

    def _raw(self, request, read_timeout=6):
        """Sends one raw HTTP request and returns (status_code, header_blob, body)."""
        if isinstance(request, str):
            request = request.encode("utf-8")
        with socket.create_connection(("127.0.0.1", self.port), timeout=read_timeout) as sock:
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head, _, rest = buf.partition(b"\r\n\r\n")
            # WHY read to end-of-stream: several Studio routes write their
            # JSON without a Content-Length, and every request here asks for
            # Connection: close, so the server closes the socket after the
            # answer. Reading to EOF is what makes the body observable for
            # both framing styles.
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                rest += chunk
            status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
            status = int(status_line.split()[1])
            return status, head.lower(), rest

    def _get(self, path, extra_headers=""):
        return self._raw(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Connection: close\r\n{extra_headers}\r\n")

    def _post(self, path, payload, extra_headers=""):
        body = json.dumps(payload).encode("utf-8")
        head = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n{extra_headers}\r\n").encode("utf-8")
        return self._raw(head + body)

    # -- local workflow preserved (no credential mechanism to break) --------

    def test_plain_loopback_request_is_answered_without_credentials(self):
        # The shipped frontend is same-origin and sends no token; the
        # loopback posture is what makes credential-free operation safe.
        status, _, body = self._get("/api/status")
        self.assertEqual(status, 200)
        self.assertIn(b"status", body)

    def test_frontend_assets_are_served_from_the_studio_directory(self):
        status, _, _ = self._get("/")
        self.assertEqual(status, 200)

    def test_static_server_refuses_encoded_traversal_outside_its_root(self):
        for probe in ("/..%2f..%2fkernel/Cargo.toml",
                      "/%2e%2e/%2e%2e/Cargo.toml",
                      "/....//....//kernel/Cargo.toml"):
            status, _, _ = self._get(probe)
            self.assertIn(status, (400, 403, 404),
                          f"static server must not serve {probe!r}, got {status}")

    # -- cross-origin state-changing requests -------------------------------

    def test_cross_origin_spawn_and_stop_are_refused(self):
        # 403 before any handler logic: no QEMU can be spawned or stopped by
        # a cross-origin browser request.
        status, _, _ = self._post(
            "/api/qemu/launch", {"profile": "x86_64"},
            extra_headers=f"Origin: http://evil.example\r\n")
        self.assertEqual(status, 403)
        status, _, _ = self._post(
            "/api/qemu/stop", {},
            extra_headers=f"Origin: http://evil.example\r\n")
        self.assertEqual(status, 403)
        status, _, _ = self._post(
            "/api/fs/write", {"path": "/data/x", "content": "y"},
            extra_headers="Origin: http://evil.example\r\n")
        self.assertEqual(status, 403)

    def test_local_origin_cross_port_is_a_different_origin(self):
        status, _, _ = self._post(
            "/api/qemu/stop", {},
            extra_headers="Origin: http://127.0.0.1:1\r\n")
        self.assertEqual(status, 403)

    def test_state_changing_routes_reject_plain_get(self):
        for route in ("/api/qemu/stop", "/api/qemu/launch"):
            status, _, _ = self._get(route)
            self.assertEqual(status, 405, f"GET {route} must be rejected")

    def test_options_grants_no_cross_origin_read_access(self):
        # Preflight from the legitimate local origin is answered, but no
        # Access-Control-Allow-Origin is ever emitted, so no browser on any
        # origin is granted script access to read Studio responses.
        status, headers, _ = self._raw(
            f"OPTIONS /api/status HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Origin: http://127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n")
        self.assertEqual(status, 200)
        self.assertNotIn(b"access-control-allow-origin", headers)

    # -- guest filesystem confinement ---------------------------------------

    def test_guest_fs_write_outside_writable_roots_is_refused(self):
        for path in ("/etc/passwd", "/data/../etc/passwd", "/system/x",
                     "//data/double-slash", "data/relative"):
            status, _, _ = self._post("/api/fs/write", {"path": path, "content": "x"})
            self.assertEqual(status, 400, f"/api/fs/write must refuse {path!r}")

    def test_guest_fs_read_refuses_traversal(self):
        for path in ("/data/../../etc/passwd", "/..%2fetc/passwd", "C:/windows/win.ini"):
            status, _, _ = self._post("/api/fs/read", {"path": path})
            self.assertEqual(status, 400, f"/api/fs/read must refuse {path!r}")

    # -- guest serial injection bounds ---------------------------------------

    def test_serial_write_refuses_multiline_and_oversized_commands(self):
        # Control characters (the line-injection vector) and oversized
        # commands are refused at the HTTP layer, before any guest transport.
        for command in ("TAP 1 1\nRAPP_TRUST deadbeef", "TAP 1 1\rEXIT",
                        "A" * 300, "TAP\t1 1\x00x"):
            status, _, _ = self._post("/api/serial/write", {"command": command})
            self.assertEqual(status, 400, f"/api/serial/write must refuse {command[:24]!r}...")

    def test_serial_write_accepts_a_bounded_command_or_reports_no_transport(self):
        # A well-formed command passes the HTTP gate; with no guest running
        # it must fail honestly (503), never fabricate delivery.
        status, _, body = self._post("/api/serial/write", {"command": "HELP"})
        self.assertIn(status, (200, 503))

    # -- request body bounds --------------------------------------------------

    def test_advertised_oversized_body_is_rejected_without_being_read(self):
        # MAX_POST_BYTES is 64 MiB; advertising 200 MB must be answered 413
        # without the server buffering a single payload byte. The body is
        # deliberately never sent.
        status, _, _ = self._raw(
            f"POST /api/speedtest/upload HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: 200000000\r\nConnection: close\r\n\r\n",
            read_timeout=6)
        self.assertEqual(status, 413)


class GuestPathGuardUnitTests(unittest.TestCase):
    """Direct tests of the confinement helper behind the filesystem routes."""

    def test_traversal_and_shell_metacharacters_are_refused(self):
        # The denied character set is the guest console's command/argument
        # syntax plus control characters; there is no shell on either side of
        # the serial channel, so the guard names exactly what the transport
        # could misparse.
        for path in ("/data/../etc/passwd", "/data//x", "/data/./x",
                     "relative/path", "/data/x;rm", "/data/x|y", "/data/x&y",
                     "/data/x$y", "/data/x'y", '/data/x"y', "/data/x\\y",
                     "/data/x\ny", "/data/x\ry", "C:/data/x"):
            self.assertFalse(server.is_safe_guest_path(path), f"{path!r} must be refused")

    def test_plain_guest_paths_are_accepted(self):
        for path in ("/data/apps/x.rapp", "/storage/photos/a.png", "/data"):
            # "/data" itself is a valid read target; only writes are root-checked.
            self.assertTrue(server.is_safe_guest_path(path), f"{path!r} must be accepted for reads")

    def test_writes_are_confined_to_the_declared_roots(self):
        self.assertTrue(server.is_safe_guest_path("/data/x", writable=True))
        self.assertTrue(server.is_safe_guest_path("/storage/photos/Studio/x.ppm", writable=True))
        for path in ("/etc/x", "/system/x", "/tmp/x", "/data"):
            self.assertFalse(server.is_safe_guest_path(path, writable=True),
                             f"writable {path!r} must be refused")


if __name__ == "__main__":
    unittest.main(verbosity=2)