# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Guest-browser HTTPS journey: DNS -> TCP -> TLS 1.3 -> rendered page, on the wire.

WHAT THIS SUITE PROVES, AND HOW
===============================
One guest boot chain, five dials, two QEMU processes sharing one throwaway data
disk. Every claim is anchored to a witness that exists on this machine:

  * the guest's own COM1 serial lines (kernel `[TCP ESTABLISHED]`,
    `[TLS_TRUST] ...`, browser `[BROWSER APP] fetch_over_tcp bytes=...`,
    `decode: doc_len=...`, and the browser's refusal sentences);
  * the host fixture server's per-connection records (handshake outcome,
    negotiated version/cipher, the plaintext request bytes it read);
  * the frames the harness itself moved (pcap under the work directory) and
    the TLS records the bridge parsed off the wire (ClientHello SNI and
    offered groups, ServerHello negotiated group and version);
  * the 720x1440 scanout via the QEMU monitor screendump, including the
    omnibox padlock region: the browser paints that glyph near-black
    (#0A0A0A, `THEME.primary`) only when the scheme says https AND
    `document_tls_verified` AND the page status is Loaded
    (apps/browser/src/main.rs `toolbar_pixel`), muted grey (#525458) or not
    drawn otherwise.

TOPOLOGY — WHY NOT SLIRP
========================
The guest kernel pins its resolver's answer sender to 10.0.2.3:53
(`accept_response_from`, kernel/src/net/dns.rs) and its addresses are static
(10.0.2.15 / gateway 10.0.2.2 / DNS 10.0.2.3, kernel/src/net/mod.rs). QEMU's
SLIRP answers DNS itself at 10.0.2.3 and forwards upstream, where a test-only
name like `interos.local` has no answer, and SLIRP offers no way to inject a
frame or a static record. The packet harness's socket netdev does: the test
host *is* the network. So this journey runs on the same socket-netdev harness
as `test_qemu_net_tcp_dns.py`, and the harness-side `TcpTlsBridge` plays the
role SLIRP's hostfwd would: the guest dials 10.0.2.2:<port>, the bridge
answers the TCP handshake at frame level and relays the byte stream to a host
loopback TLS server. DNS is answered by the harness extension in
`qemu_packet_harness.py` (`parse_dns_query` / `inject_dns_answer`), from
exactly 10.0.2.3:53, so the guest resolver's own sender pin is satisfied by a
real packet, not by a stub.

THE IMAGES
==========
The journey boots the debug-control-plane image
`target/verify/e2e_acceptance/inter-os-bios-tls-dev.img` AS BUILT (nothing is
rebuilt here; parallel agents own builds). The production image
`target/inter-os-bios.img` compiles the `TLS_TRUST_BEGIN/CHUNK/COMMIT` verbs
out (kernel/src/serial.rs, `debug-control-plane` feature), so on it no anchor
can ever be installed and every leg would refuse for the wrong reason; both
images' SHA-256 are recorded and printed, and the boot image is byte-scanned
for the debug-cp marker before anything boots. The data disk is a fresh 64 MiB
throwaway attached WRITABLE (no `snapshot=on`) so the cookie jar AND the
committed trust anchor (journal kind 14) that boot #1 writes are physically on
disk for boot #2 — the reboot leg's whole point.

THE LEGS
========
boot #1:
  A. no anchor installed  -> TLS refused, page not rendered, no lit padlock;
     the fixture server sees the connection but no HTTP request;
     (install the test CA via TLS_TRUST_BEGIN/CHUNK/COMMIT — the commit
     ack names the journal write: durable=journal-kind-14-generation-N)
  B. https://interos.local:8443/verified-page -> DNS answer injected, TCP
     bridged, TLS 1.3 handshake completed server-side, fixture payload
     carried (bytes/trunc/err + doc_len), page rendered (scanout delta +
     ink), padlock lit; the response sets a cookie with an explicit future
     Expires (the jar refuses session cookies on reload).
  C. https://interos.local:8444/wrong-name -> a leaf whose SAN is
     other.local, signed by the SAME installed CA: refused on identity with
     the anchor present, proving the refusal is the name and not the store.
  SYNC (flush the jar to the data disk), then a clean SHUTDOWN.
boot #2 (same data disk):
  D1. the boot RESTORED the committed anchor set from the persistent journal
      (the RESTORED boot line + TLS_TRUST_LIST anchors=1), and the same class
      of navigation is ACCEPTED post-reboot with no reinstall: the payload is
      carried whole, the TCP connection establishes, the fixture server
      completes the handshake and reads the request, and the padlock is lit.
      The anchor store is durable: the device's committed trust survived.
  D2. reinstalling the SAME CA over the restored anchor is refused as a
      duplicate — the store's byte-based duplicate invariant answers "that
      anchor is already installed" and the store keeps anchors=1; had the
      anchor vanished at the reboot, this very install would have succeeded
      instead. Navigating again carries the cookie the pre-reboot jar held.
      BOTH durable stores survive the reboot: the cookie jar on the data
      disk (SYNC flush) and the trust anchor in the journal (kind 14). That
      contrast, plus leg C's identity refusal, is the honest proof of where
      the persistence boundaries lie.

TLS INTEROP — WHAT THE FIXTURE IS AND WHAT IT EXERCISES
=======================================================
Fixture CA/leaf are generated in-test with `cryptography`: a self-signed
secp384r1 CA (basicConstraints CA:TRUE) over a secp256r1 leaf carrying
SAN dNSName=interos.local (and, for leg C, a second leaf for other.local),
leaf signed ecdsa-with-SHA384 — the same chain shape `test_tls_trust_runtime.py`
proved the guest installs and verifies. The server is Python `ssl` (OpenSSL)
pinned to TLS 1.3. The guest client offers exactly one cipher suite
(TLS_CHACHA20_POLY1305_SHA256) and two groups: X25519MLKEM768 (0x11EC)
preferred with classical X25519 (0x001D) fallback (handshake.rs
`SUPPORTED_GROUPS`, `KeyExchangePolicy::HybridPreferredWithClassicalFallback`).
OpenSSL 3.0.x — what this host runs — has no X25519MLKEM768, so the server
picks the guest's classical fallback and the journey exercises that path;
the negotiated group is parsed off the ServerHello the bridge relays and
reported, not assumed. `set_ciphers` is deliberately NOT called: OpenSSL 3.0
manages TLS 1.3 suites outside that list, and the client's single-suite
offer makes the intersection deterministic anyway.

HONESTY LIMITS — READ BEFORE TRUSTING A GREEN RUN
=================================================
  * The peer is a LOCAL test CA on this host's loopback. Nothing here proves
    any public site's certificate verifies; public-endpoint TLS is untested
    by design.
  * No photon/latency/performance claims are made or measured. Timeouts are
    budgets, not results.
  * "Page rendered" means: the fixture document reached the parser at the
    exact byte length the server wrote (`decode: doc_len=`), the payload
    arrived whole (`fetch_over_tcp bytes=`), and the scanout visibly changed
    with dark text ink in the content band and a near-black padlock in the
    TLS-mark region. It is not OCR: the marker string is not read back off
    the pixels.
  * The scanout padlock region and the omnibox geometry are derived from the
    current browser source (chrome.rs/main.rs constants); if a future image
    moves them, the padlock check fails loudly rather than passing quietly.

ISOLATION AND RETENTION
=======================
Own serial/monitor/netdev ports (OS-assigned), own throwaway data disk and
work directory under `target/verify/https_journey/` (gitignored); the boot
image is attached `snapshot=on` and never written. Serial transcripts, server
records, fixtures and scanouts are kept there for inspection; a green run
deletes nothing because a refusal you destroyed the evidence for is not a
finding.

HOW TO RUN
==========
    python tests/qemu/network/test_qemu_net_https_journey.py

Requires QEMU, host Python with `cryptography`, and an idle port band. Prints
SKIP and exits 2 when QEMU or the debug-cp image is absent, exactly like the
other tests/qemu suites. It needs a live guest, so run_all_contracts skips it.
"""

import datetime
import hashlib
import json
import os
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
for _p in (ROOT, os.path.join(ROOT, "tests"), HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qemu_packet_harness import QemuNetworkHarness  # noqa: E402
from frame_codec import (  # noqa: E402
    EthernetFrame, EtherType, ArpPacket, ArpOpcode, Ipv4Packet, IpProtocol,
    TcpSegment, TcpFlags,
)
from test_interactive_lifecycle import find_qemu  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

# ---------------------------------------------------------------- topology ------

GUEST_IP = "10.0.2.15"
GATEWAY_IP = "10.0.2.2"
DNS_IP = "10.0.2.3"
GUEST_MAC = bytes.fromhex("525400123456")
GATEWAY_MAC = bytes.fromhex("52550a000202")
DNS_MAC = bytes.fromhex("525500000203")

HOST_NAME = "interos.local"
GOOD_GUEST_PORT = 8443
WRONG_GUEST_PORT = 8444

BOOT_IMAGE = os.path.abspath(os.environ.get(
    "INTEROS_HTTPS_JOURNEY_IMAGE",
    os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")))
PROD_IMAGE = os.path.join(ROOT, "target", "inter-os-bios.img")
WORK_DIR = os.environ.get(
    "HTTPS_JOURNEY_WORK_DIR", os.path.join(ROOT, "target", "verify", "https_journey"))
DATA_DISK = os.path.join(WORK_DIR, "journey-data.img")
DISK_BYTES = 64 * 1024 * 1024

ANCHOR_CHUNK_BYTES = 120  # mirrors ANCHOR_CHUNK_HEX_CHARS / 2 in kernel/src/serial.rs
MAX_CONSOLE_LINE = 511
ANCHOR_LABEL = "https-journey-ca"
# The journal kind the trust-anchor store commits to (kernel/src/crypto/
# tls_trust.rs `TLS_ANCHOR_JOURNAL_KIND`, "ITTA" record). The install ack, the
# boot RESTORED line and the persistence legs all name it; same pin as
# tests/qemu/test_tls_trust_runtime.py:188.
TLS_ANCHOR_JOURNAL_KIND = 14

COOKIE_NAME = "interos_jar"
COOKIE_VALUE = "pre-reboot-witness"

DOC_MARKER = b"interos-https-journey-marker"
DOCUMENT_BYTES = 2048

# Browser chrome geometry, derived from the current source:
#   chrome.rs: SIDE_GUTTER=24, STATUS_BAR_HEIGHT=48, GRID_8=8, MIN_TARGET=44
#   FIELD_Y=56, FIELD_H=52 -> PILL = Rect(24, 56, W, 52)
#   main.rs: FAVICON_BOX = Rect(PILL.x+16, FIELD_Y+(52-16)/2, 16, 16) = (40, 74, 16, 16)
#   MARK_CX=48, MARK_CY=82; padlock_glyph spans dy -6..5, dx -5..4.
# URL text starts at FIELD_TEXT_X=64, clear of the region below.
PILL_TAP = (250, 80)
CLEAR_TAP = (364, 946)
PADLOCK_REGION = (41, 73, 57, 92)  # x0, y0, x1, y1 (exclusive)
NEAR_BLACK = 0x20  # #0A0A0A padlock reads as (10,10,10); grey #525458 does not
PADLOCK_LIT_FLOOR = 15
CONTENT_BAND = (20, 150, 700, 900)  # x0, y0, x1, y1 for the ink check
INK_FLOOR = 10
CHANGED_FLOOR = 10

REFUSED_LINE = "TLS 1.3 handshake failed"
DNS_UNRESOLVED_LINE = "The host name was not resolved"

CRASH_MARKS = ("PANIC", "EXCEPTION", "kernel panic", "double fault", "RUST PANIC")

# Per-leg verdict budgets (seconds). These are patience limits, not timings.
BOOT_BUDGET = 300.0
LAUNCH_BUDGET = 150.0
LEG_BUDGET = 150.0
RECORD_BUDGET = 30.0
ANCHOR_BUDGET = 40.0


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def log_line(line):
    return line.split("LOG] ", 1)[-1].strip() if "LOG]" in line else line.strip()


def seq_lt(a, b):
    return ((a - b) & 0xFFFFFFFF) >= 0x80000000


def seq_ge(a, b):
    return not seq_lt(a, b)


def http_date(moment):
    """RFC 1123 / HTTP-date, spelled without locale-dependent strftime."""
    day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    month_names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return "%s, %02d %s %04d %02d:%02d:%02d GMT" % (
        day_names[moment.weekday()], moment.day, month_names[moment.month - 1],
        moment.year, moment.hour, moment.minute, moment.second)


# ------------------------------------------------------- the certificate fixture --

def generate_fixtures(workdir):
    """A test CA over two leaves, generated fresh into `workdir`.

    CA:   self-signed secp384r1, basicConstraints CA:TRUE (critical), signed
          ecdsa-with-SHA384 by itself — the shape the guest trust store's
          install gate and the SDK verifier both accept.
    good: secp256r1 leaf, CN/SAN dNSName=interos.local, signed by the CA.
    bad:  secp256r1 leaf, CN/SAN dNSName=other.local, signed by the SAME CA,
          so leg C's refusal can only be the identity check.

    Returns paths + the CA's DER bytes (what the console installs).
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    os.makedirs(workdir, exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    good_key = ec.generate_private_key(ec.SECP256R1())
    bad_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                            "InterOS HTTPS Journey Test CA")])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA384())
    )

    def make_leaf(key, cn):
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(ca_key, hashes.SHA384())
        )

    good_leaf = make_leaf(good_key, HOST_NAME)
    bad_leaf = make_leaf(bad_key, "other.local")

    def write(path, data):
        with open(path, "wb") as handle:
            handle.write(data)

    ca_der_path = os.path.join(workdir, "journey-ca.der")
    write(ca_der_path, ca_cert.public_bytes(serialization.Encoding.DER))
    ca_key_path = os.path.join(workdir, "journey-ca.key")
    write(ca_key_path, ca_key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))

    def chain_paths(leaf, key, stem):
        chain_path = os.path.join(workdir, stem + "-chain.pem")
        key_path = os.path.join(workdir, stem + "-key.pem")
        with open(chain_path, "wb") as handle:
            handle.write(leaf.public_bytes(serialization.Encoding.PEM))
            handle.write(ca_cert.public_bytes(serialization.Encoding.PEM))
        write(key_path, key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        return chain_path, key_path

    good_chain, good_key_path = chain_paths(good_leaf, good_key, "journey-good")
    bad_chain, bad_key_path = chain_paths(bad_leaf, bad_key, "journey-bad")

    return {
        "ca_der_path": ca_der_path,
        "ca_der": ca_cert.public_bytes(serialization.Encoding.DER),
        "good_chain": good_chain,
        "good_key": good_key_path,
        "bad_chain": bad_chain,
        "bad_key": bad_key_path,
        "ca_subject": str(ca_name),
    }


def make_document(size=DOCUMENT_BYTES):
    """An ASCII HTML document of exactly `size` bytes carrying the marker."""
    head = (b"<!doctype html><html><head><meta charset=\"utf-8\">"
            b"<title>InterOS HTTPS journey</title></head><body><h1>marker:")
    tail = b"</h1><p>the verified channel carried these bytes</p><p>"
    closing = b"</p></body></html>"
    filler = b"interos https journey padding. "
    room = size - len(head) - len(DOC_MARKER) - len(tail) - len(closing)
    assert room > 0
    whole = room // len(filler)
    page = (head + DOC_MARKER + tail
            + filler * whole
            + filler[:room - whole * len(filler)]
            + closing)
    assert len(page) == size, (len(page), size)
    return page


def make_response(document, set_cookie=None):
    headers = [
        b"HTTP/1.1 200 OK",
        b"Content-Type: text/html; charset=utf-8",
        b"Content-Length: %d" % len(document),
    ]
    if set_cookie:
        headers.append(set_cookie)
    headers.append(b"Connection: close")
    return b"\r\n".join(headers) + b"\r\n\r\n" + document


# ------------------------------------------------------- the host TLS fixture ----

class FixtureServer:
    """One loopback TLS 1.3 listener that records what each connection reached.

    Bound to 127.0.0.1 only. Each connection appends one record once it
    resolves: an immediate refusal (the client broke off before keys changed),
    or a completed handshake with the plaintext request the client sent and
    the response this server wrote. The refusal record is the witness that
    legs A/C are verifier refusals and not a socket that never opened; the
    completed records are the witness that legs B/D1/D2 really carried.
    """

    def __init__(self, name, chain_pem, key_pem, response):
        self.name = name
        self.chain_pem = chain_pem
        self.key_pem = key_pem
        self.response = response
        self.records = []
        self.port = None
        self._server = None
        self._thread = None
        self._stop = threading.Event()
        self._context = None

    def start(self):
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(self.chain_pem, self.key_pem)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_3
        self._context.maximum_version = ssl.TLSVersion.TLSv1_3
        # WHY no set_ciphers: OpenSSL 3.0 keeps the TLS 1.3 suites out of that
        # list (setting one raises "No cipher can be selected" under a TLS 1.3
        # pin), and the guest offers exactly TLS_CHACHA20_POLY1305_SHA256, so
        # the intersection is that suite by construction.

        peer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                record = {"server": peer.name, "peer": str(self.client_address),
                          "at": round(time.time(), 2)}
                try:
                    wrapped = peer._context.wrap_socket(self.request, server_side=True)
                except ssl.SSLError as exc:
                    record["handshake"] = "refused: %s" % exc
                    peer.records.append(record)
                    return
                except (ConnectionResetError, BrokenPipeError, OSError) as exc:
                    record["handshake"] = "reset before keys: %r" % exc
                    peer.records.append(record)
                    return
                record["handshake"] = "completed"
                try:
                    cipher = wrapped.cipher()
                    record["negotiated"] = {
                        "version": wrapped.version(),
                        "cipher": list(cipher or ()),
                    }
                except Exception as exc:  # pragma: no cover - diagnostic only
                    record["negotiated"] = "unavailable: %r" % exc
                try:
                    wrapped.settimeout(45)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = wrapped.recv(2048)
                        if not chunk:
                            break
                        buf += chunk
                    record["request"] = buf[:512].decode("latin-1")
                    if buf:
                        wrapped.sendall(peer.response)
                        time.sleep(0.3)
                except Exception as exc:
                    record["after_keys"] = "%r" % exc
                finally:
                    try:
                        wrapped.close()
                    except Exception:
                        pass
                peer.records.append(record)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._server.handle_request()
            except OSError:
                return

    def stop(self):
        self._stop.set()
        if self._server:
            try:
                self._server.server_close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=4)

    def saw_get(self, record):
        return bool(record) and "GET " in (record.get("request") or "")


# --------------------------------------------- TLS record parsers (evidence) ------

def _tls_record(buf, off=0):
    if len(buf) - off < 5:
        return None
    ctype = buf[off]
    version = (buf[off + 1] << 8) | buf[off + 2]
    length = (buf[off + 3] << 8) | buf[off + 4]
    if len(buf) - off - 5 < length:
        return None
    return ctype, version, bytes(buf[off + 5:off + 5 + length]), off + 5 + length


def parse_client_hello(buf):
    """SNI, offered cipher suites, supported groups and key_share groups."""
    out = {"sni": None, "ciphers": None, "groups": None, "key_share_groups": None}
    try:
        rec = _tls_record(buf, 0)
        if rec is None or rec[0] != 22 or rec[2][0] != 1:
            return out
        payload = rec[2]
        hs_len = (payload[1] << 16) | (payload[2] << 8) | payload[3]
        body = payload[4:4 + hs_len]
        p = 2 + 32  # legacy_version + random
        sid_len = body[p]
        p += 1 + sid_len
        cs_len = (body[p] << 8) | body[p + 1]
        p += 2
        out["ciphers"] = [(body[p + 2 * i] << 8) | body[p + 2 * i + 1]
                          for i in range(cs_len // 2)]
        p += cs_len
        comp_len = body[p]
        p += 1 + comp_len
        ext_total = (body[p] << 8) | body[p + 1]
        p += 2
        ext_end = p + ext_total
        while p + 4 <= ext_end:
            etype = (body[p] << 8) | body[p + 1]
            elen = (body[p + 2] << 8) | body[p + 3]
            p += 4
            data = body[p:p + elen]
            p += elen
            if etype == 0x0000 and data:  # server_name
                q = 2
                if q < len(data) and data[q] == 0:
                    q += 1
                    nlen = (data[q] << 8) | data[q + 1]
                    q += 2
                    out["sni"] = data[q:q + nlen].decode("ascii", "replace")
            elif etype == 0x000A and len(data) >= 2:  # supported_groups
                glen = (data[0] << 8) | data[1]
                q = 2
                out["groups"] = [(data[q + 2 * i] << 8) | data[q + 2 * i + 1]
                                 for i in range(glen // 2)]
            elif etype == 0x0033 and len(data) >= 2:  # key_share
                q = 2
                groups = []
                while q + 4 <= len(data):
                    g = (data[q] << 8) | data[q + 1]
                    kl = (data[q + 2] << 8) | data[q + 3]
                    q += 4
                    groups.append(g)
                    q += kl
                out["key_share_groups"] = groups
    except Exception:
        pass
    return out


def parse_server_hello(buf):
    """Negotiated version and key_share group off the plaintext ServerHello."""
    out = {"version": None, "group": None}
    try:
        rec = _tls_record(buf, 0)
        if rec is None or rec[0] != 22 or rec[2][0] != 2:
            return out
        payload = rec[2]
        hs_len = (payload[1] << 16) | (payload[2] << 8) | payload[3]
        body = payload[4:4 + hs_len]
        p = 2 + 32  # legacy_version + random
        sid_len = body[p]
        p += 1 + sid_len
        p += 2 + 1  # cipher_suite + compression
        ext_total = (body[p] << 8) | body[p + 1]
        p += 2
        ext_end = p + ext_total
        while p + 4 <= ext_end:
            etype = (body[p] << 8) | body[p + 1]
            elen = (body[p + 2] << 8) | body[p + 3]
            p += 4
            data = body[p:p + elen]
            p += elen
            if etype == 0x002B and len(data) >= 2:
                # supported_versions carries the negotiated version as a plain
                # two-byte field (0x0304 = TLS 1.3). It does NOT carry a leading
                # type byte, so reading data[1..3] with a data[0]==2 guard was
                # what left `version` None on every real ServerHello while the
                # key_share group still parsed.
                out["version"] = (data[0] << 8) | data[1]
            elif etype == 0x0033 and len(data) >= 4:
                out["group"] = (data[0] << 8) | data[1]
    except Exception:
        pass
    return out


# ------------------------------------------------------------------- the bridge ---

class TcpTlsBridge:
    """Bridges the guest's TCP connection to a host loopback socket, at frames.

    The guest dials 10.0.2.2:<port>; on a socket netdev that frame lands here
    and this harness *is* the peer: it answers ARP, answers DNS from
    10.0.2.3:53, completes the TCP handshake with its own ISN, and relays the
    byte stream to/from 127.0.0.1:<host port> where the fixture server lives.
    Host->guest data is injected MSS-sized and gated on the guest's own ACKs
    (the kernel ACKs every accepted segment), so the 16 KiB receive buffer
    cannot be flooded. Every parsed field below is wire evidence, quoted in
    the report rather than assumed.
    """

    HOST_ISN = 50000
    MSS = 1200

    def __init__(self, harness, host_ports):
        self.h = harness
        self.host_ports = host_ports  # {guest dst port: host port}
        self.arp_replies = 0
        self.dns_queries = []
        self.dns_answers = 0
        self.bad_frames = 0
        self.reset()

    def reset(self):
        # WHY getattr: `__init__` calls reset() before `host_sock` exists, and
        # reset() must not raise on that first call (the first bridge of a run
        # has nothing to close yet).
        host_sock = getattr(self, "host_sock", None)
        if host_sock is not None:
            try:
                host_sock.close()
            except OSError:
                pass
        self.active = False
        self.guest_port = None
        self.guest_dst_port = None
        self.guest_isn = None
        self.forwarded_up_to = None
        self.host_sock = None
        self.host_port = None
        self.host_seq = self.HOST_ISN + 1
        self.host_bytes = 0
        self.guest_bytes = 0
        self.pending = bytearray()
        self.gate_open = True
        self.guest_fin = False
        self.guest_reset = False
        self.host_eof = False
        self.fin_injected = False
        self.guest_acked_fin = False
        self.finished = False
        self.syn_seen = 0
        self.syn_ack_seen = 0
        self.client_hello = bytearray()
        self.server_hello = bytearray()
        self.client_evidence = {}
        self.server_evidence = {}
        self.error = None

    # -- frame entry point -------------------------------------------------

    def handle_frame(self, raw):
        try:
            ef = EthernetFrame.parse(raw)
            if ef.ethertype == EtherType.ARP:
                self._handle_arp(ef)
            elif ef.ethertype == EtherType.IPV4:
                ip = Ipv4Packet.parse(ef.payload)
                if ip.protocol == IpProtocol.UDP:
                    self._handle_udp(raw)
                elif ip.protocol == IpProtocol.TCP:
                    self._handle_tcp(ef, ip)
            # IPv6/other ethertypes: not this journey's traffic; ignored.
        except (ValueError, struct.error, IndexError) as exc:
            self.bad_frames += 1
            self.error = self.error or "frame parse: %r" % exc

    def _handle_arp(self, ef):
        arp = ArpPacket.parse(ef.payload)
        if arp.opcode != ArpOpcode.REQUEST:
            return
        if arp.sender_ip != GUEST_IP:
            return
        for target_ip, mac in ((GATEWAY_IP, GATEWAY_MAC), (DNS_IP, DNS_MAC)):
            if arp.target_ip == target_ip:
                reply = ArpPacket(ArpOpcode.REPLY, mac, target_ip, ef.src_mac, GUEST_IP)
                frame = EthernetFrame(ef.src_mac, mac, EtherType.ARP, reply.serialize())
                self.h.send_frame(frame.serialize(60))
                self.arp_replies += 1
                return

    def _handle_udp(self, raw):
        query = QemuNetworkHarness.parse_dns_query(raw)
        if query is None:
            return
        self.dns_queries.append(query)
        if query["name"].lower() == HOST_NAME:
            # Answer every retransmission: idempotent for the resolver, and a
            # lost first injection cannot strand the dial.
            self.h.inject_dns_answer(query, GATEWAY_IP)
            self.dns_answers += 1

    def _handle_tcp(self, ef, ip):
        if ip.src != GUEST_IP:
            return
        try:
            seg = TcpSegment.parse(ip.payload, ip.src, ip.dst)
        except ValueError:
            self.bad_frames += 1
            return
        if seg.flags & TcpFlags.SYN and not (seg.flags & TcpFlags.ACK):
            if seg.dst_port not in self.host_ports:
                return
            self.syn_seen += 1
            if (not self.active
                    or seg.dst_port != self.guest_dst_port
                    or seg.src_port != self.guest_port):
                # WHY a new SYN supersedes the old connection: the browser may
                # open a second connection while the first is still closing
                # (a fresh source port, or a different port for a new URL).
                # Answering the new SYN with the old socket's SYN-ACK would
                # hand the guest a handshake for the wrong destination, and
                # dropping it would stall the dial until timeout -- which is
                # what a sequential navigation across two ports did before
                # this branch existed. The old host socket is closed and the
                # state rebuilt for the new 4-tuple. The counters are
                # deliberately NOT reset, so the leg still counts every
                # connection it opened.
                self._close_host()
                self.active = False
                self._start_connection(seg)
            elif seg.seq == self.guest_isn and seg.src_port == self.guest_port:
                self._inject_syn_ack()  # retransmission of the connection we own
            return
        if not self.active or self.finished:
            return
        if seg.src_port != self.guest_port or seg.dst_port != self.guest_dst_port:
            return
        if seg.flags & TcpFlags.RST:
            self.guest_reset = True
            self._close_host()
            self.finished = True
            self.active = False
            return
        if seg.flags & TcpFlags.FIN:
            self.guest_fin = True
            self._maybe_finish()
            return
        if seg.payload:
            end = (seg.seq + len(seg.payload)) & 0xFFFFFFFF
            if not seq_ge(end, self.forwarded_up_to):
                return  # duplicate or older than what was already forwarded
            # Bytes already forwarded sit at the front of this segment; a
            # segment wholly past the cursor (the normal case) forwards whole.
            diff = (self.forwarded_up_to - seg.seq) & 0xFFFFFFFF
            offset = diff if diff < len(seg.payload) else 0
            fresh = seg.payload[offset:]
            if fresh and self.host_sock is not None:
                try:
                    self.host_sock.sendall(fresh)
                    self.guest_bytes += len(fresh)
                except OSError as exc:
                    self.error = self.error or "host send: %r" % exc
            self.forwarded_up_to = end
            # WHY the TLS records are re-parsed on every segment instead of
            # being latched on the first: a ClientHello or ServerHello often
            # arrives in more than one segment, and the first partial parse
            # returns a dict full of None (truthy), so a latch would freeze
            # the evidence at whatever the first fragment happened to contain
            # -- losing SNI/groups while the handshake itself succeeded.
            # Re-parsing the growing buffer is idempotent: the parsers read
            # the first record and ignore trailing bytes.
            if len(self.client_hello) < 4096:
                self.client_hello.extend(fresh)
                self.client_evidence = parse_client_hello(self.client_hello)
        # Pure or piggybacked ACK: track how much host data the guest holds.
        if self.host_bytes and seq_ge(seg.ack, self.host_seq):
            self.gate_open = True
            if self.fin_injected:
                self.guest_acked_fin = True

    # -- connection lifecycle ------------------------------------------------

    def _start_connection(self, seg):
        self.active = True
        self.guest_port = seg.src_port
        self.guest_dst_port = seg.dst_port
        self.guest_isn = seg.seq
        self.forwarded_up_to = (seg.seq + 1) & 0xFFFFFFFF
        self.host_port = self.host_ports[seg.dst_port]
        try:
            self.host_sock = socket.create_connection(("127.0.0.1", self.host_port),
                                                      timeout=10)
            self.host_sock.setblocking(False)
        except OSError as exc:
            self.error = "fixture server on 127.0.0.1:%d unreachable: %r" % (
                self.host_port, exc)
            self.host_sock = None
            self.active = False
            return
        self._inject_syn_ack()

    def _inject_syn_ack(self):
        seg = TcpSegment(
            src_port=self.guest_dst_port, dst_port=self.guest_port,
            seq=self.HOST_ISN, ack=(self.guest_isn + 1) & 0xFFFFFFFF,
            flags=TcpFlags.SYN | TcpFlags.ACK, window=65535)
        self._inject(seg)
        self.syn_ack_seen += 1

    def _inject(self, seg):
        ip = Ipv4Packet(src=GATEWAY_IP, dst=GUEST_IP, protocol=IpProtocol.TCP,
                        payload=seg.serialize(GATEWAY_IP, GUEST_IP))
        frame = EthernetFrame(GUEST_MAC, GATEWAY_MAC, EtherType.IPV4, ip.serialize())
        self.h.send_frame(frame.serialize(60))

    def _close_host(self):
        if self.host_sock is not None:
            try:
                self.host_sock.close()
            except OSError:
                pass
            self.host_sock = None

    def _maybe_finish(self):
        if self.host_eof and not self.pending and (self.guest_fin or self.guest_acked_fin
                                                   or not self.fin_injected):
            if not self.fin_injected:
                seg = TcpSegment(
                    src_port=self.guest_dst_port, dst_port=self.guest_port,
                    seq=self.host_seq, ack=self.forwarded_up_to,
                    flags=TcpFlags.FIN | TcpFlags.ACK, window=65535)
                self._inject(seg)
                self.fin_injected = True
                self.host_seq = (self.host_seq + 1) & 0xFFFFFFFF
                return
            self.finished = True
            self.active = False
            self._close_host()

    # -- host side pumping ----------------------------------------------------

    def pump_host(self):
        if not self.active or self.host_sock is None or self.finished:
            return
        if not self.host_eof:
            try:
                data = self.host_sock.recv(4096)
            except BlockingIOError:
                data = None
            except (ConnectionResetError, OSError) as exc:
                data = b""
                self.error = self.error or "host recv: %r" % exc
            if data == b"":
                self.host_eof = True
            elif data:
                self.pending.extend(data)
                self.host_bytes += len(data)
                # WHY re-parse rather than latch: the ServerHello flight can be
                # split across reads, and the first partial parse leaves
                # `version` None while the key_share group is already visible.
                # Re-parsing the growing buffer fills in the rest.
                if len(self.server_hello) < 4096:
                    self.server_hello.extend(data)
                    self.server_evidence = parse_server_hello(self.server_hello)
        while self.gate_open and self.pending:
            n = min(self.MSS, len(self.pending))
            chunk = bytes(self.pending[:n])
            seg = TcpSegment(
                src_port=self.guest_dst_port, dst_port=self.guest_port,
                seq=self.host_seq, ack=self.forwarded_up_to,
                flags=TcpFlags.PSH | TcpFlags.ACK, window=65535, payload=chunk)
            self._inject(seg)
            self.host_seq = (self.host_seq + n) & 0xFFFFFFFF
            del self.pending[:n]
            self.gate_open = False
        if self.host_eof and not self.pending:
            self._maybe_finish()
        elif self.guest_fin and self.host_eof and not self.pending:
            self._maybe_finish()

    def snapshot(self):
        """The wire evidence of the most recent connection, for the report."""
        return {
            "syn_seen": self.syn_seen,
            "syn_ack_seen": self.syn_ack_seen,
            "guest_port": self.guest_port,
            "guest_dst_port": self.guest_dst_port,
            "guest_isn": self.guest_isn,
            "guest_bytes_forwarded": self.guest_bytes,
            "host_bytes_relayed": self.host_bytes,
            "client_hello": dict(self.client_evidence),
            "server_hello": dict(self.server_evidence),
            "guest_fin": self.guest_fin,
            "guest_reset": self.guest_reset,
            "fin_injected": self.fin_injected,
            "error": self.error,
        }


# ------------------------------------------------------------ the journey VM ------

class JourneyHarness(QemuNetworkHarness):
    """The packet harness's VM with the journey's two required differences.

    1. It boots the debug-control-plane image named by `kernel_img` (the
       production image compiles the TLS_TRUST install verbs out, so no leg
       of this journey could install an anchor on it).
    2. It attaches the data disk WRITABLE — no `snapshot=on` — because the
       reboot leg's witnesses are physically written by boot #1 and read by
       boot #2 from the same file: the cookie jar (SYNC flush) and the
       committed trust anchor set (journal kind 14). The boot image stays
       `snapshot=on` and is never written.

    Everything else — the socket netdev, the frame plumbing, the serial pump,
    the pcap, the DNS-answer injection — is the harness's own, inherited or
    extended there. `start()` mirrors `QemuNetworkHarness.start()` exactly
    except for the data-drive line; if the parent's launch ever changes, this
    override must follow it.
    """

    def __init__(self, pcap_filename, boot_image, data_disk):
        super().__init__(pcap_filename)
        self.kernel_img = boot_image
        self.data_disk = data_disk

    def start(self, boot_timeout: float = 60.0):
        if not os.path.exists(self.kernel_img):
            raise FileNotFoundError(f"Missing kernel boot image: {self.kernel_img}")
        if not os.path.exists(self.data_disk):
            with open(self.data_disk, "wb") as f:
                f.truncate(DISK_BYTES)

        netdev_arg = (
            f"socket,id=net0,connect=127.0.0.1:{self.net_port}"
            if self.net_mode == "connect"
            else f"socket,id=net0,listen=127.0.0.1:{self.net_port}"
        )

        cmd = [
            self.qemu_exe,
            "-machine", "q35",
            "-cpu", "qemu64,+rdrand",
            "-device", "piix3-ide,id=ide",
            "-drive", f"file={self.kernel_img},format=raw,if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            # The ONE deliberate difference from the parent: writable, so the
            # cookie jar AND the committed trust anchor (journal kind 14)
            # survive into boot #2.
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
            "-netdev", netdev_arg,
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
            "-m", "1024M",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={self.ser_port},server=on,wait=off",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={self.mon_port},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline",
            "-no-reboot",
        ]

        self.proc = subprocess.Popen(cmd, cwd=self.root)
        self._running = True

        if self.net_mode == "connect":
            self.net_srv.settimeout(15.0)
            self.net_sock, _ = self.net_srv.accept()
        else:
            deadline = time.time() + 15.0
            while time.time() < deadline:
                try:
                    self.net_sock = socket.create_connection(("127.0.0.1", self.net_port), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.2)
            if not self.net_sock:
                self.stop()
                raise RuntimeError("Failed to connect to QEMU netdev stream socket")

        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                self.ser_sock = socket.create_connection(("127.0.0.1", self.ser_port), timeout=1.0)
                break
            except OSError:
                time.sleep(0.2)
        if not self.ser_sock:
            self.stop()
            raise RuntimeError("Failed to connect to guest COM1 serial socket")

        from test_interactive_lifecycle import SerialReader
        self.reader = SerialReader(self.ser_sock)
        self.reader.captured_logs = self.logs

        def pump():
            buf = b""
            while self._running:
                try:
                    data = self.ser_sock.recv(4096)
                    if not data:
                        time.sleep(0.05)
                        continue
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        s = line.decode("utf-8", errors="replace").strip()
                        if s:
                            self.logs.append(s)
                except (socket.timeout, OSError):
                    pass

        self._pump_thread = threading.Thread(target=pump, daemon=True)
        self._pump_thread.start()


# ------------------------------------------------------------- guest actions ------

def boot_to_home(h, budget=BOOT_BUDGET, bridge=None):
    """Wait for the home presentation, pumping the wire through `bridge` if given.

    WHY pump during boot: the guest's gateway ARP who-has is emitted at E1000
    attach, minutes of disk scan into boot on a cold host. Answering it here
    (a) keeps the kernel's in-flight correlation satisfied while the request
    is still in flight, and (b) produces the "[NET LIVE] Real ARP reply
    received" line the journey quotes as its early netdev-health marker.
    """
    since = len(h.logs)
    deadline = time.time() + budget
    while time.time() < deadline:
        for line in h.logs[since:]:
            if "Step 5: Initial presentation complete" in line:
                time.sleep(3.0)
                return True
        if bridge is not None:
            raw = h.recv_frame(timeout=0.2)
            if raw:
                bridge.handle_frame(raw)
            bridge.pump_host()
        else:
            time.sleep(0.3)
        if h.proc is not None and h.proc.poll() is not None:
            return False
    return False


def launch_browser(h, budget=LAUNCH_BUDGET):
    since = len(h.logs)
    h.send_console_cmd("APP_LAUNCH browser")
    deadline = time.time() + budget
    while time.time() < deadline:
        for line in h.logs[since:]:
            if "Browser canvas presented to scanout buffer." in line or "[BROWSER APP]" in line:
                time.sleep(2.0)
                return True
        if h.proc is not None and h.proc.poll() is not None:
            return False
        time.sleep(0.3)
    return False


def type_url(h, url, pause=0.05):
    h.send_console_cmd("TAP %d %d" % PILL_TAP)
    time.sleep(1.2)
    h.send_console_cmd("TAP %d %d" % CLEAR_TAP)
    time.sleep(1.2)
    for ch in url:
        h.send_console_cmd("INPUT_KEY %d" % ord(ch))
        time.sleep(pause)
    h.send_console_cmd("INPUT_KEYCODE ENTER")
    time.sleep(1.0)


def wait_line(h, needle, since, budget):
    """The first line at/after `since` carrying `needle`, or None."""
    deadline = time.time() + budget
    while time.time() < deadline:
        for line in h.logs[since:]:
            if needle in line:
                return line
        time.sleep(0.2)
    return None


def console_cmd_expect(h, line, expect, budget=ANCHOR_BUDGET):
    """One console verb and the line it produced, or None within the budget."""
    since = len(h.logs)
    h.send_console_cmd(line)
    return wait_line(h, expect, since, budget)


def install_anchor(h, der, label=ANCHOR_LABEL):
    """Send a root DER over the console the way an operator would: in chunks.

    Returns (der_len, ack_lines) where ack_lines are the guest's own
    ``[TLS_TRUST]`` acknowledgements, quoted in the report.
    """
    hex_all = der.hex()
    ack_lines = []
    hit = console_cmd_expect(h, "TLS_TRUST_BEGIN %d" % len(der), "[TLS_TRUST] READY")
    if hit is None:
        return len(der), ["(BEGIN never acked)"]
    ack_lines.append(log_line(hit))
    for offset in range(0, len(der), ANCHOR_CHUNK_BYTES):
        part = hex_all[offset * 2:(offset + ANCHOR_CHUNK_BYTES) * 2]
        line = "TLS_TRUST_CHUNK %d %s" % (offset, part)
        assert len(line) <= MAX_CONSOLE_LINE, "chunk line would be dropped by the console"
        # WHY the offset is part of the needle: acks lag when the guest is busy,
        # and a bare "CHUNK" match lets one chunk's ack answer for the next.
        hit = console_cmd_expect(h, line, "[TLS_TRUST] CHUNK offset=%d " % offset)
        if hit is None:
            ack_lines.append("(CHUNK offset=%d never acked)" % offset)
            return len(der), ack_lines
        ack_lines.append(log_line(hit))
    hit = console_cmd_expect(h, "TLS_TRUST_COMMIT %s" % label, "[TLS_TRUST] ANCHOR")
    if hit is None:
        ack_lines.append("(COMMIT never acked)")
    else:
        ack_lines.append(log_line(hit))
    return len(der), ack_lines


def attempt_duplicate_install(h, der, label=ANCHOR_LABEL):
    """Re-send the SAME CA over a store that already holds it; return the replies.

    The store's duplicate invariant is byte-based (`install` in
    kernel/src/crypto/tls_trust.rs refuses `a.der() == der`), so COMMIT over
    an already-installed anchor answers "[TLS_TRUST] REJECT that anchor is
    already installed" and the store keeps exactly what it held. WHY this is
    a proof and not a failure: if the anchor had been lost at a reboot, this
    very install would have SUCCEEDED (position=0 + a durable ack) instead.
    The refusal is the evidence the restore took effect. WHY the full
    transfer and not a shortcut: the refusal must come out of the commit door
    the boot-1 install went through, chunk staging included — that is the
    operator's reinstall path, exactly.
    """
    hex_all = der.hex()
    reply_lines = []
    hit = console_cmd_expect(h, "TLS_TRUST_BEGIN %d" % len(der), "[TLS_TRUST] READY")
    if hit is None:
        return ["(BEGIN never acked)"]
    reply_lines.append(log_line(hit))
    for offset in range(0, len(der), ANCHOR_CHUNK_BYTES):
        part = hex_all[offset * 2:(offset + ANCHOR_CHUNK_BYTES) * 2]
        line = "TLS_TRUST_CHUNK %d %s" % (offset, part)
        assert len(line) <= MAX_CONSOLE_LINE, "chunk line would be dropped by the console"
        hit = console_cmd_expect(h, line, "[TLS_TRUST] CHUNK offset=%d " % offset)
        if hit is None:
            reply_lines.append("(CHUNK offset=%d never acked)" % offset)
            return reply_lines
        reply_lines.append(log_line(hit))
    hit = console_cmd_expect(h, "TLS_TRUST_COMMIT %s" % label, "[TLS_TRUST] REJECT")
    if hit is None:
        reply_lines.append("(COMMIT never answered)")
    else:
        reply_lines.append(log_line(hit))
    return reply_lines


def list_anchors(h):
    since = len(h.logs)
    h.send_console_cmd("TLS_TRUST_LIST")
    hit = h.wait_for_serial("[TLS_TRUST] anchors=", timeout=ANCHOR_BUDGET, since=since)
    if hit is None:
        return "(TLS_TRUST_LIST never answered)"
    time.sleep(0.6)
    return " | ".join(log_line(l) for l in h.logs[since:] if "[TLS_TRUST]" in l)


def capture_scanout(h, name):
    """One monitor screendump -> (width, height, rgb24 bytes), or None."""
    from verify_acr_x86 import capture_monitor_screendump
    ppm = Path(WORK_DIR) / (name + ".ppm")
    try:
        width, height, pixels = capture_monitor_screendump(h.mon_port, ppm)
        return width, height, pixels
    except Exception as exc:
        print("[journey] screendump %s failed: %r" % (name, exc))
        return None


def capture_settled(h, name, settle_wait=2.0, repaint=True):
    """Capture the scanout once the compositor has repainted the toolbar.

    WHY a settle and not an instant dump: the page content and the toolbar do
    not have to flip in the same tick, and the padlock is painted by the
    toolbar. A scanout taken in the same instant as the guest's verdict can
    carry the previous frame's toolbar (the leg C first capture did), which
    would read as either a stale lit mark or a missing one. A short settle
    plus a tap on the omnibox forces a toolbar repaint; tapping the field does
    not navigate.
    """
    time.sleep(settle_wait)
    if repaint:
        h.send_console_cmd("TAP %d %d" % PILL_TAP)
        time.sleep(1.0)
    return capture_scanout(h, name)


def await_padlock_state(h, name, want_lit, budget=20.0, interval=1.0, nudge_tap=False):
    """Poll the scanout until the padlock region stably shows the wanted state.

    WHY polling instead of one fixed sleep: measured on this build, the page
    content lands before the toolbar repaint that carries the padlock -- the
    lock was absent for several seconds after the verdict and present (106 dark
    pixels) once the toolbar repainted. A single capture can therefore race the
    toolbar and read as a missing mark on a page that draws it correctly. This
    captures without the omnibox tap (which can repaint the toolbar into a
    focused state) and, when `nudge_tap`, taps the omnibox once to force a
    toolbar repaint before polling, then keeps sampling until the region has
    held `want_lit` (or, for a refused page, held 0) for two consecutive
    captures, or the budget runs out. Returns
    (scanout_or_None, dark_count, seconds_elapsed, samples) where samples is
    the list of (elapsed_s, dark) observations, quoted in the report.
    """
    if nudge_tap:
        # WHY a nudge: the toolbar repaint that carries the lock can be
        # deferred; tapping the omnibox forces a toolbar repaint without
        # navigating, so the lock is drawn promptly and deterministically.
        h.send_console_cmd("TAP %d %d" % PILL_TAP)
        time.sleep(1.0)
    observations = []
    stable_runs = 0
    started = time.time()
    deadline = started + budget
    last = None
    while time.time() < deadline:
        cap = capture_scanout(h, name)
        if cap is None:
            time.sleep(interval)
            continue
        w, _hh, px = cap
        dark = dark_pixel_count(px, w, PADLOCK_REGION)
        elapsed = round(time.time() - started, 2)
        observations.append((elapsed, dark))
        last = (cap, dark)
        if (dark > PADLOCK_LIT_FLOOR) == want_lit:
            stable_runs += 1
            if stable_runs >= 2:
                return last, dark, observations[-1][0], observations
        else:
            stable_runs = 0
        time.sleep(interval)
    if last is not None:
        return last, last[1], observations[-1][0] if observations else 0.0, observations
    return None, 0, 0.0, observations


def dark_pixel_count(pixels, width, region, near_black=NEAR_BLACK):
    x0, y0, x1, y1 = region
    count = 0
    for y in range(y0, y1):
        row = y * width * 3
        for x in range(x0, x1):
            idx = row + x * 3
            if (pixels[idx] <= near_black and pixels[idx + 1] <= near_black
                    and pixels[idx + 2] <= near_black):
                count += 1
    return count


def ink_pixel_count(pixels, width, region):
    """Dark-ish ink on the light page: sum of channels below 400."""
    x0, y0, x1, y1 = region
    count = 0
    for y in range(y0, y1, 2):
        row = y * width * 3
        for x in range(x0, x1, 2):
            idx = row + x * 3
            if pixels[idx] + pixels[idx + 1] + pixels[idx + 2] < 400:
                count += 1
    return count


def changed_sample_count(before, after, width, stride=8):
    changed = 0
    limit = min(len(before), len(after))
    step = 3 * stride
    for idx in range(0, limit - 2, step):
        if (before[idx] != after[idx] or before[idx + 1] != after[idx + 1]
                or before[idx + 2] != after[idx + 2]):
            changed += 1
    return changed


# ------------------------------------------------------------------ leg runner ----

def find_in_window(logs, since, needles):
    for line in logs[since:]:
        for needle in needles:
            if needle in line:
                return line
    return None


def wait_server_record(server, before_count, budget=15.0):
    """The record a server appended after `before_count`, or None.

    WHY a wait and not `records[-1]`: the guest's verdict line and the
    server's per-connection record are written by different processes, and
    the server resolves its record a moment after it closes (refusal legs)
    or after a short linger (carried legs). Reading the list the instant the
    guest speaks can race the record into null.
    """
    deadline = time.time() + budget
    while time.time() < deadline:
        if len(server.records) > before_count:
            return server.records[-1]
        time.sleep(0.2)
    return None


def parse_leg_window(logs, since):
    row = {"echoed_url": None, "verdict": None, "verdict_line": None,
           "bytes": None, "trunc": None, "err": None, "doc_len": None,
           "proto_fault": None, "is_envelope": None, "crash": []}
    for line in logs[since:]:
        if "[BROWSER APP] Navigation target:" in line:
            cleaned = log_line(line)
            pos = cleaned.find("[BROWSER APP] Navigation target:")
            if pos >= 0:
                row["echoed_url"] = cleaned[pos + len("[BROWSER APP] Navigation target:"):].strip()[:160]
        m = re.search(r"fetch_over_tcp bytes=(\d+) trunc=(\d) err=(-?\d+)", line)
        if m:
            row["bytes"] = int(m.group(1))
            row["trunc"] = m.group(2)
            row["err"] = int(m.group(3))
            row["verdict"] = row["verdict"] or "carried"
            row["verdict_line"] = row["verdict_line"] or line
        m = re.search(r"decode: doc_len=(\d+) proto_fault=(\d) is_envelope=(\d)", line)
        if m:
            row["doc_len"] = int(m.group(1))
            row["proto_fault"] = m.group(2)
            row["is_envelope"] = m.group(3)
        if REFUSED_LINE in line:
            row["verdict"] = "refused"
            row["verdict_line"] = line
        if DNS_UNRESOLVED_LINE in line and row["verdict"] not in ("carried",):
            row["verdict"] = "dns-unresolved"
            row["verdict_line"] = line
        if any(mark in line for mark in CRASH_MARKS) and "REJECT" not in line:
            row["crash"].append(line)
    return row


def run_leg_with_dns_retry(h, bridge, url, expect, attempts=2, budget=LEG_BUDGET):
    """Run a leg, retrying a transient pre-resolve stall.

    WHY a retry: on a cold boot the first navigation can end with
    "The host name was not resolved" and not one DNS packet on the wire -- a
    pre-resolve stall, not a verdict. The negative controls have to reach the
    TLS stage to mean anything, and the post-reboot carried leg (D1) has to
    reach its verdict at all, so the leg is retried once. A leg that still
    never produces DNS/TCP is reported as such: the retry cannot hide a real
    resolution failure, only ride out a transient one.
    """
    row = None
    for attempt in range(attempts):
        row = run_leg(h, bridge, url, expect, budget=budget)
        # WHY the retry also covers a leg with no DNS at all: after a reboot the
        # first navigation can start from a stale address-bar focus or a
        # half-typed field, so no DNS packet ever leaves the guest and the leg
        # would otherwise look like a refusal that never happened. A leg that
        # produced DNS or a SYN is a real attempt and is not re-run; only a leg
        # that produced neither is treated as a transient navigation miss.
        if row["verdict"] != "dns-unresolved" or row["syn_captured"] >= 1:
            return row
        if row["dns_queries"] < 1 and row["syn_captured"] < 1 and attempt + 1 < attempts:
            print("[journey] %s: attempt %d produced no DNS and no SYN; "
                  "re-entering the navigation" % (url, attempt + 1))
            # Give the compositor a moment to settle the toolbar/field before
            # retyping, so the retry does not paste into a stale focus.
            time.sleep(2.0)
            continue
        print("[journey] %s: no DNS/TCP on attempt %d (transient pre-resolve "
              "stall); retrying" % (url, attempt + 1))
        time.sleep(2.0)
    return row


def run_leg(h, bridge, url, expect, budget=LEG_BUDGET):
    """Type one URL, pump the wire until the guest's verdict, gather evidence."""
    since = len(h.logs)
    # WHY the baselines are taken AFTER reset(): reset() zeroes syn_seen, so
    # capturing it before the reset would report a negative count on every leg
    # after the first. The DNS counters are cumulative and never reset, so a
    # post-reset baseline still counts only this leg's queries/answers.
    bridge.reset()
    dns_before = len(bridge.dns_queries)
    answers_before = bridge.dns_answers
    syn_before = bridge.syn_seen
    type_url(h, url)

    deadline = time.time() + budget
    row = None
    while time.time() < deadline:
        raw = h.recv_frame(timeout=0.2)
        if raw:
            bridge.handle_frame(raw)
        bridge.pump_host()
        row = parse_leg_window(h.logs, since)
        if expect == "carried":
            if row["bytes"] is not None and row["doc_len"] is not None:
                break
            if row["verdict"] in ("refused", "dns-unresolved"):
                break  # one navigation gives one verdict; do not burn the budget
        elif expect == "refused":
            if row["verdict"] == "refused":
                break
        if row["verdict"] == "dns-unresolved" or row["crash"]:
            break
        if h.proc is not None and h.proc.poll() is not None:
            break
    row = row or parse_leg_window(h.logs, since)
    row["url"] = url
    row["dns_queries"] = len(bridge.dns_queries) - dns_before
    row["dns_answers"] = bridge.dns_answers - answers_before
    row["syn_captured"] = bridge.syn_seen - syn_before
    row["bridge"] = bridge.snapshot()
    row["tcp_established"] = bool(find_in_window(h.logs, since, ["[TCP ESTABLISHED]"]))
    return row


# ----------------------------------------------------------------------- ledger ----

class Ledger:
    def __init__(self):
        self.rows = []

    def check(self, name, ok, detail):
        self.rows.append((name, bool(ok), detail))
        print("  [%s] %s\n         %s" % ("PASS" if ok else "FAIL", name, detail))
        return bool(ok)

    @property
    def failed(self):
        return [name for name, ok, _ in self.rows if not ok]


def dump_tail(h, n=30):
    print("  --- serial tail ---")
    for line in h.logs[-n:]:
        print("  | %s" % line[:200])
    print("  --------------------")


# ------------------------------------------------------------------------ main ----

def main():
    print("=" * 72)
    print(" InterOS guest-browser HTTPS journey (DNS -> TCP -> TLS 1.3 -> scanout)")
    print("=" * 72)

    # -- preflight -----------------------------------------------------------
    exe = find_qemu("qemu-system-x86_64.exe" if os.name == "nt" else "qemu-system-x86_64")
    try:
        subprocess.run([exe, "--version"], capture_output=True, check=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        print("SKIP: qemu-system-x86_64 is not available on this machine")
        return 2
    try:
        import cryptography
    except ImportError:
        print("SKIP: the fixture CA needs the `cryptography` module, absent here")
        return 2

    if not os.path.exists(BOOT_IMAGE):
        print("SKIP: debug-control-plane boot image missing: %s" % BOOT_IMAGE)
        print("      (the journey installs a trust anchor over TLS_TRUST_*; the")
        print("      production image compiles those verbs out)")
        return 2
    with open(BOOT_IMAGE, "rb") as handle:
        blob = handle.read()
    if b"[TLS_TRUST] READY bytes=" not in blob:
        print("SKIP: %s lacks the debug-control-plane TLS_TRUST verbs; the anchor"
              % BOOT_IMAGE)
        print("      cannot be installed on it, so every leg would refuse for the")
        print("      wrong reason. SKIP, not a pass.")
        return 2

    boot_sha = sha256_of(BOOT_IMAGE)
    print("[journey] boot image : %s" % BOOT_IMAGE)
    print("[journey] boot sha256: %s (%d bytes, mtime %s)"
          % (boot_sha, os.path.getsize(BOOT_IMAGE),
             time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(BOOT_IMAGE)))))
    if os.path.exists(PROD_IMAGE):
        print("[journey] prod image : %s" % PROD_IMAGE)
        print("[journey] prod sha256: %s (%d bytes) — recorded, NOT booted: it has"
              % (sha256_of(PROD_IMAGE), os.path.getsize(PROD_IMAGE)))
        print("           no TLS_TRUST install verbs (debug-control-plane off)")
    else:
        print("[journey] prod image : (absent)")
    print("[journey] host ssl   : %s (OpenSSL %s)" % (ssl.OPENSSL_VERSION, ssl.OPENSSL_VERSION))
    print("[journey] crypto lib : %s" % cryptography.__version__)
    print("[journey] peer       : LOCAL test CA on 127.0.0.1 (loopback fixture only;")
    print("           public-endpoint TLS is untested by design)")
    print("[journey] no photon/latency claims are made by this suite")

    os.makedirs(WORK_DIR, exist_ok=True)
    if os.path.exists(DATA_DISK):
        try:
            os.remove(DATA_DISK)
        except OSError as exc:
            print("FAIL: the previous run's data disk is locked (%r); a stale QEMU" % exc)
            print("      process is probably holding it. Free it and re-run.")
            return 1
    with open(DATA_DISK, "wb") as handle:
        handle.truncate(DISK_BYTES)
    print("[journey] data disk  : %s (%d MiB, fresh this run, attached WRITABLE so"
          % (DATA_DISK, DISK_BYTES // (1024 * 1024)))
    print("           the cookie jar AND the committed trust anchor survive the"
          " reboot leg)")

    fixtures = generate_fixtures(WORK_DIR)
    ca_der = fixtures["ca_der"]
    if len(ca_der) > 2048:
        print("FAIL: the generated CA DER is %d bytes, past the 2048 the store holds"
              % len(ca_der))
        return 1
    print("[journey] fixture CA : %s, secp384r1 self-signed, DER %d bytes"
          % (fixtures["ca_subject"], len(ca_der)))
    print("[journey] fixture    : good leaf SAN dNSName=%s, bad leaf SAN dNSName=other.local,"
          % HOST_NAME)
    print("           both secp256r1, signed ecdsa-with-SHA384 by the test CA")

    document = make_document()
    cookie_exp = http_date(datetime.datetime.now(datetime.timezone.utc)
                           + datetime.timedelta(days=180))
    set_cookie = ("Set-Cookie: %s=%s; Path=/; Expires=%s"
                  % (COOKIE_NAME, COOKIE_VALUE, cookie_exp)).encode()
    good_response = make_response(document, set_cookie)
    bad_response = make_response(document)
    print("[journey] document   : %d bytes (marker %s); good response %d bytes"
          % (len(document), DOC_MARKER.decode(), len(good_response)))
    print("[journey] cookie     : %s=%s; Expires=%s (explicit future expiry: the jar"
          % (COOKIE_NAME, COOKIE_VALUE, cookie_exp))
    print("           refuses session cookies on reload)")

    good_server = FixtureServer("good", fixtures["good_chain"], fixtures["good_key"],
                                good_response).start()
    bad_server = FixtureServer("bad", fixtures["bad_chain"], fixtures["bad_key"],
                               bad_response).start()
    host_ports = {GOOD_GUEST_PORT: good_server.port, WRONG_GUEST_PORT: bad_server.port}
    print("[journey] fixture servers: good 127.0.0.1:%d, wrong-name 127.0.0.1:%d"
          % (good_server.port, bad_server.port))

    ledger = Ledger()
    serial_logs = {}
    guest = None
    exit_code = 1
    interrupted = False
    try:
        # ================================================================ BOOT 1
        print("\n--- BOOT 1: no anchor -> install -> verified page -> wrong name ---")
        guest = JourneyHarness(os.path.join(WORK_DIR, "trace-boot1.pcap"),
                               BOOT_IMAGE, DATA_DISK)
        guest.start()
        bridge = TcpTlsBridge(guest, host_ports)
        if not boot_to_home(guest, bridge=bridge):
            ledger.check("boot1: guest reached the home presentation", False,
                          "no 'Step 5: Initial presentation complete' within budget")
            dump_tail(guest)
            raise RuntimeError("boot 1 never finished presenting")
        ledger.check("boot1: guest reached the home presentation", True,
                     "'Step 5: Initial presentation complete' observed")
        arp_line = wait_line(guest, "[NET LIVE] Real ARP reply received", 0, 5.0)
        ledger.check(
            "boot1: the gateway ARP who-has was answered and the guest logged the "
            "real reply (netdev path healthy before any leg)",
            arp_line is not None and bridge.arp_replies >= 1,
            "%s (arp replies sent: %d)" % ((arp_line or "(no reply line)")[:170],
                                           bridge.arp_replies))

        boot_trust_lines = [log_line(l) for l in guest.logs if "[TLS_TRUST]" in l]
        ledger.check(
            "boot1: the device booted with no trust anchor (fresh disk; nothing "
            "committed yet)",
            any("No trust anchor is installed" in l for l in boot_trust_lines),
            boot_trust_lines[0] if boot_trust_lines else "(no boot trust line)")

        if not launch_browser(guest):
            ledger.check("boot1: browser canvas presented", False, "no launch ack")
            dump_tail(guest)
            raise RuntimeError("the browser never came up")
        ledger.check("boot1: browser canvas presented", True,
                     "'Browser canvas presented to scanout buffer.' observed")

        # -- leg A: no anchor --------------------------------------------------
        before_list = list_anchors(guest)
        ledger.check("leg A: the store reports itself empty before anything is installed",
                     "anchors=0" in before_list, before_list[:160])
        scanout_a0 = capture_scanout(guest, "legA-before")
        good_before_a = len(good_server.records)
        row_a = run_leg_with_dns_retry(guest, bridge,
                            "https://%s:%d/no-anchor" % (HOST_NAME, GOOD_GUEST_PORT),
                            expect="refused")
        (scanout_a1, dark_a1, dark_a1_elapsed, ladder_a1) = await_padlock_state(
            guest, "legA-after", want_lit=False, budget=10.0)
        print("[journey] leg A padlock: dark=%d at %.2fs (want 0), observations=%r"
              % (dark_a1, dark_a1_elapsed, ladder_a1))
        rec_a = wait_server_record(good_server, good_before_a, budget=40.0)
        ledger.check(
            "leg A: the guest dialled DNS for interos.local and the harness answered "
            "from 10.0.2.3:53",
            row_a["dns_queries"] >= 1 and row_a["dns_answers"] >= 1,
            "queries=%d answers=%d" % (row_a["dns_queries"], row_a["dns_answers"]))
        ledger.check(
            "leg A: the DNS answer was accepted — the guest dialled the resolved "
            "address 10.0.2.2:8443 (TCP SYN captured and bridged)",
            row_a["syn_captured"] >= 1 and row_a["bridge"]["guest_dst_port"] == GOOD_GUEST_PORT,
            "syn=%s guest_dst=%s guest_isn=%s"
            % (row_a["syn_captured"], row_a["bridge"]["guest_dst_port"],
               row_a["bridge"]["guest_isn"]))
        ledger.check(
            "leg A: the guest refused the TLS handshake with no anchor installed",
            row_a["verdict"] == "refused",
            "guest said: %s" % (row_a["verdict_line"] or "no verdict within the window"))
        ledger.check(
            "leg A: no document was carried or decoded",
            row_a["bytes"] is None and row_a["doc_len"] is None,
            "bytes=%s doc_len=%s" % (row_a["bytes"], row_a["doc_len"]))
        ledger.check(
            "leg A: the fixture server either took the connection without an HTTP "
            "request or never recorded one (a verifier abort leaves no plaintext)",
            rec_a is None or not good_server.saw_get(rec_a),
            "server record: %s" % json.dumps({k: v for k, v in (rec_a or {}).items()
                                              if k != "request"}, default=str)[:220])
        if scanout_a1 and scanout_a1[0] is not None:
            w, hh, px = scanout_a1[0]
            ledger.check(
                "leg A: no lit TLS mark in the scanout padlock region (page not rendered)",
                (w, hh) == (720, 1440) and dark_a1 == 0,
                "geometry=%sx%s dark padlock-region pixels=%d (want 0); stable after "
                "%.2fs, observations=%r"
                % (w, hh, dark_a1, dark_a1_elapsed, ladder_a1))
        else:
            ledger.check("leg A: scanout captured for the padlock check", False,
                         "screendump unavailable")
        if row_a["crash"]:
            ledger.check("leg A: no guest crash marks", False, row_a["crash"][0][:200])

        # -- install the anchor -------------------------------------------------
        anchor_bytes, install_lines = install_anchor(guest, ca_der)
        after_list = list_anchors(guest)
        committed = [l for l in install_lines if l and "[TLS_TRUST] ANCHOR" in l]
        durable = [l for l in committed
                   if "durable=journal-kind-%d-generation-" % TLS_ANCHOR_JOURNAL_KIND in l]
        ledger.check(
            "anchor: the test CA DER committed to the persistent journal (kind %d) "
            "and the store lists it" % TLS_ANCHOR_JOURNAL_KIND,
            bool(durable) and ANCHOR_LABEL in after_list and "anchors=1" in after_list,
            "%s | %s" % ((durable[-1][:170] if durable
                          else (committed[-1][:170] if committed else "(no ANCHOR ack)")),
                         after_list[:150]))

        # -- leg B: the verified journey ---------------------------------------
        scanout_b0 = capture_scanout(guest, "legB-before")
        good_before_b = len(good_server.records)
        row_b = run_leg(guest, bridge,
                        "https://%s:%d/verified-page" % (HOST_NAME, GOOD_GUEST_PORT),
                        expect="carried")
        # WHY polling instead of one fixed sleep: measured on this build the page
        # content lands before the toolbar repaint that carries the padlock
        # (absent at 0.5s/1.5s, present by ~3s), so a single capture can race
        # the toolbar and read as a missing mark on a page that draws it.
        # Capture unfocused and wait for the lock to be stably lit.
        (scanout_b1, dark_b, dark_b_elapsed, ladder_b) = await_padlock_state(
            guest, "legB-after", want_lit=True, budget=20.0, nudge_tap=True)
        print("[journey] leg B padlock: dark=%d at %.2fs, observations=%r"
              % (dark_b, dark_b_elapsed, ladder_b))
        rec_b = wait_server_record(good_server, good_before_b)
        ev = row_b["bridge"]
        carried = (row_b["bytes"] == len(good_response) and row_b["trunc"] == "0"
                   and row_b["err"] == 0 and row_b["doc_len"] == len(document))
        ledger.check(
            "leg B: the guest carried the fixture payload whole (bytes=%d trunc=0 "
            "err=0, doc_len=%d)" % (len(good_response), len(document)),
            carried,
            "bytes=%s trunc=%s err=%s doc_len=%s proto_fault=%s is_envelope=%s | %s"
            % (row_b["bytes"], row_b["trunc"], row_b["err"], row_b["doc_len"],
               row_b["proto_fault"], row_b["is_envelope"],
               (row_b["verdict_line"] or "no verdict line")[:170]))
        ledger.check(
            "leg B: the echoed navigation target is the URL this suite typed",
            row_b["echoed_url"] == "https://%s:%d/verified-page" % (HOST_NAME, GOOD_GUEST_PORT),
            "echoed: %r" % row_b["echoed_url"])
        ledger.check(
            "leg B: the guest's TCP connection reached [TCP ESTABLISHED]",
            row_b["tcp_established"],
            "marker seen: %s" % row_b["tcp_established"])
        sni = ev["client_hello"].get("sni")
        groups = ev["client_hello"].get("groups") or []
        ledger.check(
            "leg B: the ClientHello advertised SNI=%s with groups [X25519MLKEM768, X25519]"
            % HOST_NAME,
            sni == HOST_NAME and 0x11EC in groups and 0x001D in groups,
            "sni=%r groups=%r key_share=%r ciphers=%r"
            % (sni, [hex(g) for g in groups],
               [hex(g) for g in (ev["client_hello"].get("key_share_groups") or [])],
               [hex(c) for c in (ev["client_hello"].get("ciphers") or [])]))
        sgroup = ev["server_hello"].get("group")
        sver = ev["server_hello"].get("version")
        ledger.check(
            "leg B: the ServerHello negotiated TLS 1.3 with a group the client advertised",
            sver == 0x0304 and sgroup in (0x001D, 0x11EC),
            "version=%s group=%s (0x001D = classical X25519 fallback, 0x11EC = hybrid; "
            "OpenSSL 3.0 has no hybrid group, so the fallback is expected on this host)"
            % (hex(sver) if sver else None, hex(sgroup) if sgroup else None))
        ledger.check(
            "leg B: the fixture server completed the handshake and read the plaintext GET",
            rec_b is not None and rec_b.get("handshake") == "completed"
            and good_server.saw_get(rec_b) and "GET /verified-page " in rec_b.get("request", ""),
            "server: %s" % json.dumps({k: v for k, v in (rec_b or {}).items()
                                       if k != "request"}, default=str)[:220])
        if rec_b and rec_b.get("negotiated") and isinstance(rec_b["negotiated"], dict):
            ledger.check(
                "leg B: the negotiated suite is TLSv1.3 / TLS_CHACHA20_POLY1305_SHA256 "
                "(the guest's only suite)",
                rec_b["negotiated"].get("version") == "TLSv1.3"
                and (rec_b["negotiated"].get("cipher") or [""])[0] == "TLS_CHACHA20_POLY1305_SHA256",
                "negotiated: %r" % (rec_b["negotiated"],))
        if scanout_b0 and scanout_b1 and scanout_b1[0] is not None:
            (w0, h0, px0) = scanout_b0
            (w1, h1, px1) = scanout_b1[0]
            changed = changed_sample_count(px0, px1, w1)
            ink = ink_pixel_count(px1, w1, CONTENT_BAND)
            ledger.check(
                "leg B: the rendered page changed the scanout (720x1440, %d changed "
                "samples, %d ink samples in the content band)" % (changed, ink),
                (w1, h1) == (720, 1440) and changed > CHANGED_FLOOR and ink > INK_FLOOR,
                "geometry=%sx%s changed=%d (floor %d) ink=%d (floor %d)"
                % (w1, h1, changed, CHANGED_FLOOR, ink, INK_FLOOR))
            ledger.check(
                "leg B: the TLS mark is lit in the scanout padlock region (near-black "
                "padlock = verified channel per toolbar_pixel)",
                dark_b > PADLOCK_LIT_FLOOR,
                "dark padlock-region pixels=%d (floor %d; #0A0A0A glyph on the white "
                "field); stable after %.2fs, observations=%r"
                % (dark_b, PADLOCK_LIT_FLOOR, dark_b_elapsed, ladder_b))
        else:
            ledger.check("leg B: scanout frames captured", False, "screendump unavailable")
        if row_b["crash"]:
            ledger.check("leg B: no guest crash marks", False, row_b["crash"][0][:200])

        # -- leg C: wrong-name certificate --------------------------------------
        bad_before = len(bad_server.records)
        row_c = run_leg_with_dns_retry(guest, bridge,
                            "https://%s:%d/wrong-name" % (HOST_NAME, WRONG_GUEST_PORT),
                            expect="refused")
        # WHY polling for the refused legs too: the toolbar repaint lags the
        # content, and a refused page must settle to NO lock. Sampling until the
        # region stably reads 0 (or the budget runs out) keeps the assertion
        # from passing or failing on a mid-repaint frame.
        (scanout_c1, dark_c1, dark_c1_elapsed, ladder_c1) = await_padlock_state(
            guest, "legC-after", want_lit=False, budget=10.0)
        print("[journey] leg C padlock: dark=%d at %.2fs (want 0), observations=%r"
              % (dark_c1, dark_c1_elapsed, ladder_c1))
        rec_c = wait_server_record(bad_server, bad_before, budget=40.0)
        ledger.check(
            "leg C: with the SAME anchor installed, the guest refused the leaf whose "
            "SAN is other.local (identity refusal, not a trust refusal)",
            row_c["verdict"] == "refused",
            "guest said: %s" % (row_c["verdict_line"] or "no verdict within the window"))
        ledger.check(
            "leg C: with the SAME anchor installed, the wrong-name server read no "
            "HTTP request (or never recorded one, an identity abort)",
            rec_c is None or not bad_server.saw_get(rec_c),
            "server record: %s" % json.dumps({k: v for k, v in (rec_c or {}).items()
                                              if k != "request"}, default=str)[:220])
        if scanout_c1 and scanout_c1[0] is not None:
            w, hh, px = scanout_c1[0]
            ledger.check(
                "leg C: no lit TLS mark in the scanout padlock region",
                dark_c1 == 0,
                "dark padlock-region pixels=%d (want 0); stable after %.2fs, "
                "observations=%r" % (dark_c1, dark_c1_elapsed, ladder_c1))
        ledger.check(
            "leg C: the anchor is still installed (the refusal was the name)",
            "anchors=1" in list_anchors(guest), "(see TLS_TRUST_LIST above)")

        # -- flush the jar and shut down cleanly ---------------------------------
        sync_hit = console_cmd_expect(guest, "SYNC", "[SYNC] status=", budget=30.0)
        ledger.check("boot1: SYNC flushed the cookie jar to the data disk",
                     sync_hit is not None and "status=OK" in sync_hit,
                     str(sync_hit)[:160])
        serial_logs["boot1"] = list(guest.logs)
        shutdown_since = len(guest.logs)
        guest.send_console_cmd("SHUTDOWN")
        wait_line(guest, "[SYSTEM] Clean shutdown requested via COM1 serial.",
                  shutdown_since, 20.0)
        deadline = time.time() + 25
        while time.time() < deadline and guest.proc.poll() is None:
            time.sleep(0.5)
        ledger.check("boot1: clean shutdown (QEMU exited)",
                     guest.proc.poll() is not None,
                     "exit=%s" % guest.proc.poll())
        guest.stop()
        guest = None

        # ================================================================ BOOT 2
        print("\n--- BOOT 2: reboot -> anchor RESTORED (journal kind %d) -> "
              "cookie survives -> duplicate refused, trust intact ---"
              % TLS_ANCHOR_JOURNAL_KIND)
        guest = JourneyHarness(os.path.join(WORK_DIR, "trace-boot2.pcap"),
                               BOOT_IMAGE, DATA_DISK)
        guest.start()
        bridge2 = TcpTlsBridge(guest, host_ports)
        if not boot_to_home(guest, bridge=bridge2):
            ledger.check("boot2: guest reached the home presentation", False,
                         "no 'Step 5: Initial presentation complete' within budget")
            dump_tail(guest)
            raise RuntimeError("boot 2 never finished presenting")
        ledger.check("boot2: guest reached the home presentation", True,
                     "'Step 5: Initial presentation complete' observed")
        arp_line2 = wait_line(guest, "[NET LIVE] Real ARP reply received", 0, 5.0)
        ledger.check(
            "boot2: the gateway ARP who-has was answered again on the fresh boot",
            arp_line2 is not None and bridge2.arp_replies >= 1,
            "%s (arp replies sent: %d)" % ((arp_line2 or "(no reply line)")[:170],
                                           bridge2.arp_replies))

        boot_trust_lines2 = [log_line(l) for l in guest.logs if "[TLS_TRUST]" in l]
        restored = [l for l in boot_trust_lines2 if "[TLS_TRUST] RESTORED" in l]
        ledger.check(
            "boot2: the reboot RESTORED the committed anchor set from the persistent "
            "journal (the anchor survived)",
            any("RESTORED 1 operator-installed anchor(s)" in l for l in restored)
            and any("kind %d" % TLS_ANCHOR_JOURNAL_KIND in l for l in restored),
            restored[0][:220] if restored else "(no RESTORED line after the reboot)")
        before_list2 = list_anchors(guest)
        ledger.check("boot2: TLS_TRUST_LIST confirms anchors=1 with the restored "
                     "label after reboot",
                     "anchors=1" in before_list2 and ANCHOR_LABEL in before_list2,
                     before_list2[:160])

        if not launch_browser(guest):
            ledger.check("boot2: browser canvas presented", False, "no launch ack")
            dump_tail(guest)
            raise RuntimeError("the browser never came up in boot 2")
        ledger.check("boot2: browser canvas presented", True,
                     "'Browser canvas presented to scanout buffer.' observed")

        # -- leg D1: with the RESTORED anchor, the same class of navigation is
        # accepted post-reboot with no reinstall --------------------------------
        # WHY this is the proof of durability: boot 1 committed the anchor to
        # journal kind 14, and the RESTORED line above is the journal speaking
        # at boot. If the store had come up empty, this dial would refuse
        # exactly like leg A did -- acceptance here can only come from the
        # anchor that survived.
        good_before_d1 = len(good_server.records)
        row_d1 = run_leg_with_dns_retry(guest, bridge2,
                          "https://%s:%d/after-reboot" % (HOST_NAME, GOOD_GUEST_PORT),
                          expect="carried")
        (scanout_d1, dark_d1, dark_d1_elapsed, ladder_d1) = await_padlock_state(
            guest, "legD1-after", want_lit=True, budget=20.0, nudge_tap=True)
        print("[journey] leg D1 padlock: dark=%d at %.2fs (want lit), observations=%r"
              % (dark_d1, dark_d1_elapsed, ladder_d1))
        rec_d1 = wait_server_record(good_server, good_before_d1)
        ledger.check(
            "leg D1: with the RESTORED anchor the same class of navigation is "
            "ACCEPTED post-reboot with no reinstall (payload carried whole, "
            "bytes=%d trunc=0 err=0, doc_len=%d)" % (len(good_response), len(document)),
            row_d1["bytes"] == len(good_response) and row_d1["trunc"] == "0"
            and row_d1["err"] == 0 and row_d1["doc_len"] == len(document),
            "bytes=%s trunc=%s err=%s doc_len=%s proto_fault=%s is_envelope=%s | %s"
            % (row_d1["bytes"], row_d1["trunc"], row_d1["err"], row_d1["doc_len"],
               row_d1["proto_fault"], row_d1["is_envelope"],
               (row_d1["verdict_line"] or "no verdict within the window")[:170]))
        ledger.check(
            "leg D1: the DNS answer was still injected and accepted (syn captured)",
            row_d1["dns_answers"] >= 1 and row_d1["syn_captured"] >= 1,
            "queries=%d answers=%d syn=%d"
            % (row_d1["dns_queries"], row_d1["dns_answers"], row_d1["syn_captured"]))
        ledger.check(
            "leg D1: the guest's TCP connection reached [TCP ESTABLISHED]",
            row_d1["tcp_established"],
            "marker seen: %s" % row_d1["tcp_established"])
        ledger.check(
            "leg D1: the fixture server completed the handshake and read the "
            "plaintext GET (the restored anchor verified the peer)",
            rec_d1 is not None and rec_d1.get("handshake") == "completed"
            and good_server.saw_get(rec_d1)
            and "GET /after-reboot " in rec_d1.get("request", ""),
            "server: %s" % json.dumps({k: v for k, v in (rec_d1 or {}).items()
                                       if k != "request"}, default=str)[:220])
        if scanout_d1 and scanout_d1[0] is not None:
            w, hh, px = scanout_d1[0]
            ledger.check(
                "leg D1: the TLS mark is LIT in the scanout padlock region (restored "
                "anchor = verified channel post-reboot)",
                (w, hh) == (720, 1440) and dark_d1 > PADLOCK_LIT_FLOOR,
                "geometry=%sx%s dark padlock-region pixels=%d (floor %d); stable "
                "after %.2fs, observations=%r"
                % (w, hh, dark_d1, PADLOCK_LIT_FLOOR, dark_d1_elapsed, ladder_d1))
        else:
            ledger.check("leg D1: scanout captured for the padlock check", False,
                         "screendump unavailable")

        # -- the duplicate refusal over the restored anchor, and the cookie
        # from boot 1's jar -----------------------------------------------------
        # WHY the reinstall attempt is the idempotence proof: the store's
        # duplicate invariant is byte-based, so re-sending the SAME CA over a
        # restored anchor is refused and the store keeps exactly one anchor.
        # Had the reboot lost the anchor, this install would have succeeded
        # instead (position=0 + a durable ack) -- the refusal IS the evidence.
        dup_lines = attempt_duplicate_install(guest, ca_der)
        after_list3 = list_anchors(guest)
        ledger.check(
            "leg D2: reinstalling the same CA over the restored anchor is refused "
            "as a duplicate and the store keeps anchors=1 (the install would have "
            "succeeded had the anchor been lost)",
            any("REJECT" in l and "already installed" in l for l in dup_lines)
            and "anchors=1" in after_list3 and ANCHOR_LABEL in after_list3,
            "%s | %s" % ("; ".join(dup_lines)[-180:] if dup_lines else "(no reply)",
                         after_list3[:160]))
        good_before = len(good_server.records)
        row_d2 = run_leg(guest, bridge2,
                         "https://%s:%d/verified-page-2" % (HOST_NAME, GOOD_GUEST_PORT),
                         expect="carried")
        (scanout_d2, dark_d2, dark_d2_elapsed, ladder_d2) = await_padlock_state(
            guest, "legD2-after", want_lit=True, budget=20.0, nudge_tap=True)
        print("[journey] leg D2 padlock: dark=%d at %.2fs, observations=%r"
              % (dark_d2, dark_d2_elapsed, ladder_d2))
        rec_d2 = wait_server_record(good_server, good_before)
        request_d2 = (rec_d2 or {}).get("request") or ""
        ledger.check(
            "leg D2: the cookie set BEFORE the reboot travelled on the new connection "
            "(both durable stores survived: the jar via the SYNC flush, the anchor "
            "via journal kind %d)" % TLS_ANCHOR_JOURNAL_KIND,
            rec_d2 is not None and good_server.saw_get(rec_d2)
            and ("%s=%s" % (COOKIE_NAME, COOKIE_VALUE)) in request_d2,
            "request head: %r" % request_d2[:200])
        ledger.check(
            "leg D2: the restored anchor keeps verifying (payload carried whole)",
            row_d2["bytes"] == len(good_response) and row_d2["trunc"] == "0"
            and row_d2["err"] == 0 and row_d2["doc_len"] == len(document),
            "bytes=%s trunc=%s err=%s doc_len=%s"
            % (row_d2["bytes"], row_d2["trunc"], row_d2["err"], row_d2["doc_len"]))
        if scanout_d2 and scanout_d2[0] is not None:
            ledger.check("leg D2: the TLS mark is lit on the restored anchor",
                         dark_d2 > PADLOCK_LIT_FLOOR,
                         "dark padlock-region pixels=%d (floor %d); stable after "
                         "%.2fs, observations=%r"
                         % (dark_d2, PADLOCK_LIT_FLOOR, dark_d2_elapsed, ladder_d2))
        serial_logs["boot2"] = list(guest.logs)

        shutdown_since2 = len(guest.logs)
        guest.send_console_cmd("SHUTDOWN")
        wait_line(guest, "[SYSTEM] Clean shutdown requested via COM1 serial.",
                  shutdown_since2, 20.0)
        deadline = time.time() + 25
        while time.time() < deadline and guest.proc.poll() is None:
            time.sleep(0.5)
        guest.stop()
        guest = None
    except Exception as exc:
        interrupted = True
        print("\n[journey] RUN INTERRUPTED: %r" % exc)
        if guest is not None:
            dump_tail(guest)
            serial_logs["interrupted"] = list(guest.logs)
            try:
                guest.stop()
            except Exception:
                pass
    finally:
        good_server.stop()
        bad_server.stop()
        # -- artifacts ------------------------------------------------------------
        try:
            for name, lines in serial_logs.items():
                path = os.path.join(WORK_DIR, "serial-%s.log" % name)
                with open(path, "w", encoding="utf-8", errors="replace") as handle:
                    handle.write("\n".join(lines) + "\n")
            records_path = os.path.join(WORK_DIR, "server-records.json")
            with open(records_path, "w", encoding="utf-8") as handle:
                json.dump({"good": good_server.records, "bad": bad_server.records,
                           "hosts": {"good_port": good_server.port,
                                     "bad_port": bad_server.port}},
                          handle, indent=2, default=str)
            print("[journey] artifacts kept under %s" % WORK_DIR)
        except OSError as exc:
            print("[journey] artifacts could not be written: %r" % exc)

    print("\n" + "=" * 72)
    if interrupted or not ledger.rows:
        print(" OVERALL: FAIL — the run did not complete (%d checks recorded)"
              % len(ledger.rows))
        if interrupted:
            print("   the guest run was interrupted; the serial tail and the pcap")
            print("   under %s are the evidence, not a pass." % WORK_DIR)
        exit_code = 1
    elif ledger.failed:
        print(" OVERALL: FAIL (%d of %d checks failed)"
              % (len(ledger.failed), len(ledger.rows)))
        for name in ledger.failed:
            print("   failed: %s" % name)
        print(" The peer was a LOCAL test CA on this host's loopback; this says")
        print(" nothing about public-endpoint TLS, which is untested by design.")
        exit_code = 1
    else:
        print(" OVERALL: PASS — %d checks" % len(ledger.rows))
        print(" Proven on this run: DNS answer injected from 10.0.2.3:53 and accepted;")
        print(" TCP bridged to the host fixture; TLS 1.3 handshake completed server-side;")
        print(" fixture payload carried and decoded; page rendered with a lit TLS mark;")
        print(" no-anchor and wrong-name refusals; the committed trust anchor AND the")
        print(" cookie jar both surviving the reboot (journal kind 14 + SYNC flush);")
        print(" the restored anchor verifying post-reboot with a lit padlock; and the")
        print(" byte-identical reinstall refused as a duplicate, keeping exactly one")
        print(" anchor.")
        print(" Not proven: anything about public CAs or public sites (loopback fixture")
        print(" only), and no performance/photon claims are made.")
        exit_code = 0
    print("=" * 72)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())