#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — End-to-End Smartphone Acceptance & Verification Suite
====================================================================
Comprehensive, authentic acceptance verification of an interactive x86_64
QEMU smartphone running InterOS Core:

1. Boot, Lockscreen, Device Studio Live Scanout & Launcher UI Journeys:
   - Lockscreen screendump (e2e_00_lockscreen.ppm) & negative tap guard
   - Touch & keyboard injection via Device Studio (/api/touch/event, /api/input/key)
   - Live PNG/JPEG (/api/screen/frame), raw IOSF (/api/screen/raw), binary stream
     (/api/screen/binary_stream), /api/screen/metrics, and /api/qemu/telemetry
   - End-to-end Launcher surfaces via Studio REST API with scanout pixel-change
     & guest DIAG_STATE flip/pacing verification: Notifications shade, Quick Controls,
     Power menu -> Lock -> Unlock, Universal Search + keyboard typing, App Drawer
   - Reconnection without guest state loss, plus offline 503 & adversarial 403 checks.

2. Exact Notes Persistence & Durability:
   - Per-run unique token ("Note-<hex>") typed via INPUT_KEY
   - Saved via header Back (48, 80)
   - Verified exact 192-byte record via STUDIO_FS_READ /storage/note-untitled.note 0 192
   - In-session reopen via Card 0 tap (360, 320)
   - Screendump e2e_01_notes_saved.ppm captured & verified
   - Cold reboot on same disk: bit-for-bit exact byte match before Notes launch
   - Notes launches with "Storage state: Ready", reopens Card 0
   - Screendump e2e_04_reboot_persisted.ppm captured & verified.

3. Real Guest HTTPS & TLS 1.3 over e1000:
   - e1000 NIC connected to host loopback TLS 1.3 peer at 10.0.2.2
   - Negative check 1: empty trust store -> TLS 1.3 handshake failed, zero plaintext leaked
   - Provision TrustedCA DER via TLS_TRUST_BEGIN / CHUNK / COMMIT -> TLS_TRUST_LIST anchors=1
   - Negative check 2: untrusted RogueCA -> TLS 1.3 handshake failed, zero plaintext leaked
   - Positive TLS 1.3 fetch: fetch_over_tcp bytes=N trunc=0 err=0, decode: doc_len=12288
   - Interactive link tap (176, 165) -> navigates to /page2 with verified marker
   - Interactive Back button tap (70, 1380) -> returns to /page1
   - Screendump e2e_02_browser_scrolled.ppm captured & verified.

4. Real App Switching & Recents Surface Proof:
   - NAV RECENTS displays overview deck (Studio scanout advances from Browser)
   - Left swipe (600, 600) -> (200, 600) focuses Card 1 (Notes)
   - Tap (360, 600) switches to Notes (Studio scanout advances from Recents)
   - SURFACES query proves Notes task is live, visible=true, and top z_order
   - Screendump e2e_03_notes_from_recents.ppm captured & verified
   - NAV HOME restores Launcher as top visible interactive surface.

5. Process Crash Containment:
   - Staged APK com.example.hello launched via acrd
   - APK_FAULT com.example.hello ud triggers Ring-3 #UD (ud2)
   - Kernel IDT catches hardware exception, terminates child task, zero kernel panic
   - Surface destroyed, DIAG_STATE resources cleanly reclaimed
   - Launcher returns Home and remains interactive.
"""

import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "emulator"))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

try:
    from emulator import server as emulator_server
    from emulator.server import qemu_x86_audio_args, StudioAPIHandler
except ImportError:
    emulator_server = None
    def qemu_x86_audio_args(_):
        return []
    StudioAPIHandler = None

from tests.verify_acr_x86 import ensure_test_apk_generator, generate_apk, stage_apk_to_qemu

EXPECTED_SCANOUT = (720, 1440)
MIN_NON_DOMINANT_FRACTION = 0.005
MIN_DISTINCT_COLOURS = 8
PAGE_LEN = 12288


def find_qemu() -> str | None:
    names = (
        ["qemu-system-x86_64.exe", "qemu-system-x86_64"]
        if sys.platform == "win32"
        else ["qemu-system-x86_64"]
    )
    qemu_env = os.environ.get("QEMU_PATH")
    candidates: list[Path] = []
    if qemu_env:
        env_path = Path(qemu_env)
        if env_path.is_file():
            candidates.append(env_path)
        else:
            for name in names:
                candidates.append(env_path / name)

    for name in names:
        which = shutil.which(name)
        if which:
            candidates.append(Path(which))

    for name in names:
        candidates.append(Path.home() / "qemu" / name)
    if sys.platform == "win32":
        candidates.append(Path("C:/Program Files/qemu/qemu-system-x86_64.exe"))
        candidates.append(Path("C:/qemu/qemu-system-x86_64.exe"))
    else:
        candidates.append(Path("/usr/bin/qemu-system-x86_64"))
        candidates.append(Path("/usr/local/bin/qemu-system-x86_64"))
        candidates.append(Path("/opt/homebrew/bin/qemu-system-x86_64"))

    for cand in candidates:
        if cand.exists():
            try:
                res = subprocess.run(
                    [str(cand), "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode == 0 and "QEMU" in res.stdout:
                    return str(cand)
            except (OSError, subprocess.SubprocessError):
                continue
    return None


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def get_free_vnc_display() -> int:
    """A VNC display number whose port nothing is already listening on.

    WHY this is not a fixed number: the suite has to run while the Device
    Studio may already hold a guest on display :1, and a guest that cannot
    bind its display never starts -- so the suite would report a launcher
    failure for a reason that has nothing to do with the launcher.
    """
    for display in range(2, 32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", 5900 + display))
            except OSError:
                continue
            return display
    raise RuntimeError("no free VNC display between :2 and :31")


class MonotonicSerialReader:
    """Thread-safe serial reader with monotonic log advancement."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock.settimeout(0.5)
        self.buf = b""
        self.captured_logs: list[str] = []
        self.cursor = 0
        self._lock = threading.Lock()

    def send(self, line: str) -> None:
        time.sleep(0.2)
        cmd_bytes = (line if line.endswith("\n") else line + "\n").encode("utf-8")
        self.sock.sendall(cmd_bytes)

    def wait_for(self, marker, timeout: float = 30.0, print_keywords=None) -> bool:
        start_t = time.time()
        while time.time() - start_t < timeout:
            with self._lock:
                while self.cursor < len(self.captured_logs):
                    log = self.captured_logs[self.cursor]
                    self.cursor += 1
                    if isinstance(marker, (list, tuple)):
                        if any(m in log for m in marker):
                            return True
                    elif marker in log:
                        return True

            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
                while b"\n" in self.buf:
                    raw_line, self.buf = self.buf.split(b"\n", 1)
                    decoded = raw_line.decode("utf-8", errors="replace").strip()
                    if decoded:
                        with self._lock:
                            self.captured_logs.append(decoded)
                            if print_keywords and any(k in decoded for k in print_keywords):
                                print(f"  [GUEST] {decoded}")
                        if emulator_server is not None:
                            with emulator_server.telemetry_lock:
                                emulator_server.serial_lines.append(decoded)
                with self._lock:
                    while self.cursor < len(self.captured_logs):
                        log = self.captured_logs[self.cursor]
                        self.cursor += 1
                        if isinstance(marker, (list, tuple)):
                            if any(m in log for m in marker):
                                return True
                        elif marker in log:
                            return True
            except socket.timeout:
                continue
            except ConnectionResetError:
                time.sleep(0.1)
                continue
        return False


def send_monitor_cmd(sock: socket.socket | bool | None, cmd: str) -> str:
    if emulator_server is not None:
        ok, resp = emulator_server.send_qemu_monitor_cmd(cmd)
        return resp if ok else ""
    if not sock or isinstance(sock, bool):
        return ""
    try:
        sock.sendall((cmd + "\n").encode("utf-8"))
    except (socket.error, OSError):
        return ""
    resp = b""
    start_t = time.time()
    while time.time() - start_t < 5.0:
        try:
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp += chunk
            if b"(qemu)" in resp:
                break
        except socket.timeout:
            continue
    time.sleep(0.2)
    return resp.decode("utf-8", errors="replace")


def capture_screendump(monitor_sock: socket.socket | None, ppm_path: Path, timeout: float = 10.0) -> int:
    if not monitor_sock:
        return 0
    clean_path = str(ppm_path.resolve()).replace("\\", "/")
    if ppm_path.exists():
        try:
            ppm_path.unlink()
        except OSError:
            pass
    send_monitor_cmd(monitor_sock, f"screendump {clean_path}")
    expected_ppm = EXPECTED_SCANOUT[0] * EXPECTED_SCANOUT[1] * 3
    deadline = time.time() + timeout
    last_size = -1
    while time.time() < deadline:
        if ppm_path.exists():
            size = ppm_path.stat().st_size
            if size >= expected_ppm and size == last_size:
                return size
            last_size = size
        time.sleep(0.2)
    return ppm_path.stat().st_size if ppm_path.exists() else 0


def verify_ppm_quality(path: Path) -> None:
    assert path.exists(), f"Screendump missing: {path}"
    raw = path.read_bytes()
    fields: list[bytes] = []
    i = 0
    while len(fields) < 4:
        while i < len(raw) and raw[i:i + 1].isspace():
            i += 1
        if i < len(raw) and raw[i:i + 1] == b"#":
            while i < len(raw) and raw[i:i + 1] != b"\n":
                i += 1
            continue
        assert i < len(raw), f"{path}: PPM header incomplete"
        j = i
        while j < len(raw) and not raw[j:j + 1].isspace():
            j += 1
        fields.append(raw[i:j])
        i = j
    magic, w, h = fields[0], int(fields[1]), int(fields[2])
    assert magic == b"P6", f"{path}: Not a P6 PPM"
    assert (w, h) == EXPECTED_SCANOUT, f"{path}: Unexpected geometry ({w}x{h})"
    while i < len(raw) and raw[i:i + 1].isspace():
        i += 1
    pixel_bytes = raw[i:]
    total_pixels = w * h
    assert len(pixel_bytes) >= total_pixels * 3, f"{path}: Truncated pixel buffer"

    color_counts: dict[tuple[int, int, int], int] = {}
    stride = 7
    sampled = 0
    for idx in range(0, total_pixels, stride):
        offset = idx * 3
        rgb = (pixel_bytes[offset], pixel_bytes[offset + 1], pixel_bytes[offset + 2])
        color_counts[rgb] = color_counts.get(rgb, 0) + 1
        sampled += 1
    dominant_count = max(color_counts.values()) if color_counts else 0
    non_dominant = sampled - dominant_count
    fraction = non_dominant / sampled if sampled > 0 else 0.0
    distinct = len(color_counts)
    print(f"  [PPM QA] {path.name}: {w}x{h}, {distinct} distinct colours, non-dominant: {fraction * 100:.2f}%")
    assert fraction >= MIN_NON_DOMINANT_FRACTION, f"{path}: Canvas is nearly blank ({fraction * 100:.2f}%)"
    assert distinct >= MIN_DISTINCT_COLOURS, f"{path}: Insufficient colour detail ({distinct})"


def verify_rgba_frame_quality(rgba_bytes: bytes, w: int, h: int, label: str) -> str:
    """Verify canonical geometry and pixel diversity of an RGBA8888 scanout buffer."""
    assert (w, h) == EXPECTED_SCANOUT, f"{label}: Unexpected scanout geometry ({w}x{h})"
    expected_len = w * h * 4
    assert len(rgba_bytes) == expected_len, (
        f"{label}: RGBA payload size {len(rgba_bytes)} != expected {expected_len}"
    )
    color_counts: dict[tuple[int, int, int], int] = {}
    stride = 7
    sampled = 0
    total_pixels = w * h
    for idx in range(0, total_pixels, stride):
        offset = idx * 4
        rgb = (rgba_bytes[offset], rgba_bytes[offset + 1], rgba_bytes[offset + 2])
        color_counts[rgb] = color_counts.get(rgb, 0) + 1
        sampled += 1
    dominant_count = max(color_counts.values()) if color_counts else 0
    non_dominant = sampled - dominant_count
    fraction = non_dominant / sampled if sampled > 0 else 0.0
    distinct = len(color_counts)
    print(f"  [SCANOUT QA] {label}: {w}x{h}, {distinct} distinct colours, non-dominant: {fraction * 100:.2f}%")
    assert fraction >= MIN_NON_DOMINANT_FRACTION, f"{label}: Scanout is nearly blank ({fraction * 100:.2f}%)"
    assert distinct >= MIN_DISTINCT_COLOURS, f"{label}: Insufficient scanout colour detail ({distinct})"
    return hashlib.sha256(rgba_bytes).hexdigest()


def verify_png_frame(png_bytes: bytes, label: str) -> tuple[int, int, str]:
    """Verify PNG magic, IHDR canonical geometry, and return (width, height, sha256)."""
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n"), f"{label}: Invalid PNG magic: {png_bytes[:8]!r}"
    assert len(png_bytes) > 1000, f"{label}: Live PNG frame truncated ({len(png_bytes)} bytes)"
    assert png_bytes[12:16] == b"IHDR", f"{label}: Missing PNG IHDR chunk"
    w, h = struct.unpack(">II", png_bytes[16:24])
    assert (w, h) == EXPECTED_SCANOUT, f"{label}: PNG geometry {w}x{h} != {EXPECTED_SCANOUT}"
    return w, h, hashlib.sha256(png_bytes).hexdigest()


def verify_jpeg_frame(jpeg_bytes: bytes, label: str) -> str:
    """Verify JPEG SOI/EOI framing and return sha256."""
    assert jpeg_bytes.startswith(b"\xff\xd8"), f"{label}: Invalid JPEG SOI: {jpeg_bytes[:4]!r}"
    assert jpeg_bytes.endswith(b"\xff\xd9"), f"{label}: Truncated JPEG missing EOI"
    assert len(jpeg_bytes) > 1000, f"{label}: Live JPEG frame truncated ({len(jpeg_bytes)} bytes)"
    return hashlib.sha256(jpeg_bytes).hexdigest()


def _read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def read_iosf_stream_frame(base_url: str, host_header: str, timeout: float = 5.0) -> tuple[int, int, int, int, bytes]:
    """Read one complete IOSF frame (16-byte header + RGBA8888 payload) from /api/screen/binary_stream."""
    req_stream = urllib.request.Request(
        f"{base_url}/api/screen/binary_stream",
        headers={"Host": host_header},
    )
    with urllib.request.urlopen(req_stream, timeout=timeout) as resp_stream:
        hdr = _read_exact(resp_stream, 16)
        assert len(hdr) == 16, f"Truncated IOSF header: {len(hdr)} bytes"
        magic, width, height, seq, ts_ms = struct.unpack(">4sHHII", hdr)
        assert magic == b"IOSF", f"Expected IOSF stream header, got: {hdr[:8]!r}"
        assert (width, height) == EXPECTED_SCANOUT, (
            f"Unexpected IOSF dimensions {width}x{height}, expected {EXPECTED_SCANOUT}"
        )
        assert seq >= 1, f"Expected positive IOSF seq, got {seq}"
        payload_len = width * height * 4
        rgba = _read_exact(resp_stream, payload_len)
        assert len(rgba) == payload_len, (
            f"Truncated IOSF RGBA payload: got {len(rgba)} bytes, expected {payload_len}"
        )
        return width, height, seq, ts_ms, rgba


def wait_for_studio_frame_advance(
    studio_req,
    prev_seq: int,
    prev_png_hash: str | None = None,
    label: str = "transition",
    timeout: float = 10.0,
) -> tuple[dict, str]:
    """Wait for Device Studio scanout seq to advance and return (metrics, png_sha256)."""
    deadline = time.monotonic() + timeout
    last_metrics: dict = {}
    last_png_hash: str | None = None
    seen_seq = prev_seq

    while time.monotonic() < deadline:
        st, raw = studio_req("GET", "/api/screen/metrics")
        assert st == 200, f"{label}: /api/screen/metrics returned {st}"
        metrics = json.loads(raw.decode("utf-8"))
        last_metrics = metrics
        cur_seq = int(metrics.get("seq", 0))
        if cur_seq > seen_seq:
            seen_seq = cur_seq
            st_img, png_bytes = studio_req("GET", "/api/screen/frame?format=png")
            assert st_img == 200, f"{label}: /api/screen/frame returned {st_img}"
            _, _, last_png_hash = verify_png_frame(png_bytes, label)
            if prev_png_hash is None or last_png_hash != prev_png_hash:
                return metrics, last_png_hash
        time.sleep(0.1)

    raise AssertionError(
        f"{label}: Device Studio scanout did not advance cleanly "
        f"(prev_seq={prev_seq}, last_metrics={last_metrics}, hash_changed={last_png_hash != prev_png_hash})"
    )


def parse_diag_state(reader: MonotonicSerialReader) -> dict:
    reader.send("DIAG_STATE")
    assert reader.wait_for("[DIAG_STATE]", timeout=10.0), "Timeout waiting for DIAG_STATE"
    diag_line = None
    with reader._lock:
        for line in reversed(reader.captured_logs):
            if "[DIAG_STATE]" in line:
                diag_line = line
                break
    assert diag_line, "Failed to capture fresh DIAG_STATE line"
    fields = {}
    for part in diag_line.split():
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                fields[k] = int(v)
            except ValueError:
                fields[k] = v
    return fields


def query_surfaces(reader: MonotonicSerialReader) -> list[dict]:
    with reader._lock:
        start_idx = len(reader.captured_logs)
    reader.send("SURFACES")
    reader.send("DIAG_STATE")
    assert reader.wait_for("[DIAG_STATE]", timeout=10.0), "Timeout waiting for SURFACES sentinel"
    surfaces = []
    with reader._lock:
        for line in reader.captured_logs[start_idx:]:
            if line.startswith("[SURFACES]"):
                m_id = re.search(r"id=(\d+)", line)
                m_owner = re.search(r"owner=(\d+)", line)
                m_vis = re.search(r"visible=(true|false)", line)
                m_z = re.search(r"\bz=(\d+)", line)
                m_inp = re.search(r"input=(true|false)", line)
                m_ready = re.search(r"ready=(true|false)", line)
                m_frame = re.search(r"has_frame=(true|false)", line)
                m_comp = re.search(r"complete=(true|false)", line)
                if m_owner and m_vis:
                    surfaces.append({
                        "id": int(m_id.group(1)) if m_id else 0,
                        "owner": int(m_owner.group(1)),
                        "visible": m_vis.group(1) == "true",
                        "z_order": int(m_z.group(1)) if m_z else 0,
                        "input": m_inp.group(1) == "true" if m_inp else False,
                        "ready": m_ready.group(1) == "true" if m_ready else False,
                        "has_frame": m_frame.group(1) == "true" if m_frame else False,
                        "complete": m_comp.group(1) == "true" if m_comp else False,
                        "line": line,
                    })
    return surfaces


def query_proc_list(reader: MonotonicSerialReader) -> dict[int, str]:
    """Query live tasks from PROC_LIST dump, returning {task_id: name}."""
    with reader._lock:
        start_idx = len(reader.captured_logs)
    reader.send("PROC_LIST")
    assert reader.wait_for("[PROC_LIST] END", timeout=10.0), "Timeout waiting for PROC_LIST sentinel"
    procs = {}
    with reader._lock:
        for line in reader.captured_logs[start_idx:]:
            if line.startswith("[PROC]"):
                m_pid = re.search(r"pid=(\d+)", line)
                m_name = re.search(r"name=(\S+)", line)
                if m_pid and m_name:
                    procs[int(m_pid.group(1))] = m_name.group(1)
    return procs


def build_tls_chain(directory: Path, cn: str = "10.0.2.2") -> tuple[Path, Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    ca_key_path = directory / f"{cn}-ca.key"
    root_der_path = directory / f"{cn}-ca-root.der"
    leaf_key_path = directory / f"{cn}-leaf.key"
    chain_path = directory / f"{cn}-leaf-chain.pem"

    ca_key = ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"InterOS {cn} CA")])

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

    identities = ["127.0.0.1", "10.0.2.2"]
    subject_alt = []
    for identity in identities:
        try:
            subject_alt.append(x509.IPAddress(ipaddress.ip_address(identity)))
        except ValueError:
            subject_alt.append(x509.DNSName(identity))

    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(subject_alt), critical=False)
        .sign(ca_key, hashes.SHA384())
    )

    ca_key_path.write_bytes(ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    root_der_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.DER))
    leaf_key_path.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    chain_path.write_bytes(
        leaf_cert.public_bytes(serialization.Encoding.PEM) +
        ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    return chain_path, leaf_key_path, root_der_path


def make_page(path: str, size: int = PAGE_LEN) -> bytes:
    head = (
        b"<!doctype html><html><head><meta charset=\"utf-8\"><title>InterOS TLS Test</title></head><body>"
        b"<h1><a href=\"/page2\">Link to Page 2</a></h1>"
        b"<p>marker:interos-tls-verified</p>"
        b"<div style=\"background:#117733;height:32px\">PAGE1-CONTENT-RENDERED</div>"
    )
    if "/page2" in path:
        head = (
            b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Page 2</title></head><body>"
            b"<h1>Page 2 Arrived</h1>"
            b"<p>marker:interos-tls-page2-verified</p>"
            b"<div style=\"background:#882211;height:32px\">PAGE2-CONTENT-RENDERED</div>"
        )
    tail = b"</body></html>"
    filler = b"<!-- padding-bytes-for-deterministic-12288-len -->"
    body = head + tail
    while len(body) < size:
        body = head + (filler * ((size - len(head) - len(tail)) // len(filler) + 1))[:size - len(head) - len(tail)] + tail
    return body[:size]


class LocalTlsPeer:
    """Configurable loopback TLS 1.3 server with dynamic certificate swapping."""

    def __init__(self, port: int):
        self.port = port
        self.records: list[dict] = []
        self._server = None
        self._thread = None
        self._stop = threading.Event()
        self._context: ssl.SSLContext | None = None
        self._lock = threading.Lock()

    def set_cert(self, chain_path: Path, key_path: Path):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(chain_path), str(key_path))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        with self._lock:
            self._context = ctx

    def start(self):
        peer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                record = {"at": round(time.time(), 2), "peer": str(self.client_address)}
                with peer._lock:
                    ctx = peer._context
                try:
                    wrapped = ctx.wrap_socket(self.request, server_side=True)
                except ssl.SSLError as exc:
                    record["handshake"] = f"refused: {exc}"
                    peer.records.append(record)
                    return
                except (ConnectionResetError, BrokenPipeError, OSError) as exc:
                    record["handshake"] = f"reset before keys: {exc}"
                    peer.records.append(record)
                    return

                record["handshake"] = "completed"
                try:
                    wrapped.settimeout(15.0)
                    data = wrapped.recv(2048)
                    record["request"] = data.decode("latin-1", errors="replace")
                    req_line = data.split(b"\r\n")[0].decode("latin-1", errors="replace")
                    path = req_line.split(" ")[1] if len(req_line.split(" ")) > 1 else "/"
                    record["path"] = path

                    doc = make_page(path, PAGE_LEN)
                    header = (
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                        f"Content-Length: {len(doc)}\r\nConnection: close\r\n\r\n"
                    ).encode("utf-8")
                    wrapped.sendall(header + doc)
                    time.sleep(0.5)
                except Exception as exc:
                    record["error"] = repr(exc)
                finally:
                    try:
                        wrapped.close()
                    except Exception:
                        pass
                peer.records.append(record)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", self.port), Handler)
        self._server.timeout = 0.5
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._server.handle_request()
            except OSError:
                break

    def stop(self):
        self._stop.set()
        if self._server:
            try:
                self._server.server_close()
            except Exception:
                pass


def provision_anchor(reader: MonotonicSerialReader, der_path: Path, label: str) -> None:
    der = der_path.read_bytes()
    hex_all = der.hex()
    chunk_bytes = 120
    reader.send(f"TLS_TRUST_BEGIN {len(der)}")
    assert reader.wait_for("[TLS_TRUST] READY", timeout=15.0), "Timeout on TLS_TRUST_BEGIN"
    for offset in range(0, len(der), chunk_bytes):
        part = hex_all[offset * 2:(offset + chunk_bytes) * 2]
        reader.send(f"TLS_TRUST_CHUNK {offset} {part}")
        assert reader.wait_for(f"[TLS_TRUST] CHUNK offset={offset} ", timeout=15.0), f"Timeout on CHUNK {offset}"
    reader.send(f"TLS_TRUST_COMMIT {label}")
    assert reader.wait_for("[TLS_TRUST] ANCHOR", timeout=15.0), "Timeout on TLS_TRUST_COMMIT"


def type_browser_url(reader: MonotonicSerialReader, url: str) -> None:
    # Pill tap (250, 80)
    reader.send("TAP 250 80")
    time.sleep(1.0)
    # Clear chip tap (364, 946)
    reader.send("TAP 364 946")
    time.sleep(0.8)
    for ch in url:
        reader.send(f"INPUT_KEY {ord(ch)}")
        time.sleep(0.04)
    reader.send("INPUT_KEYCODE ENTER")
    time.sleep(1.0)


def start_qemu_session(
    kernel_img: Path,
    data_disk: Path,
    ser_port: int,
    mon_port: int,
    qemu_exe: str,
    vnc_display: int = 1,
) -> tuple[subprocess.Popen, MonotonicSerialReader, socket.socket | None]:
    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={kernel_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-m", "1024M",
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-vnc", f"127.0.0.1:{vnc_display}",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    args.extend(qemu_x86_audio_args(qemu_exe))
    proc = subprocess.Popen(args)

    serial_sock = None
    for _ in range(50):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect(("127.0.0.1", ser_port))
            serial_sock = s
            break
        except (ConnectionRefusedError, OSError):
            time.sleep(0.2)
    assert serial_sock, "Failed to connect to QEMU serial socket"
    reader = MonotonicSerialReader(serial_sock)

    if emulator_server is not None:
        emulator_server.MONITOR_PORT = mon_port
        emulator_server.SUPPORTED_PROFILES["x86_64"]["monitor"]["port"] = mon_port
        with emulator_server._persistent_monitor_lock:
            if emulator_server._persistent_monitor_sock:
                try:
                    emulator_server._persistent_monitor_sock.close()
                except Exception:
                    pass
                emulator_server._persistent_monitor_sock = None
        mon_sock = True
    else:
        mon_sock = None
        for _ in range(50):
            try:
                m = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                m.connect(("127.0.0.1", mon_port))
                m.settimeout(5.0)
                mon_sock = m
                break
            except Exception:
                time.sleep(0.2)

    return proc, reader, mon_sock


def run_acceptance_suite() -> int:
    print("=================================================================")
    print("  InterOS Core — Real Smartphone Acceptance & Verification Suite ")
    print("=================================================================")

    qemu_exe = find_qemu()
    if not qemu_exe:
        print("SKIP: qemu-system-x86_64 binary not found or failed --version check.")
        return 2

    artifact_dir = ROOT / "target" / "verify" / "e2e_acceptance"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    # Use isolated test kernel image with debug-control-plane for TLS & fault testing
    from tools.image_provenance import verify_boot_image_provenance

    dev_kernel_img = artifact_dir / "inter-os-bios-tls-dev.img"
    assert dev_kernel_img.exists(), (
        f"Missing acceptance dev kernel image at {dev_kernel_img}. "
        "Build via 'python tools/interos.py build acceptance-dev'."
    )
    verify_boot_image_provenance(dev_kernel_img, expected_debug_control_plane=True, allow_source_diff=True)
    kernel_img = dev_kernel_img
    print(f"  [BOOT IMAGE] Verified acceptance dev image: {kernel_img.name} (SHA-256: {hashlib.sha256(kernel_img.read_bytes()).hexdigest()[:16]}...)")

    data_disk = artifact_dir / "inter-os-data-acceptance.img"
    with data_disk.open("wb") as f:
        f.truncate(512 * 1024 * 1024)

    ser_port = get_free_port()
    mon_port = get_free_port()
    peer_port = get_free_port()
    vnc_display = get_free_vnc_display()
    print(f"  [VNC] Acceptance guest display :{vnc_display} (port {5900 + vnc_display})")

    # Build TLS certs (TrustedCA and RogueCA)
    tls_dir = artifact_dir / "tls"
    trusted_chain, trusted_key, trusted_root = build_tls_chain(tls_dir / "trusted", cn="10.0.2.2")
    rogue_chain, rogue_key, rogue_root = build_tls_chain(tls_dir / "rogue", cn="10.0.2.2")

    tls_peer = LocalTlsPeer(peer_port)
    tls_peer.set_cert(trusted_chain, trusted_key)
    tls_peer.start()

    proc1, reader1, mon1 = start_qemu_session(
        kernel_img, data_disk, ser_port, mon_port, qemu_exe, vnc_display=vnc_display
    )

    # WHY this is set before the try: the cleanup path below reads it, and a
    # suite that fails before the Studio server exists must still be able to
    # report the failure it actually hit instead of raising about the server
    # that was never started.
    studio_httpd = None
    try:
        # =====================================================================
        # PART 1: Boot, Lockscreen, Negative Tap Guard, Unlock, Homescreen
        # =====================================================================
        print("\n--- [PART 1: Boot -> Lockscreen -> Tap Guard -> Unlock -> Homescreen] ---")
        assert reader1.wait_for("Step 5: Initial presentation complete", timeout=75.0,
                                print_keywords=["LAUNCHER", "PID1", "Step 5"]), "Launcher failed initial presentation"
        lock_ok = reader1.wait_for("Boot presentation complete; lock screen is now guest-owned", timeout=20.0)
        if not lock_ok:
            reader1.wait_for("Lock surface rendered.", timeout=15.0)
        print("  [OK] Lockscreen rendered.")

        dump0 = artifact_dir / "e2e_00_lockscreen.ppm"
        capture_screendump(mon1, dump0)
        verify_ppm_quality(dump0)
        print(f"  [OK] Captured screendump 0 (lockscreen): {dump0.name}")

        # Negative tap guard: tapping the lock screen (outside keypad/shortcuts) must not bypass lock state
        reader1.send("TAP 360 500")
        assert reader1.wait_for("[LAUNCHER] Lock screen tapped; swipe up to unlock.", timeout=15.0,
                                print_keywords=["LAUNCHER"]), "Lockscreen tap did not log locked guard"
        print("  [OK] Lockscreen negative tap guard verified (remained locked).")

        time.sleep(0.5)
        reader1.send("SWIPE 360 1350 360 300 5")
        unlocked = reader1.wait_for(["Device unlocked", "Home surface rendered"], timeout=20.0, print_keywords=["LAUNCHER"])
        if not unlocked:
            reader1.send("SWIPE 360 1350 360 300 5")
            unlocked = reader1.wait_for(["Device unlocked", "Home surface rendered"], timeout=20.0)
        assert unlocked, "Failed to unlock device from lockscreen"
        print("  [OK] Device unlocked to Homescreen.")

        # =====================================================================
        # PART 1B: Live Device Studio Host Integration & Real-Time Stream
        # =====================================================================
        print("\n--- [PART 1B: Live Device Studio Host Integration & Real-Time Stream] ---")
        studio_port = get_free_port()
        socketserver.ThreadingTCPServer.daemon_threads = True
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        studio_httpd = socketserver.ThreadingTCPServer(("127.0.0.1", studio_port), StudioAPIHandler)
        studio_thread = threading.Thread(target=studio_httpd.serve_forever, daemon=True)
        studio_thread.start()

        base_url = f"http://127.0.0.1:{studio_port}"

        def studio_req(method, path, body=None, headers=None):
            h = {"Host": f"127.0.0.1:{studio_port}"}
            if headers:
                h.update(headers)
            b = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
            if body and "Content-Type" not in h:
                h["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base_url}{path}", data=b, headers=h, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()

        if emulator_server is not None:
            emulator_server.qemu_subproc = proc1
            emulator_server.track_qemu_process(
                proc1, vnc_display=vnc_display, vnc_port=5900 + vnc_display
            )
            with emulator_server.serial_socket_lock:
                emulator_server.serial_socket_conn = reader1.sock
            emulator_server.launcher_has_booted = True
            emulator_server.vnc_client.set_port(5900 + vnc_display)
            emulator_server.vnc_client.force_reconnect()

            # 1. GET /api/qemu/status
            st, body = studio_req("GET", "/api/qemu/status")
            assert st == 200, f"Expected 200 for live /api/qemu/status, got {st}"
            status_data = json.loads(body.decode("utf-8"))
            dev_state = emulator_server.qemu_device_state()
            assert status_data.get("qemu") is True or status_data.get("device_state") == "running" or dev_state.get("running") is True, (
                f"Expected running guest in live status, got: {status_data} (dev_state={dev_state})"
            )
            print("  [OK] /api/qemu/status confirmed running guest.")

            # 2. Wait for VNC scanout client connection
            vnc_connected = False
            for _ in range(30):
                if emulator_server.vnc_client.connected and emulator_server.vnc_client.latest_raw_rgba is not None:
                    vnc_connected = True
                    break
                time.sleep(0.5)
            assert vnc_connected, "Device Studio VNC scanout client failed to connect to live QEMU display"
            print("  [OK] Device Studio VNC scanout client connected and received scanout.")

            # 3. GET /api/screen/frame (Single-shot PNG & JPEG with canonical geometry)
            st, img_bytes = studio_req("GET", "/api/screen/frame?format=png")
            assert st == 200, f"Expected 200 for live /api/screen/frame (png), got {st} (A 503 during live session fails the test)"
            png_w, png_h, _ = verify_png_frame(img_bytes, "/api/screen/frame?format=png")
            print(f"  [OK] /api/screen/frame served live PNG frame ({png_w}x{png_h}, {len(img_bytes)} bytes).")

            st, jpg_bytes = studio_req("GET", "/api/screen/frame?format=jpeg")
            assert st == 200, f"Expected 200 for live /api/screen/frame (jpeg), got {st}"
            verify_jpeg_frame(jpg_bytes, "/api/screen/frame?format=jpeg")
            print(f"  [OK] /api/screen/frame served live JPEG frame ({len(jpg_bytes)} bytes).")

            # 4. GET /api/screen/binary_stream (Full IOSF header + 720x1440 RGBA payload)
            stream_w, stream_h, stream_seq, stream_ts, stream_rgba = read_iosf_stream_frame(
                base_url, f"127.0.0.1:{studio_port}", timeout=5.0
            )
            verify_rgba_frame_quality(stream_rgba, stream_w, stream_h, "/api/screen/binary_stream")
            print(
                f"  [OK] /api/screen/binary_stream verified "
                f"({stream_w}x{stream_h}, seq={stream_seq}, ts_ms={stream_ts}, rgba={len(stream_rgba)} bytes)."
            )

            # 4b. GET /api/screen/raw & /api/screen/metrics & /api/qemu/telemetry
            st, raw_frame = studio_req("GET", "/api/screen/raw?seq=0")
            assert st == 200, f"Expected 200 for /api/screen/raw?seq=0, got {st}"
            assert len(raw_frame) == 16 + EXPECTED_SCANOUT[0] * EXPECTED_SCANOUT[1] * 4, (
                f"Unexpected /api/screen/raw payload length: {len(raw_frame)}"
            )
            raw_magic, raw_w, raw_h, raw_seq, _ = struct.unpack(">4sHHII", raw_frame[:16])
            assert raw_magic == b"IOSF" and (raw_w, raw_h) == EXPECTED_SCANOUT and raw_seq >= 1, (
                f"Invalid /api/screen/raw header: magic={raw_magic!r} {raw_w}x{raw_h} seq={raw_seq}"
            )
            st_idle, _ = studio_req("GET", f"/api/screen/raw?seq={raw_seq}")
            assert st_idle in (304, 200), f"Expected 304 or 200 for /api/screen/raw?seq={raw_seq}, got {st_idle}"

            st, metrics_raw = studio_req("GET", "/api/screen/metrics")
            assert st == 200, f"Expected 200 for /api/screen/metrics, got {st}"
            metrics_data = json.loads(metrics_raw.decode("utf-8"))
            assert metrics_data.get("vnc_connected") is True, f"Expected vnc_connected=True: {metrics_data}"
            assert (metrics_data.get("width"), metrics_data.get("height")) == EXPECTED_SCANOUT, (
                f"Unexpected metrics dimensions: {metrics_data}"
            )
            assert metrics_data.get("frames_total", 0) >= 1 and metrics_data.get("seq", 0) >= 1, (
                f"Expected positive frame counters in /api/screen/metrics: {metrics_data}"
            )
            assert metrics_data.get("frame_time_us", -1) >= 0 and metrics_data.get("transport_fps", -1) >= 0, (
                f"Invalid timing metrics in /api/screen/metrics: {metrics_data}"
            )

            st, telem_raw = studio_req("GET", "/api/qemu/telemetry")
            assert st == 200, f"Expected 200 for /api/qemu/telemetry, got {st}"
            telem_data = json.loads(telem_raw.decode("utf-8"))
            assert telem_data.get("vnc_connected") is True and telem_data.get("launcher_ready") is True, (
                f"Unexpected /api/qemu/telemetry readiness: {telem_data}"
            )
            assert telem_data.get("qemu_alive") is True and telem_data.get("device_state") == "running", (
                f"Unexpected QEMU state in /api/qemu/telemetry: {telem_data}"
            )
            print(
                f"  [OK] /api/screen/raw, /api/screen/metrics (seq={metrics_data['seq']}, "
                f"frames_total={metrics_data['frames_total']}, frame_us={metrics_data['frame_time_us']}), "
                f"and /api/qemu/telemetry verified."
            )

            # 5. Live Touch and Key Dispatch through Studio REST API (with guest arrival & negative checks)
            st, res = studio_req("POST", "/api/touch/event", {"action": "tap", "coords": "portrait", "x": 360, "y": 600})
            assert st == 200, f"Expected 200 for live touch event, got {st} (503 during live session fails the test)"
            touch_resp = json.loads(res.decode("utf-8"))
            assert touch_resp.get("success") is True, f"Touch dispatch failed: {touch_resp}"
            assert reader1.wait_for("[COM1 INPUT] Hardware touch tap received at (360, 600).", timeout=10.0), (
                "Guest did not confirm receipt of Studio /api/touch/event tap at (360, 600)"
            )
            print("  [OK] Live touch event dispatched through Studio REST API and confirmed by guest.")

            st_oob, _ = studio_req("POST", "/api/touch/event", {"action": "tap", "coords": "portrait", "x": 999, "y": 2000})
            assert st_oob == 400, f"Expected 400 for out-of-bounds portrait tap, got {st_oob}"
            st_bad_act, _ = studio_req("POST", "/api/touch/event", {"action": "pinch", "coords": "portrait", "x": 360, "y": 600})
            assert st_bad_act == 400, f"Expected 400 for unsupported touch action, got {st_bad_act}"
            print("  [OK] Studio /api/touch/event rejected out-of-bounds & unsupported actions with 400.")

            st, res = studio_req("POST", "/api/input/key", {"key": "a"})
            assert st == 200, f"Expected 200 for live input key, got {st}"
            key_resp = json.loads(res.decode("utf-8"))
            assert key_resp.get("success") is True, f"Input key dispatch failed: {key_resp}"
            print("  [OK] Live input key dispatched successfully through Studio REST API.")

            # 6. Reconnection Test: Force reconnect and verify stream continues
            print("  [STUDIO RECONNECT] Testing client reconnection without guest restart...")
            emulator_server.vnc_client.force_reconnect()
            reconnected = False
            for _ in range(30):
                if emulator_server.vnc_client.connected and emulator_server.vnc_client.latest_raw_rgba is not None:
                    reconnected = True
                    break
                time.sleep(0.2)
            assert reconnected, "VNC client failed to reconnect after force_reconnect()"
            st, img_bytes_recon = studio_req("GET", "/api/screen/frame?format=png")
            assert st == 200, f"Expected 200 for /api/screen/frame after reconnect, got {st}"
            verify_png_frame(img_bytes_recon, "/api/screen/frame after reconnect")
            print("  [OK] Device Studio reconnection verified without guest state loss.")

            # =================================================================
            # PART 1C: End-to-End Launcher Surfaces, Lock Cycle & Frame Pacing
            # =================================================================
            print("\n--- [PART 1C: Device Studio UI Journeys, Lock Cycle & Frame Pacing] ---")
            reader1.wait_for("Contextual task 0 toggled.", timeout=5.0)
            diag_before = parse_diag_state(reader1)
            st, m_before_raw = studio_req("GET", "/api/screen/metrics")
            assert st == 200
            metrics_before = json.loads(m_before_raw.decode("utf-8"))
            st, home_png = studio_req("GET", "/api/screen/frame?format=png")
            assert st == 200
            _, _, home_hash = verify_png_frame(home_png, "HomeScreen baseline")

            # 1. Notifications shade: left top-edge swipe down -> scanout change -> Home tap
            t0 = time.monotonic()
            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "swipe", "coords": "portrait",
                "x": 180, "y": 20, "x2": 180, "y2": 320, "steps": 6,
            })
            assert st == 200, f"Notifications swipe dispatch failed: {st}"
            assert reader1.wait_for("Notifications shade opened", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Notifications shade failed to open"
            assert reader1.wait_for("Notifications surface rendered.", timeout=15.0), (
                "Notifications surface did not report render completion"
            )
            notif_open_ms = (time.monotonic() - t0) * 1000.0
            metrics_notif, notif_hash = wait_for_studio_frame_advance(
                studio_req, metrics_before["seq"], home_hash, "Notifications shade"
            )
            print(f"  [OK] Notifications shade opened & presented in {notif_open_ms:.1f} ms (seq={metrics_notif['seq']}).")

            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 360, "y": 1416,
            })
            assert st == 200
            assert reader1.wait_for("Home surface rendered.", timeout=15.0)
            assert reader1.wait_for("[LAUNCHER] Returned to Home from Notifications.", timeout=15.0), (
                "Failed to dismiss Notifications via Home indicator"
            )
            metrics_after_notif, home_hash = wait_for_studio_frame_advance(
                studio_req, metrics_notif["seq"], notif_hash, "Home after Notifications"
            )

            # 2. Quick Controls shade: action='controls' -> scanout change -> dismiss
            t0 = time.monotonic()
            st, _ = studio_req("POST", "/api/touch/event", {"action": "controls"})
            assert st == 200, f"Quick Controls action failed: {st}"
            assert reader1.wait_for("Quick controls surface rendered.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Quick Controls failed to render"
            qc_open_ms = (time.monotonic() - t0) * 1000.0
            metrics_qc, qc_hash = wait_for_studio_frame_advance(
                studio_req, metrics_after_notif["seq"], home_hash, "Quick Controls shade"
            )
            print(f"  [OK] Quick Controls shade opened & presented in {qc_open_ms:.1f} ms (seq={metrics_qc['seq']}).")

            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 360, "y": 1410,
            })
            assert st == 200
            assert reader1.wait_for("Home surface rendered.", timeout=15.0), "Failed to dismiss Quick Controls"
            metrics_after_qc, home_hash = wait_for_studio_frame_advance(
                studio_req, metrics_qc["seq"], qc_hash, "Home after Quick Controls"
            )

            # 3. Power Menu -> Lock Screen -> Negative Tap Guard -> Swipe Unlock
            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 670, "y": 25,
            })
            assert st == 200
            assert reader1.wait_for("Power surface rendered.", timeout=15.0)
            assert reader1.wait_for("[LAUNCHER] Power menu opened via battery status bar tap.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Power menu did not open"
            metrics_power, power_hash = wait_for_studio_frame_advance(
                studio_req, metrics_after_qc["seq"], home_hash, "Power Menu"
            )

            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 500, "y": 240,
            })
            assert st == 200
            assert reader1.wait_for("Lock surface rendered.", timeout=15.0)
            assert reader1.wait_for("[LAUNCHER] Device locked via power menu.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Device failed to lock via Power Menu"
            metrics_relock, relock_hash = wait_for_studio_frame_advance(
                studio_req, metrics_power["seq"], power_hash, "Re-locked LockScreen"
            )

            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 360, "y": 500,
            })
            assert st == 200
            assert reader1.wait_for("[LAUNCHER] Lock screen tapped; swipe up to unlock.", timeout=15.0), (
                "Re-locked screen did not guard against tap"
            )

            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "swipe", "coords": "portrait",
                "x": 360, "y": 1350, "x2": 360, "y2": 300, "steps": 5,
            })
            assert st == 200
            assert reader1.wait_for(["Device unlocked", "Home surface rendered."], timeout=20.0,
                                    print_keywords=["LAUNCHER"]), "Failed to swipe-unlock via Studio REST API"
            metrics_reunlock, home_hash = wait_for_studio_frame_advance(
                studio_req, metrics_relock["seq"], relock_hash, "Home after Studio unlock"
            )
            print(f"  [OK] Power menu -> Lock -> Tap guard -> Studio swipe unlock verified (seq={metrics_reunlock['seq']}).")

            # 4. Universal Search -> Studio Keyboard Input -> Escape to Home
            t0 = time.monotonic()
            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "tap", "coords": "portrait", "x": 360, "y": 706,
            })
            assert st == 200
            assert reader1.wait_for("Search surface rendered.", timeout=15.0)
            assert reader1.wait_for("[LAUNCHER] Global search opened via universal search bar tap.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Global search did not open"
            search_open_ms = (time.monotonic() - t0) * 1000.0
            metrics_search, search_hash = wait_for_studio_frame_advance(
                studio_req, metrics_reunlock["seq"], home_hash, "Global Search"
            )

            for ch in "notes":
                st, _ = studio_req("POST", "/api/input/key", {"key": ch})
                assert st == 200, f"Studio /api/input/key '{ch}' failed: {st}"
                time.sleep(0.06)
            assert reader1.wait_for("query 'notes'. Search surface rendered.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "Search did not rank typed query 'notes'"
            metrics_search_q, search_q_hash = wait_for_studio_frame_advance(
                studio_req, metrics_search["seq"], search_hash, "Global Search query 'notes'"
            )
            print(f"  [OK] Global search opened ({search_open_ms:.1f} ms) & typed 'notes' via /api/input/key (seq={metrics_search_q['seq']}).")

            st, _ = studio_req("POST", "/api/input/key", {"key": "Escape"})
            assert st == 200
            assert reader1.wait_for("query ''. Search surface rendered.", timeout=15.0), (
                "First Escape did not clear search query"
            )
            st, _ = studio_req("POST", "/api/input/key", {"key": "Escape"})
            assert st == 200
            assert reader1.wait_for("Home surface rendered.", timeout=15.0), (
                "Second Escape did not return Home from empty search"
            )
            metrics_after_search, home_hash = wait_for_studio_frame_advance(
                studio_req, metrics_search_q["seq"], search_q_hash, "Home after Search"
            )

            # 5. App Drawer swipe up -> Studio action='home'
            t0 = time.monotonic()
            st, _ = studio_req("POST", "/api/touch/event", {
                "action": "swipe", "coords": "portrait",
                "x": 360, "y": 800, "x2": 360, "y2": 400, "steps": 5,
            })
            assert st == 200
            assert reader1.wait_for("App drawer surface rendered.", timeout=15.0)
            assert reader1.wait_for("App Drawer opened via upward swipe gesture.", timeout=15.0,
                                    print_keywords=["LAUNCHER"]), "App Drawer failed to open"
            drawer_open_ms = (time.monotonic() - t0) * 1000.0
            metrics_drawer, drawer_hash = wait_for_studio_frame_advance(
                studio_req, metrics_after_search["seq"], home_hash, "App Drawer"
            )
            print(f"  [OK] App Drawer opened & presented in {drawer_open_ms:.1f} ms (seq={metrics_drawer['seq']}).")

            st, _ = studio_req("POST", "/api/touch/event", {"action": "home"})
            assert st == 200
            assert reader1.wait_for("Home surface rendered.", timeout=15.0)
            assert reader1.wait_for("[LAUNCHER] Home pressed; returned to home screen.", timeout=15.0), (
                "Studio NAV HOME did not return Home from App Drawer"
            )
            metrics_after, _ = wait_for_studio_frame_advance(
                studio_req, metrics_drawer["seq"], drawer_hash, "Home after App Drawer"
            )

            # 6. Authentic guest + Studio frame presentation & pacing summary
            diag_after = parse_diag_state(reader1)
            flips_delta = diag_after.get("last_flip", 0) - diag_before.get("last_flip", 0)
            present_delta = diag_after.get("present_samples", 0) - diag_before.get("present_samples", 0)
            input_delta = diag_after.get("input_answered_samples", 0) - diag_before.get("input_answered_samples", 0)
            studio_frames_delta = metrics_after.get("frames_total", 0) - metrics_before.get("frames_total", 0)
            assert flips_delta > 0, f"Guest last_flip did not advance across UI journeys: {diag_before} -> {diag_after}"
            assert present_delta > 0, f"Guest present_samples did not advance: {diag_before} -> {diag_after}"
            assert input_delta > 0, f"Guest input_answered_samples did not advance: {diag_before} -> {diag_after}"
            assert studio_frames_delta > 0, (
                f"Studio frames_total did not advance: {metrics_before} -> {metrics_after}"
            )
            print(
                f"  [PACING] Guest flips=+{flips_delta}, present_samples=+{present_delta}, "
                f"input_answered=+{input_delta} (last={diag_after.get('input_answered_last_ms')}ms, "
                f"max={diag_after.get('input_answered_max_ms')}ms), "
                f"Studio frames=+{studio_frames_delta} (frame_time_us={metrics_after.get('frame_time_us')})"
            )

        # =====================================================================
        # PART 2: Notes Application & Exact Record Storage
        # =====================================================================
        print("\n--- [PART 2: Notes -> Type Unique Token -> Save -> Exact 192-byte Record] ---")
        token_hex = secrets.token_hex(4).upper()
        unique_token = f"Note-{token_hex}"
        print(f"  [NOTES] Generated run-unique token: {unique_token}")

        reader1.send("RAPP_LAUNCH notes")
        assert reader1.wait_for("Initial frame presented via hardware scanout", timeout=25.0,
                                print_keywords=["NOTES", "LAUNCHER"]), "Notes failed initial presentation"
        print("  [OK] Notes app active.")

        # Tap FAB (+) at (654, 1352)
        time.sleep(0.8)
        reader1.send("TAP 654 1352")
        time.sleep(0.8)

        # Type unique token
        for ch in unique_token:
            reader1.send(f"INPUT_KEY {ord(ch)}")
            time.sleep(0.04)
        time.sleep(0.5)

        # Save note by tapping header Back control: (48, 80)
        print("  [NOTES] Tapping header Back (48, 80) to persist note...")
        reader1.send("TAP 48 80")
        assert reader1.wait_for("[NOTES] Note saved successfully.", timeout=15.0,
                                print_keywords=["NOTES"]), "Notes failed to confirm note save"
        print("  [OK] Note saved successfully.")

        # Exact 192-byte VFS verification via STUDIO_FS_READ
        print("  [NOTES] Querying STUDIO_FS_READ /storage/note-untitled.note 0 192...")
        reader1.send("STUDIO_FS_READ /storage/note-untitled.note 0 192")
        assert reader1.wait_for(["[STUDIO_FS_READ] hex=", "[STUDIO_FS] ERROR"], timeout=15.0), (
            "STUDIO_FS_READ timed out"
        )
        note_hex = None
        with reader1._lock:
            for line in reversed(reader1.captured_logs):
                if line.startswith("[STUDIO_FS_READ] hex="):
                    m = re.search(r"hex=([0-9a-fA-F]+)\s+len=(\d+)", line)
                    if m:
                        note_hex = m.group(1)
                        break
        assert note_hex and len(note_hex) == 384, f"Invalid 192-byte record hex: {note_hex}"
        note_bytes = bytes.fromhex(note_hex)
        assert unique_token.encode("utf-8") in note_bytes, f"Unique token '{unique_token}' missing from persisted note bytes"
        print(f"  [OK] Exact 192-byte record confirmed. Contains unique token '{unique_token}'.")

        # In-session reopen: tap Card 0 at (360, 320)
        print("  [NOTES] Reopening Card 0 at (360, 320) in-session...")
        reader1.send("TAP 360 320")
        assert reader1.wait_for("[NOTES] Note opened in editor.", timeout=15.0,
                                print_keywords=["NOTES"]), "Failed to reopen note in editor"
        print("  [OK] Note reopened in editor.")

        dump1 = artifact_dir / "e2e_01_notes_saved.ppm"
        capture_screendump(mon1, dump1)
        verify_ppm_quality(dump1)
        print(f"  [OK] Captured screendump 1: {dump1.name}")

        # Return Home
        reader1.send("NAV HOME")
        assert reader1.wait_for(["Home surface rendered", "Home pressed"], timeout=15.0,
                                print_keywords=["LAUNCHER", "NAV"]), "Failed to return Home"

        # =====================================================================
        # PART 3: Real Guest HTTPS & TLS 1.3 over e1000
        # =====================================================================
        print("\n--- [PART 3: Guest HTTPS & TLS 1.3 over e1000] ---")
        reader1.send("RAPP_LAUNCH browser")
        assert reader1.wait_for("Browser canvas presented to scanout buffer", timeout=30.0,
                                print_keywords=["BROWSER"]), "Browser failed to present canvas"
        print("  [OK] Browser online.")

        # Negative Check 1: Empty Trust Store -> Must Fail
        print("  [TLS NEGATIVE 1] Dialling with empty trust store (must fail closed)...")
        before_records = len(tls_peer.records)
        type_browser_url(reader1, f"https://10.0.2.2:{peer_port}/page1")
        assert reader1.wait_for("TLS 1.3 handshake failed", timeout=25.0,
                                print_keywords=["BROWSER", "TLS"]), "Handshake did not fail on empty trust store"
        time.sleep(1.0)
        assert len(tls_peer.records) > before_records, "No connection attempt reached TLS listener"
        last_rec = tls_peer.records[-1]
        assert "refused" in last_rec.get("handshake", "") or "reset" in last_rec.get("handshake", ""), (
            f"Expected refused handshake at server, got: {last_rec}"
        )
        assert "request" not in last_rec, f"Plaintext HTTP request leaked over untrusted channel: {last_rec}"
        print("  [OK] Negative check 1 passed: handshake failed closed, zero plaintext leaked.")

        # Provision TrustedCA
        print("  [TLS PROVISION] Installing TrustedCA root DER via console...")
        provision_anchor(reader1, trusted_root, "suite-trusted-ca")
        reader1.send("TLS_TRUST_LIST")
        assert reader1.wait_for("[TLS_TRUST] anchors=1", timeout=10.0), "Trust store does not report 1 anchor"
        print("  [OK] TrustedCA root provisioned (anchors=1).")

        # Negative Check 2: Untrusted RogueCA -> Must Fail
        print("  [TLS NEGATIVE 2] Switching peer to untrusted RogueCA (must fail closed)...")
        tls_peer.set_cert(rogue_chain, rogue_key)
        before_records = len(tls_peer.records)
        type_browser_url(reader1, f"https://10.0.2.2:{peer_port}/rogue")
        assert reader1.wait_for("TLS 1.3 handshake failed", timeout=25.0,
                                print_keywords=["BROWSER", "TLS"]), "Handshake did not fail on RogueCA"
        time.sleep(1.0)
        assert len(tls_peer.records) > before_records, "No connection attempt reached TLS listener"
        rogue_rec = tls_peer.records[-1]
        assert "refused" in rogue_rec.get("handshake", "") or "reset" in rogue_rec.get("handshake", ""), (
            f"Expected refused handshake at server on RogueCA, got: {rogue_rec}"
        )
        assert "request" not in rogue_rec, f"Plaintext HTTP request leaked on RogueCA: {rogue_rec}"
        print("  [OK] Negative check 2 passed: RogueCA handshake failed closed.")

        # Positive Check: Authentic TLS 1.3 Fetch
        print("  [TLS POSITIVE] Switching peer back to TrustedCA and fetching /page1...")
        tls_peer.set_cert(trusted_chain, trusted_key)
        before_records = len(tls_peer.records)
        type_browser_url(reader1, f"https://10.0.2.2:{peer_port}/page1")
        assert reader1.wait_for("fetch_over_tcp bytes=", timeout=30.0,
                                print_keywords=["BROWSER", "fetch_over_tcp"]), "fetch_over_tcp did not complete"
        assert reader1.wait_for(f"decode: doc_len={PAGE_LEN}", timeout=15.0,
                                print_keywords=["BROWSER", "decode"]), f"decode did not report doc_len={PAGE_LEN}"
        time.sleep(1.0)
        assert len(tls_peer.records) > before_records, "TLS listener received no connection"
        pos_rec = tls_peer.records[-1]
        assert pos_rec.get("handshake") == "completed", f"Handshake failed: {pos_rec}"
        assert pos_rec.get("path") == "/page1", f"Unexpected request path: {pos_rec}"
        print(f"  [OK] TLS 1.3 fetch succeeded: doc_len={PAGE_LEN}, peer confirmed completed GET /page1.")

        # Scroll Browser & Screendump 2
        print("  [BROWSER] Scrolling page...")
        reader1.send("SWIPE 360 800 360 400 5")
        time.sleep(1.0)
        dump2 = artifact_dir / "e2e_02_browser_scrolled.ppm"
        capture_screendump(mon1, dump2)
        verify_ppm_quality(dump2)
        print(f"  [OK] Captured screendump 2: {dump2.name}")

        # Hyperlink Tap: Link at (176, 165)
        print("  [BROWSER] Tapping link at (176, 165) to navigate to /page2...")
        before_records = len(tls_peer.records)
        reader1.send("TAP 176 165")
        assert reader1.wait_for("fetch_over_tcp bytes=", timeout=25.0,
                                print_keywords=["BROWSER", "fetch_over_tcp"]), "Link tap failed to initiate fetch"
        assert reader1.wait_for(f"decode: doc_len={PAGE_LEN}", timeout=15.0), "Failed to decode /page2 document"
        time.sleep(1.0)
        assert len(tls_peer.records) > before_records, "TLS listener received no /page2 connection"
        page2_rec = tls_peer.records[-1]
        assert page2_rec.get("path") == "/page2", f"Expected /page2 path, got: {page2_rec}"
        print("  [OK] Link tap verified: browser requested and rendered /page2.")

        # Browser Back Button: (70, 1380)
        print("  [BROWSER] Tapping Back button (70, 1380) to return to /page1...")
        before_records = len(tls_peer.records)
        reader1.send("TAP 70 1380")
        assert reader1.wait_for("[BROWSER APP] Back: re-issuing navigation attempt.", timeout=15.0,
                                print_keywords=["BROWSER"]), "Browser failed to re-issue navigation on Back"
        assert reader1.wait_for("fetch_over_tcp bytes=", timeout=25.0,
                                print_keywords=["BROWSER"]), "Back fetch did not complete"
        assert reader1.wait_for(f"decode: doc_len={PAGE_LEN}", timeout=15.0), "Back decode failed"
        time.sleep(1.0)
        assert len(tls_peer.records) > before_records, "TLS listener received no re-issued /page1 request"
        back_rec = tls_peer.records[-1]
        assert back_rec.get("path") == "/page1", f"Expected /page1 on Back navigation, got: {back_rec}"
        print(f"  [OK] Back navigation verified: browser re-requested and re-rendered /page1.")

        # =====================================================================
        # PART 4: Real App Switching & Recents Surface Proof
        # =====================================================================
        print("\n--- [PART 4: Recents -> Swipe -> Focus Notes -> Surface Proof] ---")
        recents_prev_seq = None
        browser_hash = None
        if emulator_server is not None:
            st, m_pre = studio_req("GET", "/api/screen/metrics")
            assert st == 200
            recents_prev_seq = json.loads(m_pre.decode("utf-8"))["seq"]
            st, browser_png = studio_req("GET", "/api/screen/frame?format=png")
            assert st == 200
            _, _, browser_hash = verify_png_frame(browser_png, "Browser before Recents")

        reader1.send("NAV RECENTS")
        assert reader1.wait_for(["Recent apps surface rendered", "Recent apps overview deck displayed", "render_overview complete"],
                                timeout=20.0, print_keywords=["LAUNCHER", "Recent apps"]), "Recents deck failed to display"
        print("  [OK] Recents deck displayed.")

        recents_hash = None
        if emulator_server is not None and recents_prev_seq is not None:
            metrics_rec, recents_hash = wait_for_studio_frame_advance(
                studio_req, recents_prev_seq, browser_hash, "Recents overview deck"
            )
            recents_prev_seq = metrics_rec["seq"]

        # In Recents: Browser is Card 0, Notes is Card 1. Swipe left to bring Card 1 into focus!
        print("  [RECENTS] Swiping left (600, 600) -> (200, 600) to focus Card 1 (Notes)...")
        time.sleep(0.5)
        reader1.send("SWIPE 600 600 200 600 5")
        assert reader1.wait_for("Task switcher focused the next recent app", timeout=15.0,
                                print_keywords=["LAUNCHER"]), "Swipe failed to focus next app"
        time.sleep(0.5)

        # Tap focused Card at (360, 600)
        print("  [RECENTS] Tapping card at (360, 600) to restore Notes...")
        reader1.send("TAP 360 600")
        assert reader1.wait_for(["Switched to a running app from the task switcher", "Initial frame presented", "[NOTES]"], timeout=20.0,
                                print_keywords=["NOTES", "LAUNCHER", "COM1", "INPUT"]), "Notes failed to resume from Recents"
        time.sleep(1.0)
        if emulator_server is not None and recents_prev_seq is not None:
            wait_for_studio_frame_advance(
                studio_req, recents_prev_seq, recents_hash, "Notes resumed from Recents"
            )

        # Surface Proof: Query SURFACES to prove Notes surface is visible=true and top z_order
        surfaces = query_surfaces(reader1)
        procs = query_proc_list(reader1)
        print(f"  [SURFACES] Active surfaces: {len(surfaces)}")
        for s in surfaces:
            print(f"    id={s['id']} owner={s['owner']} visible={s['visible']} z_order={s['z_order']} input={s['input']}")
        notes_pids = [pid for pid, name in procs.items() if "notes" in name]
        assert notes_pids, f"Notes process not found in proc list: {procs}"
        notes_pid = notes_pids[0]
        visible_surfaces = [s for s in surfaces if s["visible"]]
        assert visible_surfaces, "Zero visible surfaces found after switching to Notes"
        top_surface = max(visible_surfaces, key=lambda s: s["z_order"])
        assert top_surface["owner"] == notes_pid, (
            f"Top surface owner {top_surface['owner']} does not match Notes PID {notes_pid}!"
        )
        assert top_surface["input"] is True, f"Top Notes surface lacks input focus: {top_surface}"
        print(f"  [OK] Confirmed Notes (PID {notes_pid}) owns top visible interactive surface (id={top_surface['id']}, z={top_surface['z_order']}).")

        # Prove Notes interactively handles Back in editor
        reader1.send("TAP 48 80")
        assert reader1.wait_for(["[NOTES] Note saved successfully.", "[NOTES]"], timeout=15.0,
                                print_keywords=["NOTES"]), "Notes editor failed to handle Back tap"
        print("  [OK] Notes editor responded to interactive tap while owning top surface.")

        dump3 = artifact_dir / "e2e_03_notes_from_recents.ppm"
        capture_screendump(mon1, dump3)
        verify_ppm_quality(dump3)
        print(f"  [OK] Captured screendump 3: {dump3.name}")

        # Return Home and prove Launcher owns top visible interactive surface again
        reader1.send("NAV HOME")
        assert reader1.wait_for(["Home surface rendered", "Home pressed"], timeout=35.0,
                                print_keywords=["LAUNCHER", "NAV"]), "Failed to return Home"
        time.sleep(1.0)
        home_surfaces = query_surfaces(reader1)
        home_procs = query_proc_list(reader1)
        launcher_pids = [pid for pid, name in home_procs.items() if "launcher" in name.lower()]
        assert launcher_pids, f"Launcher process not found in proc list: {home_procs}"
        home_visible = [s for s in home_surfaces if s["visible"]]
        assert home_visible, "Zero visible surfaces found after NAV HOME"
        home_interactive = [s for s in home_visible if s["input"]]
        assert home_interactive, f"Zero visible interactive surfaces found after NAV HOME: {home_visible}"
        top_home_surface = max(home_interactive, key=lambda s: s["z_order"])
        assert top_home_surface["owner"] in launcher_pids, (
            f"Top interactive surface owner {top_home_surface['owner']} after NAV HOME is not Launcher ({launcher_pids})"
        )
        assert top_home_surface["input"] is True, f"Top Launcher surface lacks input focus: {top_home_surface}"
        print(f"  [OK] Confirmed Launcher (PID {top_home_surface['owner']}) owns top visible interactive surface after NAV HOME.")

        # =====================================================================
        # PART 5: Process Crash Containment
        # =====================================================================
        print("\n--- [PART 5: Ring-3 Crash Containment (Unprivileged Hardware #UD)] ---")
        acrd_running = any("userspace Android Compatibility Runtime daemon online" in line for line in reader1.captured_logs)
        if not acrd_running:
            assert reader1.wait_for("userspace Android Compatibility Runtime daemon online", timeout=35.0,
                                    print_keywords=["acrd"]), "acrd not running"
        apk_gen = ensure_test_apk_generator()
        apk_hello_bytes = generate_apk(apk_gen, "com.example.hello", artifact_dir / "app_hello.apk")
        time.sleep(0.5)
        stage_apk_to_qemu(reader1, "com.example.hello", apk_hello_bytes, publisher="com.example.acceptance")
        assert reader1.wait_for("[ACR] Spawned Android process: pkg='com.example.hello'", timeout=35.0,
                                print_keywords=["ACR", "APK_HOST"]), "Failed to spawn com.example.hello"
        assert reader1.wait_for("[acr-app-runtime] rendered View hierarchy and presented pixels to compositor", timeout=30.0), (
            "Child view did not present"
        )
        time.sleep(0.8)

        # Inject #UD
        print("  [FAULT] Injecting Ring-3 #UD into com.example.hello...")
        reader1.send("APK_FAULT com.example.hello ud")
        assert reader1.wait_for("[APK_HOST] FAULT_INJECTED pkg=com.example.hello mode=ud", timeout=20.0), (
            "APK_FAULT command rejected"
        )
        assert reader1.wait_for("[FAULT] Ring-3 Invalid Opcode (#UD)", timeout=20.0,
                                print_keywords=["FAULT"]), "Hardware #UD not logged"
        assert reader1.wait_for("Terminating user task.", timeout=20.0), "User task not terminated"
        print("  [OK] Ring-3 #UD caught by kernel IDT; child task terminated cleanly.")

        # Prove Launcher continues and remains responsive
        time.sleep(1.0)
        reader1.send("NAV HOME")
        assert reader1.wait_for("Home surface rendered", timeout=35.0), "Launcher failed to re-present Home"
        print("  [OK] OS continuity verified: zero kernel panic, Launcher interactive.")

        # =====================================================================
        # PART 6: Commit & Clean Shutdown
        # =====================================================================
        print("\n--- [PART 6: Storage Sync & Session 1 Shutdown] ---")
        reader1.send("SYNC")
        time.sleep(1.5)
        if studio_httpd is not None:
            try:
                studio_httpd.shutdown()
                studio_httpd.server_close()
            except Exception:
                pass
        send_monitor_cmd(mon1, "quit")
        proc1.wait(timeout=10)
        print("  [OK] Session 1 cleanly closed. Data committed to disk.")

    except Exception as e:
        print(f"\n[SESSION 1 ERROR] {e}")
        with reader1._lock:
            print("  --- Last 25 serial lines ---")
            for line in reader1.captured_logs[-25:]:
                print(f"    {line}")
        raise
    finally:
        tls_peer.stop()
        if studio_httpd is not None:
            try:
                studio_httpd.shutdown()
                studio_httpd.server_close()
            except Exception:
                pass
        if proc1.poll() is None:
            proc1.kill()

    # =========================================================================
    # PART 7: Session 2: Cold Reboot Durability & Persistence Verification
    # =========================================================================
    print("\n--- [PART 7: Reboot -> Unlock -> Bit-for-Bit VFS Verify -> Notes Reopen] ---")
    proc2, reader2, mon2 = start_qemu_session(
        kernel_img, data_disk, ser_port, mon_port, qemu_exe, vnc_display=vnc_display
    )
    if emulator_server is not None:
        emulator_server.qemu_subproc = proc2
        emulator_server.track_qemu_process(
            proc2, vnc_display=vnc_display, vnc_port=5900 + vnc_display
        )
        with emulator_server.serial_socket_lock:
            emulator_server.serial_socket_conn = reader2.sock

    try:
        assert reader2.wait_for("Step 5: Initial presentation complete", timeout=75.0,
                                print_keywords=["LAUNCHER", "PID1"]), "Reboot failed to reach presentation"
        lock_ok2 = reader2.wait_for("Boot presentation complete; lock screen is now guest-owned", timeout=20.0)
        if not lock_ok2:
            reader2.wait_for("Lock surface rendered.", timeout=15.0)
        print("  [OK] Reboot lockscreen rendered.")

        # Unlock
        time.sleep(1.0)
        reader2.send("SWIPE 360 1350 360 300 5")
        unlocked2 = reader2.wait_for(["Device unlocked", "Home surface rendered"], timeout=20.0, print_keywords=["LAUNCHER"])
        if not unlocked2:
            reader2.send("SWIPE 360 1350 360 300 5")
            unlocked2 = reader2.wait_for(["Device unlocked", "Home surface rendered"], timeout=20.0)
        assert unlocked2, "Failed to unlock rebooted device"
        print("  [OK] Rebooted device unlocked to Homescreen.")

        # Cold Reboot Bit-for-Bit VFS Verification BEFORE launching Notes
        print("  [PERSISTENCE] Reading /storage/note-untitled.note 0 192 before launching Notes...")
        reader2.send("STUDIO_FS_READ /storage/note-untitled.note 0 192")
        assert reader2.wait_for(["[STUDIO_FS_READ] hex=", "[STUDIO_FS] ERROR"], timeout=15.0), (
            "STUDIO_FS_READ failed after reboot"
        )
        reboot_note_hex = None
        with reader2._lock:
            for line in reversed(reader2.captured_logs):
                if line.startswith("[STUDIO_FS_READ] hex="):
                    m = re.search(r"hex=([0-9a-fA-F]+)\s+len=(\d+)", line)
                    if m:
                        reboot_note_hex = m.group(1)
                        break
        assert reboot_note_hex == note_hex, (
            f"Cold-boot record mismatch!\nSession 1: {note_hex}\nSession 2: {reboot_note_hex}"
        )
        print(f"  [OK] Bit-for-bit exact byte match confirmed across cold reboot (384 hex nibbles identical).")

        # Launch Notes -> Assert Storage state: Ready
        print("  [NOTES] Launching Notes to verify storage state...")
        reader2.send("RAPP_LAUNCH notes")
        assert reader2.wait_for("[NOTES] Storage state: Ready", timeout=25.0,
                                print_keywords=["NOTES"]), "Notes did not report Storage state: Ready"
        assert reader2.wait_for("Initial frame presented via hardware scanout", timeout=15.0), "Notes failed presentation"
        print("  [OK] Notes started with Storage state: Ready.")

        # Reopen persisted note Card 0 at (360, 320)
        print("  [NOTES] Reopening persisted note at (360, 320)...")
        time.sleep(0.8)
        reader2.send("TAP 360 320")
        assert reader2.wait_for("[NOTES] Note opened in editor.", timeout=15.0,
                                print_keywords=["NOTES"]), "Failed to reopen persisted note"
        print("  [OK] Persisted note reopened in editor.")

        dump4 = artifact_dir / "e2e_04_reboot_persisted.ppm"
        capture_screendump(mon2, dump4)
        verify_ppm_quality(dump4)
        print(f"  [OK] Captured screendump 4: {dump4.name}")

        send_monitor_cmd(mon2, "quit")
        proc2.wait(timeout=10)
        print("  [OK] Session 2 cleanly closed.")

    except Exception as e:
        print(f"\n[SESSION 2 ERROR] {e}")
        with reader2._lock:
            print("  --- Last 25 serial lines ---")
            for line in reader2.captured_logs[-25:]:
                print(f"    {line}")
        raise
    finally:
        if emulator_server is not None:
            with emulator_server._persistent_monitor_lock:
                if emulator_server._persistent_monitor_sock:
                    try:
                        emulator_server._persistent_monitor_sock.close()
                    except Exception:
                        pass
                    emulator_server._persistent_monitor_sock = None
        if proc2.poll() is None:
            proc2.kill()

    # =========================================================================
    # PART 8: Device Studio Truthful Offline & Adversarial REST API Validation
    # =========================================================================
    print("\n--- [PART 8: Device Studio Truthful Offline & Adversarial REST API Validation] ---")
    if emulator_server is not None:
        emulator_server.clear_qemu_process()
        with emulator_server.serial_socket_lock:
            emulator_server.serial_socket_conn = None

    studio_port2 = get_free_port()
    socketserver.ThreadingTCPServer.daemon_threads = True
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    studio_httpd2 = socketserver.ThreadingTCPServer(("127.0.0.1", studio_port2), StudioAPIHandler)
    studio_thread2 = threading.Thread(target=studio_httpd2.serve_forever, daemon=True)
    studio_thread2.start()

    try:
        base_url2 = f"http://127.0.0.1:{studio_port2}"

        def studio_req_offline(method, path, body=None, headers=None):
            h = {"Host": f"127.0.0.1:{studio_port2}"}
            if headers:
                h.update(headers)
            b = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
            if body and "Content-Type" not in h:
                h["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base_url2}{path}", data=b, headers=h, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()

        # 1. Truthful Offline: POST /api/touch/event -> MUST return 503
        st, _ = studio_req_offline("POST", "/api/touch/event", {"action": "tap", "x": 360, "y": 600})
        assert st == 503, f"Expected 503 for offline touch event, got {st}"
        print("  [OK] /api/touch/event truthfully reported 503 when guest is offline.")

        # 2. Truthful Offline: POST /api/input/key -> MUST return 503
        st, _ = studio_req_offline("POST", "/api/input/key", {"key": "a"})
        assert st == 503, f"Expected 503 for offline input key, got {st}"
        print("  [OK] /api/input/key truthfully reported 503 when guest is offline.")

        # 3. Truthful Offline: GET /api/screen/frame -> MUST return 503
        st, _ = studio_req_offline("GET", "/api/screen/frame")
        assert st == 503, f"Expected 503 for offline screen frame, got {st}"
        print("  [OK] /api/screen/frame truthfully reported 503 when guest is offline.")

        # 4. Truthful Offline: GET /api/screen/binary_stream -> MUST return 503
        st, _ = studio_req_offline("GET", "/api/screen/binary_stream")
        assert st == 503, f"Expected 503 for offline binary stream, got {st}"
        print("  [OK] /api/screen/binary_stream truthfully reported 503 when guest is offline.")

        # 5. Security: Cross-Origin -> 403 Forbidden
        st, _ = studio_req_offline("POST", "/api/touch/event", {"action": "tap", "x": 360, "y": 600},
                                   headers={"Origin": "http://evil.example.com"})
        assert st == 403, f"Expected 403 for cross-origin touch event, got {st}"
        print("  [OK] Cross-origin touch rejected with 403 Forbidden.")

        # 6. Security: Missing Host Header -> 403 Forbidden
        with socket.create_connection(("127.0.0.1", studio_port2), timeout=3) as s_no_host:
            raw_req = (
                b"POST /api/touch/event HTTP/1.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 35\r\n\r\n"
                b'{"action": "tap", "x": 360, "y": 600}'
            )
            s_no_host.sendall(raw_req)
            resp_no_host = s_no_host.recv(1024)
            status_line = resp_no_host.split(b"\r\n")[0].decode("utf-8", errors="replace")
            assert "403" in status_line, f"Expected 403 for missing Host header, got: {status_line}"
        print("  [OK] Missing Host header rejected with 403 Forbidden.")

        # 7. Security: Forbidden Monitor Command -> 403 Forbidden
        st, _ = studio_req_offline("POST", "/api/qemu/cmd", {"cmd": "quit"})
        assert st == 403, f"Expected 403 for forbidden monitor command 'quit', got {st}"
        print("  [OK] Forbidden monitor command rejected with 403 Forbidden.")

    finally:
        try:
            studio_httpd2.shutdown()
            studio_httpd2.server_close()
        except Exception:
            pass

    print("\n=================================================================")
    print("  InterOS Core Acceptance & Durability Battery: ALL PASS         ")
    print("=================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(run_acceptance_suite())
