#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — x86_64 E1000 kernel-core UDP datapath QEMU acceptance (G-1 increment 1f)

WHAT THIS IS FOR: the acceptance gate for the x86 rewiring — the UDP socket
family (syscalls 21 `NetSocket` / 22 `NetSendTo` / 23 `NetRecvFrom` / 93
`NetworkPoll` / 95 `NetSendSocket` / 96 `NetCloseSocket`) dispatching over the
architecture-neutral kernel-core net module (`kernel/src/net_bind.rs`) on an
E1000-backed station, with a real inbound UDP journey as the proof.

THE JOURNEY, on a real guest with the real (emulated) NIC — the SAME topology
every x86 network journey already uses, nothing switched:

  * QEMU q35 with `-device e1000,netdev=net0,mac=52:54:00:12:34:56` over QEMU
    user-mode (SLIRP) networking, which presents the guest as 10.0.2.15 with
    gateway 10.0.2.2 — the addresses the binding configures
    (`DatapathConfig::x86_qemu_slirp`, the same two addresses the native
    stack's DEFAULT_HOST_IP/GATEWAY_IP name). The E1000 is load-bearing: it
    is the device `tests/test_network_device_contract.py` pins and every
    existing wire-evidence journey runs on. This journey does NOT switch the
    platform to virtio-net.
  * Two hostfwd rules: a positive one (host UDP -> guest port 4242, netd's
    service socket) and a negative one (host UDP -> guest port 4243, a port
    with no socket).

WHAT IS OBSERVED, on the device and not on a model of it:

  (a) the station is bound and the MAC is logged — the kernel's own bind
      line from the PCI attach path (`kernel/src/net_bind.rs::bind_station`,
      called after `attach_e1000` succeeds), with the six MAC octets the
      driver read from the EEPROM, plus the native backend-attached line;
  (b) netd survives the boot with a NIC present and heartbeats its service —
      it comes online, its socket-4242 bind (syscall 21, now over the
      kernel-core SocketTable) is not rejected, and PID 1's service bootstrap
      completes;
  (c) LIVE RX — the load-bearing verdict: a host-originated UDP datagram
      reaches the guest's socket 4242 and netd drains it, observable as
      netd's honest drain line ("[netd] drained N bytes on service socket
      4242; the receive path carries no source attribution."). The delivery
      path is the whole bound stack: SLIRP hostfwd -> E1000 RX ring -> the
      native poll's drain (the sole device drainer) -> the core-owned-frame
      tap (app UDP outside the resolver band) -> the binding's handoff ring
      -> `UdpDatapath::poll_network_interface` (L2 filter, IPv4 accept rules,
      UDP checksum gate) -> `SocketTable::deliver_udp` -> netd's
      `net_recvfrom`. Note the mechanism's honest detail: for SLIRP to
      unicast the datagram to the guest it must first learn the guest's MAC,
      so the guest's own ARP reply is part of the delivery mechanism — the
      drain line therefore also evidences that outbound frames leave the
      device.
  (d) the negative control: a datagram to the CLOSED guest port produces no
      drain line and no panic — the core datapath's unbound-port drop is
      silent by design (the x86 semantics the core preserves verbatim), so
      the verdict is precisely "no drain, no panic", not a claimed counter.
  (e) no kernel panic: the full serial capture carries no panic marker.

WHAT THIS JOURNEY DOES NOT PROVE, and does not pretend to:

  * An outbound journey from an application. No app on this platform sends:
    netd never transmits, and the send path (22/95) is exercised here only
    insofar as the guest's own ARP replies must leave the station for inbound
    delivery to complete. The send path's frame-level semantics are proven
    by the core's equivalence tests and the binding's host tests, and are
    QEMU-exercised only via those ARP replies. This is stated, not papered
    over.
  * That the negative datagram was delivered by SLIRP and then dropped —
    the drop is silent by design, so the journey can only prove the
    negative's CONSEQUENCES (no drain, no panic), not its delivery.
  * TCP, DNS, TLS: these stay NATIVE on x86 (94/97-100 and the resolver path
    are untouched by this increment and keep their own journeys —
    tests/qemu/network/test_qemu_net_https_journey.py,
    tests/qemu/test_tls_trust_runtime.py). This journey claims nothing about
    them beyond their regressions staying green.

The shared data disk is used read-only (snapshot=on), exactly as
tests/verify_x86_boot.py does; nothing the journey writes is durable.
"""

import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

# Boot facts the journey stands on: the kernel is up, the E1000 attached and
# the kernel-core station claimed, netd came online, and PID 1's service
# bootstrap completed.
REQUIRED_BOOT_SIGNALS = [
    "INTER OS CORE -- Open-Source Rust Mobile Microkernel (x86_64)",
    "[NET] Intel E1000 network backend attached",
    "[netd] userspace network manager online.",
    "[PID1] All system services running after bootstrap.",
]

# Verdict (a): the station-bind line, with the MAC octets the driver read from
# the EEPROM. The line is emitted only after attach_e1000 succeeded, so its
# presence — with six MAC octets — is the attach+MAC-read proof; the native
# backend-attached line (above) is the driver-side evidence. NOTE: no trailing
# character is required after the MAC — the kernel's line continues with
# "; the UDP family ...", and a trailing-space requirement (the aarch64
# sibling's line happens to have one) would silently miss it.
STATION_BOUND_RE = re.compile(
    r"\[NET\] kernel-core datapath: E1000 station bound, "
    r"MAC ([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"
)

# Verdict (c): netd's honest drain line. The count must be >= 1; the rest of
# the line is netd's measurement-only wording (pinned by
# tests/test_network_service_contract.py).
DRAINED_RE = re.compile(r"\[netd\] drained ([0-9]+) bytes on service socket 4242")

# netd's bind refusal — must NOT appear (it would mean socket 4242 failed).
NETD_REJECTED = "[netd] socket creation rejected."

# Verdict (e): the kernel's own panic marker (kernel/src/main.rs).
PANIC_MARKERS = [
    "INTEROS CORE KERNEL PANIC",
]

NETD_ONLINE = "[netd] userspace network manager online."
PID1_SERVICES = "[PID1] All system services running after bootstrap."

BOOT_TIMEOUT_SEC = 240.0
# The negative control's quiet window: SLIRP needs an ARP exchange with the
# guest before it can frame anything for it, so the window must outlast one
# full SLIRP-ARP round trip plus netd's poll cadence.
NEGATIVE_QUIET_SEC = 3.0
# The positive leg's budget: datagrams are re-sent every 300 ms (SLIRP may
# drop the first ones while it ARPs for the guest), until netd's drain line
# appears or the budget expires.
POSITIVE_BUDGET_SEC = 45.0
POSITIVE_SEND_INTERVAL_SEC = 0.3

POSITIVE_PAYLOAD = b"INTEROS-1F-RX-PROOF"
NEGATIVE_PAYLOAD = b"INTEROS-1F-CLOSED-PORT-CONTROL"


def find_qemu_x86_64():
    candidates = [
        os.environ.get("QEMU_X86_64"),
        shutil.which("qemu-system-x86_64"),
        shutil.which("qemu-system-x86_64.exe"),
        r"C:\Program Files\qemu\qemu-system-x86_64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-x86_64.exe"),
        "/usr/bin/qemu-system-x86_64",
        "/usr/local/bin/qemu-system-x86_64",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return None


def pick_free_udp_port() -> int:
    """A host UDP port for a hostfwd rule. QEMU owns the port once the guest
    starts; binding a UDP socket here only picks an unused number."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def send_host_udp(host_port: int, payload: bytes) -> None:
    """One host-originated datagram toward QEMU's SLIRP hostfwd listener.
    SLIRP receives it on the host loopback and frames it for the guest."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0)
        s.sendto(payload, ("127.0.0.1", host_port))


def drain_queue(reader_queue: queue.Queue, captured: list) -> None:
    while True:
        try:
            captured.append(reader_queue.get_nowait().rstrip())
        except queue.Empty:
            return


def wait_for_signals(
    captured: list,
    reader_queue: queue.Queue,
    proc: subprocess.Popen,
    signals,
    timeout_sec: float,
    start: float,
):
    """Block until every signal is in the capture (or the deadline/guest exit
    hits). Returns True when all signals were observed."""
    deadline = start + timeout_sec
    while time.time() < deadline:
        if all(sig in "\n".join(captured) for sig in signals):
            return True
        try:
            captured.append(reader_queue.get(timeout=0.2).rstrip())
        except queue.Empty:
            if proc.poll() is not None and reader_queue.empty():
                return False
    return all(sig in "\n".join(captured) for sig in signals)


def wait_for_line(
    captured: list,
    reader_queue: queue.Queue,
    proc: subprocess.Popen,
    predicate,
    deadline: float,
):
    """Block until `predicate(line)` matches some captured line, or the
    deadline/guest exit hits. Returns the matching line or None."""
    while True:
        for line in captured:
            if predicate(line):
                return line
        if time.time() >= deadline:
            return None
        try:
            captured.append(reader_queue.get(timeout=0.2).rstrip())
        except queue.Empty:
            if proc.poll() is not None and reader_queue.empty():
                return None


def main() -> int:
    print("[*] InterOS Core x86_64 E1000 kernel-core UDP datapath verification (G-1 increment 1f)...")
    qemu_bin = find_qemu_x86_64()
    if not qemu_bin:
        print("[ERROR] qemu-system-x86_64 executable not found.", file=sys.stderr)
        return 1

    image_path = WORKSPACE_ROOT / "target" / "inter-os-bios.img"
    if not image_path.exists():
        print("[*] Image not found, building via interos.py build demo...")
        res = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "demo"],
            cwd=WORKSPACE_ROOT,
        )
        if res.returncode != 0 or not image_path.exists():
            print("[ERROR] Failed to build the x86_64 boot image.", file=sys.stderr)
            return 1

    data_disk = os.environ.get(
        "DATA_DISK_PATH", str(WORKSPACE_ROOT / "target" / "inter-os-data-master.img")
    )
    if not os.path.exists(data_disk):
        os.makedirs(os.path.dirname(data_disk), exist_ok=True)
        with open(data_disk, "wb") as f:
            f.truncate(512 * 1024 * 1024)

    pos_port = pick_free_udp_port()
    neg_port = pick_free_udp_port()
    cmd = [
        qemu_bin,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={image_path},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        # The SAME topology every x86 network journey uses: the E1000 over
        # PCI with SLIRP user networking. Nothing here is new hardware — the
        # increment rewires the kernel's UDP syscalls onto this device through
        # the kernel-core datapath, it does not change the platform.
        "-netdev", f"user,id=net0,hostfwd=udp:127.0.0.1:{pos_port}-:4242,hostfwd=udp:127.0.0.1:{neg_port}-:4243",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-m", "1024M",
        "-display", "none",
        "-serial", "stdio",
        "-no-reboot",
    ]

    print(f"[*] Launching QEMU (E1000 + SLIRP hostfwd udp {pos_port}->4242, udp {neg_port}->4243): {' '.join(cmd)}")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
    )

    reader_queue: queue.Queue[str] = queue.Queue()

    def enqueue_output(out, q):
        for line in iter(out.readline, ""):
            q.put(line)
        out.close()

    t = threading.Thread(target=enqueue_output, args=(proc.stdout, reader_queue), daemon=True)
    t.start()

    captured: list[str] = []
    start_time = time.time()
    verdicts = []

    def fail(reason: str) -> int:
        print(f"\n=== x86_64 E1000 kernel-core datapath verification FAILED ===", file=sys.stderr)
        print(f"[ERROR] {reason}", file=sys.stderr)
        for v in verdicts:
            print(f"  {v}", file=sys.stderr)
        print("\nCaptured output (last 30 lines):", file=sys.stderr)
        for line in captured[-30:]:
            print(f"  {line}", file=sys.stderr)
        return 1

    try:
        # --- Boot: E1000 attach, station bind, netd online, PID1 services. --
        boot_ok = wait_for_signals(
            captured, reader_queue, proc, REQUIRED_BOOT_SIGNALS, BOOT_TIMEOUT_SEC, start_time
        )
        if not boot_ok:
            combined = "\n".join(captured)
            missing = [sig for sig in REQUIRED_BOOT_SIGNALS if sig not in combined]
            return fail(f"boot signals missing: {missing}")

        # Verdict (a): the station bound and the MAC logged — the kernel's
        # bind line from the PCI attach path, emitted only after a successful
        # attach, alongside the native backend-attached line.
        station_line = next((l for l in captured if STATION_BOUND_RE.search(l)), None)
        if station_line is None:
            return fail("no kernel-core station-bind line with a MAC in the capture")
        verdicts.append(f"[VERDICT a] Station bind + MAC logged: {station_line.strip()}")
        print(f"[*] {station_line.strip()}")

        # Verdict (b): netd survived the boot with a NIC present and
        # heartbeats its service — online, bind not rejected, PID1 bootstrap
        # complete. (The drain verdict below is the strongest aliveness
        # proof: it can only be emitted by a netd that is still looping.)
        combined = "\n".join(captured)
        if NETD_REJECTED in combined:
            return fail("netd's socket-4242 bind was rejected with a NIC present")
        if NETD_ONLINE not in combined or PID1_SERVICES not in combined:
            return fail("netd online / PID1 service bootstrap lines missing")
        verdicts.append(
            "[VERDICT b] netd alive/heartbeat: online, socket 4242 bound "
            "(syscall 21 over the kernel-core SocketTable), PID1 bootstrap complete."
        )
        print("[*] netd online; socket 4242 bound; PID1 services running.")

        # Verdict (d) FIRST — the negative control, before any positive
        # traffic: a datagram to the CLOSED guest port (4243, no socket) must
        # produce no drain line and no panic. The drop is silent by design
        # (the core preserves the x86 unbound-port semantics verbatim), so the
        # verdict is precisely these consequences — this leg does NOT claim
        # SLIRP delivered the negative datagram; it proves that whatever the
        # platform did with it, nothing was fabricated and nothing crashed.
        send_host_udp(neg_port, NEGATIVE_PAYLOAD)
        quiet_deadline = time.time() + NEGATIVE_QUIET_SEC
        while time.time() < quiet_deadline:
            try:
                captured.append(reader_queue.get(timeout=0.2).rstrip())
            except queue.Empty:
                pass
        drain_queue(reader_queue, captured)
        if proc.poll() is not None:
            return fail(f"QEMU exited (rc={proc.returncode}) during the negative control")
        combined = "\n".join(captured)
        early_drains = DRAINED_RE.findall(combined)
        if early_drains:
            return fail(
                f"a drain was reported before any positive datagram was sent "
                f"(counts {early_drains}) — the closed-port control is not clean"
            )
        for marker in PANIC_MARKERS:
            if marker in combined:
                return fail(f"panic marker '{marker}' during the negative control")
        verdicts.append(
            f"[VERDICT d] negative control (closed port): a host datagram to the "
            f"CLOSED guest port 4243 produced no drain line and no panic "
            f"({NEGATIVE_QUIET_SEC:.0f}s quiet window; the unbound-port drop is "
            f"silent by design, so only these consequences are claimed)."
        )
        print("[*] Negative control clean: closed-port datagram, no drain, no panic.")

        # Verdict (c): the live RX leg. Re-send the positive datagram until
        # netd's drain line appears: SLIRP may drop the first ones while it
        # ARPs for the guest, and netd polls on its own cadence. Every send
        # is a real host-originated datagram; the drain line is the observable.
        positive_deadline = time.time() + POSITIVE_BUDGET_SEC
        drain_line = None
        last_send = 0.0
        while time.time() < positive_deadline and drain_line is None:
            if time.time() - last_send >= POSITIVE_SEND_INTERVAL_SEC:
                send_host_udp(pos_port, POSITIVE_PAYLOAD)
                last_send = time.time()
            drain_line = wait_for_line(
                captured, reader_queue, proc,
                lambda line: DRAINED_RE.search(line) is not None,
                min(time.time() + 1.0, positive_deadline),
            )
            if proc.poll() is not None and drain_line is None:
                return fail(f"QEMU exited (rc={proc.returncode}) before the drain line appeared")

        if drain_line is None:
            return fail(
                f"netd never reported a drain within {POSITIVE_BUDGET_SEC:.0f}s of "
                f"host-originated UDP to guest socket 4242 — the live RX leg is not proven"
            )
        drained_n = int(DRAINED_RE.search(drain_line).group(1))
        if drained_n < 1:
            return fail(f"drain line reports {drained_n} bytes — not a delivery")
        verdicts.append(
            f"[VERDICT c] LIVE RX (positive hostfwd): host-originated UDP "
            f"({len(POSITIVE_PAYLOAD)}-byte datagram via SLIRP hostfwd udp:{pos_port}->4242) "
            f"reached guest socket 4242 through the kernel-core datapath and netd drained it: "
            f"{drain_line.strip()}"
        )
        print(f"[*] {drain_line.strip()}")

        # Verdict (e): no kernel panic anywhere in the capture.
        combined = "\n".join(captured)
        for marker in PANIC_MARKERS:
            if marker in combined:
                return fail(f"panic marker '{marker}' in the full capture")
        if proc.poll() is not None:
            return fail(f"QEMU exited unexpectedly (rc={proc.returncode}) after the journey")
        verdicts.append(
            "[VERDICT e] no panic: no panic marker in the full serial capture; "
            "the guest was still running at teardown."
        )
        print("[*] No kernel panic in the full capture.")

        print("\n".join(verdicts))
        print(
            "\n[NOTE] WHAT THIS PROVES: inbound UDP delivery end-to-end on x86_64 "
            "(E1000 RX -> native poll drain -> core-owned-frame tap -> kernel-core "
            "UdpDatapath -> SocketTable -> netd), with the guest's own ARP replies "
            "exercising the transmit side as the delivery mechanism. WHAT IT DOES "
            "NOT PROVE: an outbound journey from an application — no app sends on "
            "this platform, and the send path (22/95) is host-proven by the core's "
            "equivalence tests and the binding's host tests, QEMU-exercised only "
            "via those ARP replies. TCP/DNS/TLS stay native on x86 and keep their "
            "own journeys; the arch ports are bound to the same core surface since "
            "increments 1d (e4659c4c) / 1e (728cf5e8), proven by "
            "tests/verify_aarch64_virtio_net.py / tests/verify_riscv_virtio_net.py."
        )
        print("\n[SUCCESS] x86_64 E1000 kernel-core UDP datapath verification PASSED.")
        return 0
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())