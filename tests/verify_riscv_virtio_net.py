#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — RISC-V 64 virtio-net UDP datapath QEMU acceptance (G-1 increment 1e)

WHAT THIS IS FOR: the acceptance gate for binding the extracted network stack
live on RISC-V — the scanned virtio-net station (kernel-core `VirtioNetDevice`
over the virtio-mmio transport, discovered the way `crate::storage` discovers
the journal's block device: FDT `virtio,mmio` nodes first, the documented
fixed 8-slot window otherwise), the kernel-core `UdpDatapath`, and the live
syscalls 22 (`NetSendTo`) / 93 (`NetworkPoll`) / 95 (`NetSendSocket`) — with a
real inbound UDP journey as the proof. This is the RISC-V mirror of
tests/verify_aarch64_virtio_net.py (increment 1d); that file's honesty rules
apply verbatim here.

THE JOURNEY, on a real guest with a real (emulated) NIC:

  * QEMU `-M virt -cpu rv64 -bios default` with `-kernel` the RISC-V ELF (the
    verify_riscv_boot.py harness conventions) and
    `-device virtio-net-device,netdev=net0` — the MODERN (non-transitional)
    mmio device: virtio device id 1, transport version 2, which is exactly
    what the 1c driver accepts (it is modern-only) — plus QEMU user-mode
    (SLIRP) networking, which presents the guest as 10.0.2.15 with gateway
    10.0.2.2 (the addresses the riscv binding configures explicitly).
    QEMU 11.1's virtio-mmio transports default to `force-legacy=true` (the
    version register reads 1 and VIRTIO_F_VERSION_1 is not offered), so the
    journey passes `-global virtio-mmio.force-legacy=off` to bring the
    transports into modern mode — MEASURED on this host's
    qemu-system-riscv64 11.1.0 (v11.1.0-12130-ge470268ff4): without the flag
    the kernel's scan reports the net transport at version 1 and refuses it
    by version (the modern-only gate is correct, not broken); with the flag
    the device reports version 2 and binds. The DTB the firmware generates
    describes BOTH virtio devices (the data disk's block transport and the
    NIC), so the scan walks FDT slots: the block slot is identified as device
    id 0 and skipped without being touched; the net slot answers id 1.
  * Two hostfwd rules: a positive one (host UDP -> guest port 4242, netd's
    service socket) and a negative one (host UDP -> guest port 4243, a port
    with no socket).

WHAT IS OBSERVED, on the device and not on a model of it:

  (a) the NIC probes and the MAC is read — the kernel's own bind line, with
      the six MAC octets the device's config space reported;
  (b) netd survives the boot with a NIC present and heartbeats its service —
      it comes online, its socket-4242 bind is not rejected, and PID 1's
      service bootstrap completes;
  (c) LIVE RX — the load-bearing verdict: a host-originated UDP datagram
      reaches the guest's socket 4242 and netd drains it, observable as
      netd's honest drain line ("[netd] drained N bytes on service socket
      4242; the receive path carries no source attribution."). The delivery
      path is the whole bound stack: SLIRP hostfwd -> the emulated NIC's rx
      ring -> `VirtioNetDevice::receive` -> the datapath's L2 filter, IPv4
      accept rules and UDP checksum gate -> `SocketTable::deliver_udp` ->
      netd's `net_recvfrom`. Note the mechanism's honest detail: for SLIRP
      to unicast the datagram to the guest it must first learn the guest's
      MAC, so the guest's own ARP reply (transmitted THROUGH the virtio-net
      station) is part of the delivery mechanism — the drain line therefore
      also evidences that outbound frames leave the device.
  (d) the negative control: a datagram to the CLOSED guest port produces no
      drain line and no panic — the datapath's unbound-port drop is silent by
      design (the x86 semantics the core preserves verbatim), so the verdict
      is precisely "no drain, no panic", not a claimed counter.
  (e) no kernel panic: the full serial capture carries no kernel-panic line
      and no S-mode trap line (the kernel's own panic/exception markers).

WHAT THIS JOURNEY DOES NOT PROVE, and does not pretend to:

  * An outbound journey from an application. No app on this platform sends:
    netd never transmits, and the send path (22/95) is exercised here only
    insofar as the guest's ARP replies must leave the station for inbound
    delivery to complete. The send path's frame-level semantics are proven
    by the core's equivalence tests (host-side) and are QEMU-exercised only
    via those ARP replies. This is stated, not papered over.
  * That the negative datagram was delivered by SLIRP and then dropped —
    the drop is silent by design, so the journey can only prove the
    negative's CONSEQUENCES (no drain, no panic), not its delivery.
  * TCP, DNS, DHCP, IPv6: none is bound on this architecture (the TCP/DNS
    syscalls remain named -ENOSYS refusals, pinned by
    tests/test_arch_network_parity_contract.py).

The shared data disk is used read-only (snapshot=on), exactly as
tests/verify_riscv_boot.py does; nothing the journey writes is durable.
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

# Boot facts the journey stands on: the kernel is up, the journal's virtio-blk
# bound (the storage path is unaffected by the added NIC), the net station is
# bound with its MAC read, netd came online, and PID 1's service bootstrap
# completed.
REQUIRED_BOOT_SIGNALS = [
    "Inter OS",
    "RISC-V 64 Sovereign Microkernel",
    "[STORAGE] virtio-blk bound at MMIO",
    "[NET] virtio-net station bound",
    "[netd] userspace network manager online.",
    "[PID1] All system services running after bootstrap.",
]

# Verdict (a): the station-bind line, with the MAC octets the device's config
# space reported. The line is emitted only after probe AND activate succeeded,
# so its presence — with six MAC octets — is the probe+MAC-read proof.
STATION_BOUND_RE = re.compile(
    r"\[NET\] virtio-net station bound @ 0x[0-9a-fA-F]+: "
    r"MAC ([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2} "
)

# Verdict (c): netd's honest drain line. The count must be >= 1; the rest of
# the line is netd's measurement-only wording (pinned by
# tests/test_network_service_contract.py).
DRAINED_RE = re.compile(r"\[netd\] drained ([0-9]+) bytes on service socket 4242")

# netd's bind refusal — must NOT appear (it would mean socket 4242 failed).
NETD_REJECTED = "[netd] socket creation rejected."

# Verdict (e): the kernel's own panic markers (the panic handler's line) plus
# the S-mode synchronous-trap lines — an S-mode fault panics the kernel, so
# these markers are a strict superset of "[KERNEL PANIC]". U-mode task faults
# park the task instead of panicking the kernel and are deliberately NOT
# markers here: this verdict claims the KERNEL did not panic.
PANIC_MARKERS = [
    "[KERNEL PANIC]",
    "Kernel panic",
    "[TRAP:PAGE_FAULT] mode=S",
    "[TRAP:ILLEGAL_INSN] mode=S",
    "[TRAP:EXCEPTION] mode=S",
]

NETD_ONLINE = "[netd] userspace network manager online."
PID1_SERVICES = "[PID1] All system services running after bootstrap."

BOOT_TIMEOUT_SEC = 30.0
# The negative control's quiet window: SLIRP needs an ARP exchange with the
# guest before it can frame anything for it, so the window must outlast one
# full SLIRP-ARP round trip plus netd's poll cadence.
NEGATIVE_QUIET_SEC = 3.0
# The positive leg's budget: datagrams are re-sent every 300 ms (SLIRP may
# drop the first ones while it ARPs for the guest), until netd's drain line
# appears or the budget expires.
POSITIVE_BUDGET_SEC = 30.0
POSITIVE_SEND_INTERVAL_SEC = 0.3

POSITIVE_PAYLOAD = b"INTEROS-1E-RX-PROOF"
NEGATIVE_PAYLOAD = b"INTEROS-1E-CLOSED-PORT-CONTROL"


def find_qemu_riscv64():
    candidates = [
        os.environ.get("QEMU_RISCV64"),
        shutil.which("qemu-system-riscv64"),
        shutil.which("qemu-system-riscv64.exe"),
        r"C:\Program Files\qemu\qemu-system-riscv64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-riscv64.exe"),
        "/usr/bin/qemu-system-riscv64",
        "/usr/local/bin/qemu-system-riscv64",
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
    print("[*] InterOS Core RISC-V 64 virtio-net UDP datapath verification (G-1 increment 1e)...")
    qemu_bin = find_qemu_riscv64()
    if not qemu_bin:
        print("[ERROR] qemu-system-riscv64 executable not found.", file=sys.stderr)
        return 1

    # The RISC-V kernel ELF, in the two locations the verify_riscv_boot.py
    # harness checks (workspace target first, then the kernel's own target).
    kernel_path = WORKSPACE_ROOT / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"
    if not kernel_path.exists():
        kernel_path = WORKSPACE_ROOT / "kernel-riscv64" / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"

    if not kernel_path.exists():
        print("[*] Kernel binary not found, building via interos.py build --target riscv64...")
        res = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "--target", "riscv64"],
            cwd=WORKSPACE_ROOT,
        )
        if res.returncode != 0:
            print("[ERROR] Failed to build RISC-V 64 kernel.", file=sys.stderr)
            return 1
        if not kernel_path.exists():
            kernel_path = WORKSPACE_ROOT / "kernel-riscv64" / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"
        if not kernel_path.exists():
            print("[ERROR] Kernel binary still missing after build.", file=sys.stderr)
            return 1

    data_disk = os.environ.get("DATA_DISK_PATH", str(WORKSPACE_ROOT / "target" / "inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        os.makedirs(os.path.dirname(data_disk), exist_ok=True)
        with open(data_disk, "wb") as f:
            f.truncate(64 * 1024 * 1024)

    pos_port = pick_free_udp_port()
    neg_port = pick_free_udp_port()
    cmd = [
        qemu_bin,
        "-M", "virt",
        "-cpu", "rv64",
        "-m", "1024M",
        "-bios", "default",
        # WHY this global: QEMU 11.1's virtio-mmio transports default to
        # force-legacy=true — the version register then reads 1 and the
        # device does not even offer VIRTIO_F_VERSION_1. MEASURED on this
        # host's qemu-system-riscv64 11.1.0 (v11.1.0-12130-ge470268ff4),
        # the same QEMU whose aarch64 binary carried the same default in
        # increment 1d: without the flag the kernel's net scan reports the
        # transport at version 1 and refuses it by version (the modern-only
        # gate in kernel-core's 1c driver is correct BY DESIGN — the legacy
        # queue protocol has no 64-bit queue addresses), and the guest boots
        # NIC-less; with the flag the device reports version 2 and binds.
        # The shared blk driver accepts both versions, so this global does
        # not change what the journal binds; the no-NIC journey
        # (verify_riscv_boot.py) runs without it and keeps QEMU's default.
        "-global", "virtio-mmio.force-legacy=off",
        "-kernel", str(kernel_path),
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "virtio-blk-device,drive=datad",
        # The modern (non-transitional) mmio NIC: virtio device id 1,
        # transport version 2 (with the global above) — what the 1c driver
        # accepts (modern-only).
        "-netdev", f"user,id=net0,hostfwd=udp:127.0.0.1:{pos_port}-:4242,hostfwd=udp:127.0.0.1:{neg_port}-:4243",
        "-device", "virtio-net-device,netdev=net0",
        "-display", "none",
        "-serial", "stdio",
    ]

    print(f"[*] Launching QEMU (virtio-net + SLIRP hostfwd udp {pos_port}->4242, udp {neg_port}->4243): {' '.join(cmd)}")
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
        print(f"\n=== RISC-V 64 virtio-net verification FAILED ===", file=sys.stderr)
        print(f"[ERROR] {reason}", file=sys.stderr)
        for v in verdicts:
            print(f"  {v}", file=sys.stderr)
        print("\nCaptured output (last 30 lines):", file=sys.stderr)
        for line in captured[-30:]:
            print(f"  {line}", file=sys.stderr)
        return 1

    try:
        # --- Boot: NIC probe, netd online, PID1 services. -------------------
        boot_ok = wait_for_signals(
            captured, reader_queue, proc, REQUIRED_BOOT_SIGNALS, BOOT_TIMEOUT_SEC, start_time
        )
        if not boot_ok:
            combined = "\n".join(captured)
            missing = [sig for sig in REQUIRED_BOOT_SIGNALS if sig not in combined]
            return fail(f"boot signals missing: {missing}")

        # Verdict (a): the NIC probed and the MAC read — the kernel's bind
        # line, emitted only after probe+activate succeeded.
        station_line = next((l for l in captured if STATION_BOUND_RE.search(l)), None)
        if station_line is None:
            return fail("no virtio-net station-bind line with a MAC in the capture")
        verdicts.append(f"[VERDICT a] NIC probed and MAC read: {station_line.strip()}")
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
            "[VERDICT b] netd survived the boot with a NIC present and heartbeats "
            "its service: online, socket 4242 bound, PID1 bootstrap complete."
        )
        print("[*] netd online; socket 4242 bound; PID1 services running.")

        # Verdict (d) FIRST — the negative control, before any positive
        # traffic: a datagram to the CLOSED guest port (4243, no socket) must
        # produce no drain line and no panic. The drop is silent by design
        # (the x86 unbound-port semantics the core preserves), so the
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
                return fail(f"panic/exception marker '{marker}' during the negative control")
        verdicts.append(
            f"[VERDICT d] negative control: a host datagram to the CLOSED guest "
            f"port 4243 produced no drain line and no panic "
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
            f"[VERDICT c] LIVE RX: host-originated UDP ({len(POSITIVE_PAYLOAD)}-byte "
            f"datagram via SLIRP hostfwd udp:{pos_port}->4242) reached guest socket "
            f"4242 and netd drained it: {drain_line.strip()}"
        )
        print(f"[*] {drain_line.strip()}")

        # Verdict (e): no kernel panic anywhere in the capture.
        combined = "\n".join(captured)
        for marker in PANIC_MARKERS:
            if marker in combined:
                return fail(f"panic/exception marker '{marker}' in the full capture")
        if proc.poll() is not None:
            return fail(f"QEMU exited unexpectedly (rc={proc.returncode}) after the journey")
        verdicts.append(
            "[VERDICT e] no kernel panic: no panic/exception marker in the full "
            "serial capture; the guest was still running at teardown."
        )
        print("[*] No kernel panic in the full capture.")

        print("\n".join(verdicts))
        print(
            "\n[NOTE] WHAT THIS PROVES: inbound UDP delivery end-to-end on RISC-V 64 "
            "(virtio-net RX -> datapath -> socket table -> netd), with the guest's "
            "own ARP replies exercising the transmit side as the delivery "
            "mechanism. WHAT IT DOES NOT PROVE: an outbound journey from an "
            "application — no app sends on this platform, and the send path "
            "(22/95) is host-proven by the core's equivalence tests and "
            "QEMU-exercised only via those ARP replies. TCP/DNS remain named "
            "refusals; x86 runs its own stack."
        )
        print("\n[SUCCESS] RISC-V 64 virtio-net UDP datapath verification PASSED.")
        return 0
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())