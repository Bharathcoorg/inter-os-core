#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — AArch64 Graphical & Interactive QEMU Acceptance

Boots AArch64 in QEMU `-M virt` with real VirtIO-GPU PCI (`virtio-gpu-pci`)
and VirtIO-Input PCI (`virtio-keyboard-pci`, `virtio-tablet-pci`) attached,
verifies VirtIO-GPU 2D scanout initialization + VirtIO-Input eventq binding,
captures a live QEMU `screendump` to confirm non-blank scanout output, and
injects pointer + keyboard events over the QEMU monitor without guest faults.
"""

import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SIGNALS = [
    "Inter OS",
    "AArch64 Sovereign Smartphone Microkernel",
    "[OK] Display: VirtIO-GPU 2D scanout active",
    "[OK] Input: VirtIO-Input PCI bound on eventq slot 0.",
    "[OK] Input: VirtIO-Input PCI bound on eventq slot 1.",
    "[PID1] All system services running after bootstrap.",
    "[PID1] Service registry observed; userspace lifecycle loop active.",
]


def find_qemu_aarch64():
    candidates = [
        os.environ.get("QEMU_AARCH64"),
        shutil.which("qemu-system-aarch64"),
        shutil.which("qemu-system-aarch64.exe"),
        r"C:\Program Files\qemu\qemu-system-aarch64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-aarch64.exe"),
        "/usr/bin/qemu-system-aarch64",
        "/usr/local/bin/qemu-system-aarch64",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return None


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def send_monitor_cmd(sock: socket.socket, cmd: str, wait_s: float = 0.25) -> str:
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(wait_s)
    sock.settimeout(0.3)
    chunks = []
    while True:
        try:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data.decode("utf-8", errors="replace"))
        except socket.timeout:
            break
    return "".join(chunks)


def inspect_ppm(path: Path) -> tuple[int, int, int, int]:
    """Returns (width, height, non_zero_pixels, distinct_sampled_colors)."""
    raw = path.read_bytes()
    if not raw.startswith(b"P6"):
        raise AssertionError(f"Expected P6 PPM header, got {raw[:16]!r}")
    idx = 2
    tokens = []
    while len(tokens) < 3 and idx < len(raw):
        while idx < len(raw) and raw[idx] in b" \t\r\n":
            idx += 1
        if idx < len(raw) and raw[idx] == ord("#"):
            while idx < len(raw) and raw[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < len(raw) and raw[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(raw[start:idx].decode("ascii"))
    if len(tokens) != 3:
        raise AssertionError(f"Incomplete PPM header: {tokens}")
    width, height, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    if maxval != 255:
        raise AssertionError(f"Unexpected PPM maxval {maxval}")
    # Skip single whitespace byte after maxval.
    idx += 1
    pixels = raw[idx:]
    expected = width * height * 3
    if len(pixels) < expected:
        raise AssertionError(f"Truncated PPM payload: {len(pixels)} < {expected}")
    non_zero = 0
    colors = set()
    step = max(1, (width * height) // 4096)
    for p in range(0, width * height, step):
        off = p * 3
        rgb = (pixels[off], pixels[off + 1], pixels[off + 2])
        if rgb != (0, 0, 0):
            non_zero += 1
        colors.add(rgb)
    return width, height, non_zero, len(colors)


def main() -> int:
    print("[*] InterOS Core AArch64 Graphical & Interactive Verification...")
    qemu_bin = find_qemu_aarch64()
    if not qemu_bin:
        print("[ERROR] qemu-system-aarch64 executable not found.", file=sys.stderr)
        return 1

    image_path = WORKSPACE_ROOT / "target" / "kernel-aarch64.img"
    if not image_path.exists():
        print("[*] Image not found, building via interos.py build --target aarch64...")
        res = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "--target", "aarch64"],
            cwd=WORKSPACE_ROOT,
        )
        if res.returncode != 0 or not image_path.exists():
            print("[ERROR] Failed to build AArch64 image.", file=sys.stderr)
            return 1

    data_disk = os.environ.get("DATA_DISK_PATH", str(WORKSPACE_ROOT / "target" / "inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        os.makedirs(os.path.dirname(data_disk), exist_ok=True)
        with open(data_disk, "wb") as f:
            f.truncate(64 * 1024 * 1024)

    mon_port = pick_free_port()
    cmd = [
        qemu_bin,
        "-M", "virt",
        "-cpu", "cortex-a53",
        "-m", "1024M",
        "-kernel", str(image_path),
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "virtio-blk-device,drive=datad",
        "-device", "virtio-gpu-pci",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-tablet-pci",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", "stdio",
    ]

    print(f"[*] Launching QEMU (VirtIO-GPU + VirtIO-Input): {' '.join(cmd)}")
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

    captured_lines: list[str] = []
    start_time = time.time()
    timeout_sec = 30
    boot_ok = False

    with tempfile.TemporaryDirectory(prefix="interos_aarch64_gfx_") as tmpdir:
        tmp_path = Path(tmpdir)
        ppm1 = tmp_path / "aarch64_boot.ppm"
        ppm2 = tmp_path / "aarch64_after_input.ppm"

        try:
            while time.time() - start_time < timeout_sec:
                try:
                    line = reader_queue.get(timeout=0.2)
                    captured_lines.append(line.rstrip())
                    combined = "\n".join(captured_lines)
                    if all(sig in combined for sig in REQUIRED_SIGNALS):
                        boot_ok = True
                        break
                except queue.Empty:
                    if proc.poll() is not None:
                        break

            if not boot_ok:
                full_output = "\n".join(captured_lines)
                missing = [sig for sig in REQUIRED_SIGNALS if sig not in full_output]
                print("\n=== AArch64 Graphical Verification FAILED ===", file=sys.stderr)
                print(f"Missing {len(missing)} required signals:", file=sys.stderr)
                for m in missing:
                    print(f"  [-] {m}", file=sys.stderr)
                for l in captured_lines[-25:]:
                    print(f"  {l}", file=sys.stderr)
                return 1

            print("[*] VirtIO-GPU + VirtIO-Input + PID1 signals observed; connecting QEMU monitor...")
            mon_sock = socket.create_connection(("127.0.0.1", mon_port), timeout=5.0)
            try:
                time.sleep(0.3)
                send_monitor_cmd(mon_sock, f"screendump {ppm1.as_posix()}", wait_s=0.6)
                if not ppm1.exists():
                    print("[ERROR] QEMU monitor screendump did not produce output file.", file=sys.stderr)
                    return 1
                w1, h1, nz1, colors1 = inspect_ppm(ppm1)
                print(f"[*] Screendump 1: {w1}x{h1}, non_zero_samples={nz1}, distinct_colors={colors1}")
                if w1 < 720 or h1 < 1440 or nz1 == 0 or colors1 < 2:
                    print("[ERROR] VirtIO-GPU scanout appears blank or undersized.", file=sys.stderr)
                    return 1

                # Inject real tablet pointer tap + keyboard input through VirtIO-Input PCI.
                send_monitor_cmd(mon_sock, "mouse_move 16384 16384", wait_s=0.15)
                send_monitor_cmd(mon_sock, "mouse_button 1", wait_s=0.15)
                send_monitor_cmd(mon_sock, "mouse_button 0", wait_s=0.15)
                send_monitor_cmd(mon_sock, "sendkey a", wait_s=0.25)

                # Drain any newly emitted serial lines and check guest is still healthy.
                while True:
                    try:
                        captured_lines.append(reader_queue.get_nowait().rstrip())
                    except queue.Empty:
                        break
                if proc.poll() is not None:
                    print(f"[ERROR] QEMU exited unexpectedly after input injection (rc={proc.returncode}).", file=sys.stderr)
                    return 1

                send_monitor_cmd(mon_sock, f"screendump {ppm2.as_posix()}", wait_s=0.6)
                if not ppm2.exists():
                    print("[ERROR] Post-input screendump missing.", file=sys.stderr)
                    return 1
                w2, h2, nz2, colors2 = inspect_ppm(ppm2)
                print(f"[*] Screendump 2: {w2}x{h2}, non_zero_samples={nz2}, distinct_colors={colors2}")
                if w2 != w1 or h2 != h1 or nz2 == 0:
                    print("[ERROR] Post-input VirtIO-GPU scanout invalid.", file=sys.stderr)
                    return 1

                try:
                    send_monitor_cmd(mon_sock, "quit", wait_s=0.2)
                except OSError:
                    pass
            finally:
                mon_sock.close()
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    print("\n[SUCCESS] AArch64 Graphical & Interactive Verification PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
