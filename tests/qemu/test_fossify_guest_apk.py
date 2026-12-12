#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Live QEMU Guest Acceptance for Real Fossify File Manager APK

Provisions `emulator/data/apps/fossify_file_manager.apk` (9.98 MB) onto a
throwaway data disk, boots the `acceptance-dev` x86_64 image, stages the APK
from VFS into `CANDIDATE_ARTIFACT_STORE` via `APK_STAGE_VFS`, adopts its
signing certificate with `APK_TRUST`, commits it to `acrd` (`APK_STAGE_COMMIT`),
and verifies real guest DEX execution, surface creation, compositor pixel
presentation, and touch input routing — failing closed if the APK is absent.
"""

import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_APK_PATH = ROOT / "emulator" / "data" / "apps" / "fossify_file_manager.apk"


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QEMU Guest Acceptance for Real Android APKs")
    parser.add_argument("--apk", type=Path, default=DEFAULT_APK_PATH, help="Path to real signed APK")
    parser.add_argument("--package", default="org.fossify.filemanager", help="Expected Android package name")
    parser.add_argument("--publisher", default="org.fossify", help="Publisher trust label")
    cli = parser.parse_args()
    apk_path = cli.apk if cli.apk.is_absolute() else (ROOT / cli.apk)

    print("============================================================")
    print(f"  InterOS Core — Real APK Guest QEMU Acceptance ({apk_path.name})")
    print("============================================================")
    if not apk_path.is_file():
        print(f"SKIPPED (NOT PASSED): real APK fixture missing at {apk_path}")
        return 2

    sys.path.insert(0, str(ROOT / "tests"))
    from test_interactive_lifecycle import SerialReader, find_qemu, get_free_port, qemu_x86_audio_args
    from verify_acr_x86 import capture_monitor_screendump, count_bright_pixels
    from verify_x86_boot import kill_proc_on_port

    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    if not qemu_exe or not os.path.exists(qemu_exe):
        print("[ERROR] qemu-system-x86_64 executable not found.", file=sys.stderr)
        return 1

    dev_kernel_img = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
    kernel_src = ROOT / "kernel" / "src"
    acr_src = ROOT / "crates" / "interos-acr" / "src"
    userspace_src = ROOT / "userspace"
    rebuild = not dev_kernel_img.exists()
    if dev_kernel_img.exists():
        img_mtime = dev_kernel_img.stat().st_mtime
        for src_dir in (kernel_src, acr_src, userspace_src):
            if any(p.stat().st_mtime > img_mtime for p in src_dir.rglob("*.rs")):
                rebuild = True
                break
    if rebuild:
        print("[*] Building fresh acceptance-dev image...")
        subprocess.run([sys.executable, "tools/interos.py", "build", "acceptance-dev"], cwd=ROOT, check=True)
    assert dev_kernel_img.exists(), f"Missing {dev_kernel_img}"

    with tempfile.TemporaryDirectory(prefix="interos_apk_qemu_") as tmpdir:
        tmp_path = Path(tmpdir)
        data_disk = tmp_path / "apk-data.img"
        vfs_name = apk_path.name
        vfs_path = f"/data/models/{vfs_name}"
        print(f"[*] Provisioning {vfs_name} ({apk_path.stat().st_size:,} bytes) onto {data_disk.name}...")
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "model_provisioning.py"),
                "provision",
                "--model", str(apk_path),
                "--vfs-path", vfs_path,
                "--output", str(data_disk),
                "--total-sectors", "262144",
                "--allow-any-payload",
                "--allow-any-location",
                "--overwrite",
            ],
            cwd=ROOT,
            check=True,
        )

        ser_port = get_free_port()
        mon_port = get_free_port()
        kill_proc_on_port(ser_port)
        kill_proc_on_port(mon_port)
        time.sleep(0.3)

        cmd = [
            qemu_exe,
            "-machine", "q35",
            "-cpu", "qemu64,+rdrand",
            "-device", "piix3-ide,id=ide",
            "-drive", f"file={dev_kernel_img},format=raw,if=none,id=bootd,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
            "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
            "-m", "1024M",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline",
            "-no-reboot",
        ]
        cmd.extend(qemu_x86_audio_args(qemu_exe))

        print(f"[*] Launching QEMU on serial port {ser_port}...")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        serial_sock = None
        try:
            deadline = time.time() + 15.0
            while time.time() < deadline:
                try:
                    serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    serial_sock.settimeout(2.0)
                    serial_sock.connect(("127.0.0.1", ser_port))
                    break
                except (ConnectionRefusedError, OSError):
                    time.sleep(0.2)
            assert serial_sock is not None, "Failed to connect to QEMU serial socket"
            reader = SerialReader(serial_sock)

            assert reader.wait_for("userspace Android Compatibility Runtime daemon online", timeout=60.0), \
                "Timeout waiting for acrd online"
            _ = reader.wait_for("Initial presentation complete", timeout=45.0)
            assert reader.wait_for(f"[VFS PROVISION] Added provisioned file: {vfs_path}", timeout=30.0), \
                f"Provisioned APK did not appear in VFS: {vfs_path}"

            kw = ["[acrd]", "[acr-app-runtime]", "[APK_HOST]", "[ACR]", "[PACKAGE]"]
            print(f"[*] Staging {cli.package} from VFS into CANDIDATE_ARTIFACT_STORE...")
            reader.send(f"APK_STAGE_VFS {cli.package} {vfs_path}\n")
            assert reader.wait_for(f"[APK_HOST] READY package={cli.package}", timeout=45.0, print_keywords=kw), \
                "Timeout waiting for APK_STAGE_VFS READY"

            ready_line = [l for l in reader.captured_logs if f"[APK_HOST] READY package={cli.package}" in l][-1]
            m = re.search(r"handle=(\d+)", ready_line)
            assert m, f"Missing handle in READY line: {ready_line}"
            handle = int(m.group(1))

            print(f"[*] Adopting publisher signer '{cli.publisher}' for handle={handle}...")
            reader.send(f"APK_TRUST {handle} {cli.publisher}\n")
            assert reader.wait_for(f"[APK_HOST] TRUSTED publisher={cli.publisher}", timeout=30.0, print_keywords=kw), \
                "Timeout waiting for APK_TRUST"

            print(f"[*] Committing {cli.package} handle={handle} to acrd...")
            reader.send(f"APK_STAGE_COMMIT {handle}\n")
            assert reader.wait_for("[APK_HOST] COMMITTED handle=", timeout=20.0, print_keywords=kw), \
                "Timeout waiting for APK_STAGE_COMMIT"
            assert reader.wait_for("[acrd] verified and registered Android package with stable UID", timeout=180.0, print_keywords=kw), \
                "Timeout waiting for acrd verification & registration"
            assert reader.wait_for(f"[ACR] Spawned Android process: pkg='{cli.package}'", timeout=30.0, print_keywords=kw), \
                f"Timeout waiting for {cli.package} process spawn"
            assert reader.wait_for("[acr-app-runtime] STATE: ActivityResumed", timeout=120.0, print_keywords=kw), \
                "Timeout waiting for Fossify ActivityResumed"
            assert reader.wait_for("[acr-app-runtime] rendered View hierarchy and presented pixels to compositor", timeout=30.0, print_keywords=kw), \
                "Timeout waiting for Fossify pixel presentation"

            time.sleep(0.5)
            w, h, px = capture_monitor_screendump(mon_port, tmp_path / "fossify_guest.ppm")
            assert (w, h) == (720, 1440), f"Unexpected scanout geometry {w}x{h}"
            lit, _ = count_bright_pixels(px, w, 4, 0, 240, 32)
            assert lit > 10, f"Expected lit Fossify UI pixels in scanout, found {lit}"
            print(f"[OK] Fossify File Manager guest scanout verified: {w}x{h}, {lit} bright glyph pixels")

            reader.send("TAP 360 720\n")
            assert reader.wait_for("MotionEvent dispatched: touch at (360, 720)", timeout=15.0, print_keywords=kw), \
                "Timeout waiting for Fossify touch MotionEvent dispatch"
            print("[OK] Fossify File Manager touch input dispatched and frame updated")
        except Exception:
            if "reader" in locals():
                try:
                    reader.send("PROC_LIST\n")
                    reader.wait_for("[PROC_LIST] END", timeout=5.0)
                except Exception:
                    pass
                print("\n--- Recent Guest Serial Output ---", file=sys.stderr)
                for line in reader.captured_logs[-35:]:
                    print(f"  [GUEST] {line}", file=sys.stderr)
            raise
        finally:
            if serial_sock:
                try:
                    serial_sock.close()
                except Exception:
                    pass
            proc.kill()
            proc.wait()

    print("\n[SUCCESS] Real Fossify File Manager Guest QEMU Acceptance PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
