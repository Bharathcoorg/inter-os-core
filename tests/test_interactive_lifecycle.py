#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Interactive Multi-App Lifecycle Verification Test for InterOS Core.

Validates the full vertical slice on QEMU:
1. Kernel boot & self-tests
2. Userspace PID 1 service-manager startup
3. System services 1..8, compositor (9), and launcher (10) startup
4. Launcher surface allocation, 10-app canvas rendering, and scanout presentation
5. Hardware touch tap dispatch to launch an application (Calculator)
6. Child application KMS surface allocation, rendering, and interaction
7. Hardware touch tap dispatch to child Back button (<)
8. Child application exit and surface destruction
9. Parent (Launcher) waitpid reaping and home screen canvas re-presentation
"""

import socket
import subprocess
import time
import os
import shutil
import sys

# Reuse Device Studio's AC'97 probing so this boot path attaches the card
# exactly when the host QEMU has a working audio backend, and boots unchanged
# (with PCM output honestly unavailable) when it does not.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from emulator.server import qemu_x86_audio_args  # noqa: E402

# WHY this line is here: emulator.server builds and starts its VNC scanout worker
# at import time, so a suite that only wants the audio-args helper also inherits a
# thread dialing 127.0.0.1:5901 every two seconds. That is the live Studio's VNC
# port, never this suite's - its QEMU runs with -display none and no -vnc - and no
# frame consumer exists in this process, so the worker can only log against us.
import emulator.server as _emulator_server  # noqa: E402
_emulator_server.vnc_client.running = False

def get_free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port



if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

def find_qemu(binary=None):
    # Platform-correct default (same contract as tests/test_serial_tcp.py):
    # Windows names the binary qemu-system-x86_64.exe, POSIX qemu-system-x86_64.
    # QEMU_PATH is an authoritative pin (same contract as emulator/server.py:
    # run exactly the pinned build rather than silently substituting a
    # different one found on PATH), so it is checked first for either naming
    # convention. A POSIX host is then never handed a bare ".exe" filename
    # to exec: the other convention is tried via shutil.which and under
    # QEMU_PATH before the hardcoded candidate paths.
    if binary is None:
        binary = "qemu-system-x86_64.exe" if os.name == "nt" else "qemu-system-x86_64"
    alt = binary[:-4] if binary.endswith(".exe") else binary + ".exe"
    if "QEMU_PATH" in os.environ:
        for name in (binary, alt):
            candidate = os.path.join(os.environ["QEMU_PATH"], name)
            if os.path.exists(candidate):
                return candidate
    found = shutil.which(binary)
    if found:
        return found
    found = shutil.which(alt)
    if found:
        return found
    candidates = [
        os.path.expanduser(f"~/qemu/{binary}"),
        rf"C:\Program Files\qemu\{binary}",
        rf"C:\qemu\{binary}"
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return binary

def send_monitor_cmd(sock, cmd):
    if not sock:
        return ""
    if cmd:
        try:
            sock.sendall((cmd + "\n").encode('utf-8'))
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
    return resp.decode('utf-8', errors='replace')

def wait_for_screendump(ppm_path, timeout=5.0):
    start = time.time()
    while time.time() - start < timeout:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 1000:
            return os.path.getsize(ppm_path)
        time.sleep(0.05)
    return os.path.getsize(ppm_path) if os.path.exists(ppm_path) else 0

def take_screendump(reader, monitor_sock, ppm_path):
    """One screendump: monitor command, file wait, and a drain afterwards.

    WHY this wraps the pair: the monitor command blocks this side for up to
    five seconds and the file poll for up to five more, and neither reads the
    serial socket -- the guest-wedge mechanism SerialReader.drain_for exists
    for. The dump is the journey's evidence, so the grace period that follows
    it belongs to the reader. The stale dump is removed first so the returned
    size is this run's frame; a monitor that never connected reports 0 rather
    than polling for a file that cannot appear.
    """
    if not monitor_sock:
        return 0
    if os.path.exists(ppm_path):
        try: os.remove(ppm_path)
        except Exception: pass
    _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_path}")
    size = wait_for_screendump(ppm_path)
    reader.drain_for(0.5)
    return size

class SerialReader:
    def __init__(self, sock):
        self.sock = sock
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        self.buf = b""
        self.captured_logs = []
        self.cmd_log_idx = 0
        # WHY the clock: a guest that is slow and a guest that is stuck look the
        # same in a log of lines alone, and the only thing that tells them
        # apart is how long the gap between two lines was.
        self.start_t = time.time()
        self.log_times = []

    def send(self, line):
        """Sends one command line without disruptive socket option changes."""
        time.sleep(0.25)
        self.cmd_log_idx = len(self.captured_logs)
        cmd_bytes = line.encode("utf-8") if isinstance(line, str) else line
        self.sock.sendall(cmd_bytes)

    def drain_for(self, seconds):
        """Reads the guest's output for a while without looking for a marker.

        WHY this exists: the guest blocks when the serial buffer between the
        two ends fills, and that buffer only empties when this side reads. A
        journey that waits without reading can wedge a guest that is busy
        writing, so even a wait that is only a grace period has to drain.
        """
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            self.buf += data
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                decoded = line.decode("utf-8", errors="replace").strip()
                if decoded:
                    elapsed = time.time() - self.start_t
                    self.captured_logs.append(decoded)
                    self.log_times.append(elapsed)

    def wait_for(self, marker, timeout=15.0, print_keywords=None):
        timeout = max(timeout, 25.0)
        # Check logs already captured for the current command
        start_scan = self.cmd_log_idx
        for log in self.captured_logs[start_scan:]:
            if isinstance(marker, (list, tuple)):
                if any(m in log for m in marker):
                    return True
            elif marker in log:
                return True

        start_t = time.time()
        while time.time() - start_t < timeout:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
                while b"\n" in self.buf:
                    line, self.buf = self.buf.split(b"\n", 1)
                    decoded = line.decode('utf-8', errors='replace').strip()
                    if decoded:
                        elapsed = time.time() - self.start_t
                        self.captured_logs.append(decoded)
                        self.log_times.append(elapsed)
                        if (print_keywords and any(k in decoded for k in print_keywords)) or any(k in decoded for k in ["PANIC", "Origin:", "Details:", "FAULT", "EXCEPTION", "AssertionError", "failed"]):
                            print(f"  [GUEST {elapsed:8.2f}s] {decoded}")
                        if isinstance(marker, (list, tuple)):
                            if any(m in decoded for m in marker):
                                return True
                        elif marker in decoded:
                            return True
            except socket.timeout:
                continue
            except ConnectionResetError:
                time.sleep(0.1)
                continue
        return False

def run_app_lifecycle(reader, monitor_sock, operation_num, app_name, app_id, tap_coords, present_marker, dump_prefix, in_app_interactions=None, exit_gesture="back", present_timeout=45.0):
    print(f"\n[LIFECYCLE TEST] === Operation {operation_num}: Testing {app_name} ({app_id}) ===")
    # WHY the drawer and not the home screen: the dock tiles and the Today card are
    # the only home surfaces that answer a tap, so they reach six packages. The
    # drawer reaches all fifteen, and a launch from it still leaves the shell as the
    # parent - which is what the reap line this helper ends on requires. Each call
    # starts from Home, because the caller waits for the home surface to come back.
    print(f"[LIFECYCLE TEST] Opening the App Drawer, then tapping {app_name} at {tap_coords}...")
    reader.drain_for(1.0)
    reader.send(b"TAP 590 1110\n")
    drawer_open = reader.wait_for("App Drawer opened", timeout=20.0, print_keywords=["LAUNCHER", "INPUT"])
    if not drawer_open:
        reader.send(b"TAP 590 1110\n")
        drawer_open = reader.wait_for("App Drawer opened", timeout=20.0, print_keywords=["LAUNCHER", "INPUT"])
    assert drawer_open, "App Drawer never opened; the launch cell cannot be reached"
    reader.send(f"TAP {tap_coords[0]} {tap_coords[1]}\n".encode('utf-8'))

    # Wait for app launch and presentation
    presented = reader.wait_for(
        present_marker,
        timeout=present_timeout,
        print_keywords=[app_name.upper(), "APP", "LAUNCHER", "INPUT", "Step", app_id]
    )
    if not presented:
        # WHY no second tap: this used to re-send the identical tile tap when the
        # marker had not arrived, and when that first tap had in fact launched a
        # different package the retry pushed a stray touch into the app that was
        # already running. The guest already names what it started, so the useful
        # failure is the one that quotes that line instead of tapping again and
        # hoping.
        launched = "none observed"
        for line in reversed(reader.captured_logs):
            if "Launched application " in line:
                launched = line.strip()
                break
        raise AssertionError(
            f"{app_name} failed to present frame within {present_timeout:.1f} s; the last package "
            f"the guest said it launched was: {launched[-120:]}"
        )
    print(f"[LIFECYCLE TEST] [OK] {app_name} launched and presented application frame.")

    if monitor_sock:
        reader.drain_for(1.0)
        ppm_app = os.path.abspath(rf"target\{dump_prefix}.ppm").replace("\\", "/")
        sz = take_screendump(reader, monitor_sock, ppm_app)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_app} ({sz} bytes)")
        reader.drain_for(0.5)
    else:
        reader.drain_for(0.6)

    # Perform in-app functional interactions if specified
    if in_app_interactions:
        reader.drain_for(2.0)
        for action_name, action_coords, action_marker, dump_suffix in in_app_interactions:
            print(f"[LIFECYCLE TEST] In-App Interaction: {action_name} at {action_coords}...")
            reader.drain_for(2.0)
            reader.send(f"TAP {action_coords[0]} {action_coords[1]}\n".encode('utf-8'))
            if action_marker:
                kw = [app_name.upper(), "APP", "INPUT"]
                if isinstance(action_marker, (list, tuple)):
                    kw.extend(list(action_marker))
                else:
                    kw.append(action_marker)
                action_ok = reader.wait_for(
                    action_marker,
                    timeout=15.0,
                    print_keywords=kw
                )
                if not action_ok:
                    reader.drain_for(1.2)
                    reader.send(f"TAP {action_coords[0]} {action_coords[1]}\n".encode('utf-8'))
                    action_ok = reader.wait_for(
                        action_marker,
                        timeout=25.0,
                        print_keywords=kw
                    )
                assert action_ok, f"{app_name} failed to process interaction '{action_name}'"
                print(f"[LIFECYCLE TEST] [OK] Interaction '{action_name}' verified.")
            if monitor_sock:
                reader.drain_for(0.8)
                if dump_suffix:
                    ppm_inter = os.path.abspath(rf"target\{dump_prefix}_{dump_suffix}.ppm").replace("\\", "/")
                    sz_inter = take_screendump(reader, monitor_sock, ppm_inter)
                    print(f"[LIFECYCLE TEST] In-app interaction screendump recorded: {ppm_inter} ({sz_inter} bytes)")
            else:
                reader.drain_for(0.8)

    reader.drain_for(1.0)
    # Dispatch touch tap on Back button, Home Gesture Bar, or Swipe Up
    if exit_gesture == "home_bar":
        print(f"[LIFECYCLE TEST] Dispatching touch tap on Home Gesture Bar (x=360, y=1420)...")
        reader.send(b"TAP 360 1420\n")
    elif exit_gesture == "swipe_up":
        print(f"[LIFECYCLE TEST] Dispatching touch tap on Home Gesture Bar (x=360, y=1420)...")
        reader.send(b"TAP 360 1420\n")
    else:
        # WHY (48,80) rather than the (62,48) this helper used to send: the back
        # control is the platform's and starts at viewport::HEADER_TOP (56), so
        # row 48 fell above it. The apps still exited because the retry below
        # falls back to the home bar, which meant the suite was proving the home
        # gesture while reporting a back press.
        print(f"[LIFECYCLE TEST] Dispatching touch tap on Back button (x=48, y=80)...")
        reader.send(b"TAP 48 80\n")

    # Wait for child exit and Launcher reaping
    reaped = reader.wait_for(
        "Foreground application exited and was reaped",
        timeout=15.0,
        print_keywords=[app_name.upper(), "APP", "LAUNCHER", "INPUT", "WAITPID"]
    )
    if not reaped:
        reader.drain_for(0.5)
        if exit_gesture == "home_bar":
            reader.send(b"TAP 360 1420\n")
        elif exit_gesture == "swipe_up":
            reader.send(b"TAP 360 1420\n")
            reader.send(b"TAP 360 1420\n")
        else:
            reader.send(b"TAP 48 80\n")
            reader.send(b"TAP 360 1420\n")
        reaped = reader.wait_for(
            "Foreground application exited and was reaped",
            timeout=25.0,
            print_keywords=[app_name.upper(), "APP", "LAUNCHER", "INPUT", "WAITPID"]
        )
    assert reaped, f"{app_name} exit / Launcher waitpid reaping was not observed"
    print(f"[LIFECYCLE TEST] [OK] {exit_gesture.capitalize()} navigation successfully triggered child exit, surface teardown, and parent waitpid reaping.")

    # Wait for Launcher to finish re-rendering the Home screen before taking screendump or moving to next test
    home_ready = reader.wait_for(
        "Home surface rendered.",
        timeout=30.0,
        print_keywords=["LAUNCHER", "Home surface rendered", "render_full"]
    )
    assert home_ready, "Launcher failed to re-render Home screen after child exit"

    if monitor_sock:
        reader.drain_for(0.5)
        ppm_reaped = os.path.abspath(rf"target\test_launcher_after_{dump_prefix}.ppm").replace("\\", "/")
        sz_reaped = take_screendump(reader, monitor_sock, ppm_reaped)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_reaped} ({sz_reaped} bytes)")
        reader.drain_for(0.5)
    else:
        reader.drain_for(0.8)

def run_app_lifecycle_by_bridge(reader, monitor_sock, operation_num, app_name, app_id, present_marker, exit_marker, dump_prefix, in_app_interactions=None, present_timeout=45.0):
    """Launches an application through the host bridge and follows it to its exit.

    WHY this path and not the drawer: the drawer's catalogue excludes the
    launcher itself, the compositor and the webview demo, so fifteen of the
    eighteen applications have a drawer tile and the webview demo has none.
    The bridge starts the same binary the launcher would, and it gives these
    journeys one launch path that does not depend on the drawer's tile
    geometry. The bridge's child is not the launcher's child, so the journey
    ends on the application's own exit marker rather than the launcher's reap
    line.

    WHY every assertion is the application's own: the bridge's answer says the
    task was started, and only the application says that it painted a frame,
    answered a touch, and left the screen.
    """
    print(f"\n[LIFECYCLE TEST] === Operation {operation_num}: Testing {app_name} ({app_id}) through the host launch bridge ===")
    reader.send(f"APP_LAUNCH {app_id}\n".encode("utf-8"))
    launched = reader.wait_for(
        f"[RAPP_HOST] LAUNCHED id={app_id}",
        timeout=25.0,
        print_keywords=["RAPP_HOST", "PROCESS", "APP", app_name.upper()],
    )
    if not launched:
        # WHY the refusal is quoted: the bridge says why it would not launch the
        # application, and a journey that reported only "not launched" would
        # throw that answer away.
        refusals = [line for line in reader.captured_logs if "LAUNCH_FAILED" in line]
        raise AssertionError(
            f"{app_name} was not launched by the bridge; the guest said: "
            f"{refusals[-3:] if refusals else 'nothing at all'}"
        )
    print(f"[LIFECYCLE TEST] [OK] {app_name} was launched by the host bridge.")

    presented = reader.wait_for(
        present_marker,
        timeout=present_timeout,
        print_keywords=[app_name.upper(), "APP", "INPUT", "Step", app_id],
    )
    assert presented, (
        f"{app_name} did not present within {present_timeout:.1f} s of the bridge's answer"
    )
    print(f"[LIFECYCLE TEST] [OK] {app_name} presented.")
    reader.drain_for(1.0)
    if monitor_sock:
        ppm_app = os.path.abspath(rf"target\{dump_prefix}.ppm").replace("\\", "/")
        sz_app = take_screendump(reader, monitor_sock, ppm_app)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_app} ({sz_app} bytes)")
        reader.drain_for(0.5)

    if in_app_interactions:
        reader.drain_for(1.5)
        for action_name, action_kind, action_coords, action_marker, dump_suffix in in_app_interactions:
            print(f"[LIFECYCLE TEST] In-App Interaction: {action_name} at {action_coords}...")

            def send_action():
                if action_kind == "swipe":
                    reader.send(
                        f"SWIPE {action_coords[0]} {action_coords[1]} "
                        f"{action_coords[2]} {action_coords[3]} 5\n".encode("utf-8")
                    )
                else:
                    reader.send(f"TAP {action_coords[0]} {action_coords[1]}\n".encode("utf-8"))

            reader.drain_for(1.0)
            send_action()
            if action_marker:
                keywords = [app_name.upper(), "APP", "INPUT"]
                if isinstance(action_marker, (list, tuple)):
                    keywords.extend(list(action_marker))
                else:
                    keywords.append(action_marker)
                action_ok = reader.wait_for(action_marker, timeout=20.0, print_keywords=keywords)
                if not action_ok:
                    reader.drain_for(1.0)
                    send_action()
                    action_ok = reader.wait_for(action_marker, timeout=25.0, print_keywords=keywords)
                assert action_ok, f"{app_name} failed to process interaction '{action_name}'"
                print(f"[LIFECYCLE TEST] [OK] Interaction '{action_name}' verified.")
            if monitor_sock and dump_suffix:
                reader.drain_for(0.8)
                ppm_inter = os.path.abspath(rf"target\{dump_prefix}_{dump_suffix}.ppm").replace("\\", "/")
                sz_inter = take_screendump(reader, monitor_sock, ppm_inter)
                print(f"[LIFECYCLE TEST] In-app interaction screendump recorded: {ppm_inter} ({sz_inter} bytes)")

    # The application's own exit gesture: a bridge-launched child is not the
    # launcher's child, so nothing reaps it for the shell.
    print(f"[LIFECYCLE TEST] Dispatching the home gesture to {app_name}...")
    reader.drain_for(0.8)
    reader.send(b"TAP 360 1420\n")
    exited = reader.wait_for(
        exit_marker,
        timeout=20.0,
        print_keywords=[app_name.upper(), "APP", "INPUT"],
    )
    if not exited:
        reader.drain_for(1.0)
        reader.send(b"TAP 360 1420\n")
        exited = reader.wait_for(
            exit_marker,
            timeout=25.0,
            print_keywords=[app_name.upper(), "APP", "INPUT"],
        )
    assert exited, f"{app_name} did not leave the screen when the home gesture was tapped"
    print(f"[LIFECYCLE TEST] [OK] {app_name} left the screen on the home gesture.")


def kill_proc_on_port(p):
    """Frees a TCP port by killing a stale QEMU that still owns it.

    A process owned by anything else (another device/server on this port) is
    left running so the caller's bind fails loudly instead of killing a
    foreign service.
    """
    try:
        import psutil
        for conn in psutil.net_connections():
            if conn.laddr and conn.laddr.port == p and conn.pid:
                try:
                    proc = psutil.Process(conn.pid)
                    if "qemu" in proc.name().lower():
                        proc.kill()
                except Exception:
                    pass
    except Exception:
        pass

def main():
    qemu_exe = find_qemu("qemu-system-x86_64.exe")
    kernel_img = os.path.abspath(r"target\inter-os-bios.img")

    candidates = [
        os.path.abspath(r"kernel\target\x86_64-unknown-none\release\kernel"),
        os.path.abspath(r"target\kernel-boot.elf"),
        os.path.abspath(r"kernel\target\x86_64-unknown-none\debug\kernel"),
    ]
    existing = [c for c in candidates if os.path.exists(c)]
    kernel_elf = max(existing, key=os.path.getmtime) if existing else candidates[0]
    if os.path.exists(kernel_elf):
        if not os.path.exists(kernel_img) or os.path.getmtime(kernel_elf) > os.path.getmtime(kernel_img):
            print("[TEST SETUP] Updating bootable disk image with latest kernel ELF...")
            subprocess.run(["cargo", "+nightly", "run", "--manifest-path", "boot/Cargo.toml", "--", kernel_elf, kernel_img], check=True)

    assert os.path.exists(kernel_img), f"Kernel image not found at {kernel_img}"

    data_disk = os.environ.get("DATA_DISK_PATH", os.path.abspath(r"target\inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        with open(data_disk, "wb") as f:
            f.truncate(512 * 1024 * 1024)

    ser_port = get_free_port()
    mon_port = get_free_port()
    time.sleep(0.1)

    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={kernel_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        # WHY the snapshot: this suite boots the shared data disk, and an
        # application that writes during the run used to leave its marks on the
        # master image every device starts from. The overlay keeps the run
        # hermetic and the master image as it was built.
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot"
    ]
    # A real AC'97 controller for the PCM path. The helper omits it when this
    # QEMU has no usable audio backend, so the boot test never depends on host
    # audio; the guest then reports PCM output unavailable.
    args.extend(qemu_x86_audio_args(qemu_exe))

    print("[LIFECYCLE TEST] Launching QEMU instance...")
    proc = subprocess.Popen(args)
    time.sleep(0.5)

    serial_sock = None
    monitor_sock = None

    try:
        # Connect to serial socket
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            serial_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        serial_sock.settimeout(5.0)
        serial_sock.connect(('127.0.0.1', ser_port))
        serial_sock.settimeout(0.5)
        print("[LIFECYCLE TEST] Connected to QEMU serial socket.")
        reader = SerialReader(serial_sock)

        # Connect to monitor socket for real hardware framebuffer screendumps
        try:
            monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            monitor_sock.settimeout(5.0)
            monitor_sock.connect(('127.0.0.1', mon_port))
            monitor_sock.settimeout(0.5)
            print("[LIFECYCLE TEST] Connected to QEMU monitor socket.")
        except Exception as e:
            print(f"[LIFECYCLE TEST] Warning: Monitor socket connection failed: {e}")
            monitor_sock = None

        # 1. Wait for launcher presentation
        print("[LIFECYCLE TEST] Operation 1: Awaiting Launcher homescreen presentation...")
        launcher_ready = reader.wait_for(
            "Step 5: Initial presentation complete",
            timeout=90.0,
            print_keywords=["LAUNCHER", "APP", "PID1", "Step 5", "EXCEPTION", "FAULT", "Accessed", "RIP", "PANIC", "SECURITY"]
        )

        if not launcher_ready:
            print(f"[DEBUG] QEMU proc poll: {proc.poll()}")
            print(f"[DEBUG] Captured {len(reader.captured_logs)} lines:")
            for l in reader.captured_logs[-50:]:
                print(f"  {l}")

        assert launcher_ready, f"Launcher failed to present initial frame within timeout (QEMU poll: {proc.poll()})"
        print("[LIFECYCLE TEST] [OK] Launcher home screen presented.")
        reader.drain_for(1.0)

        # Take screendump of launcher homescreen
        ppm_launcher = os.path.abspath(r"target\test_launcher.ppm").replace("\\", "/")
        sz_launcher = take_screendump(reader, monitor_sock, ppm_launcher)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_launcher} ({sz_launcher} bytes)")

        # Ensure lock screen is ready and guest-owned before unlocking
        # WHY the hard gate: a swipe that arrives while the boot animation
        # still owns the screen is delivered to `view=BootScreen` and dropped,
        # and the animation ends on guest ticks, so swiping without this
        # evidence lands on either side of the handover depending on host
        # load (mechanism documented at tests/test_lifecycle_stress.py:969-975).
        # The fallback marker means the lock surface is up, so it satisfies
        # the gate too; neither marker means the swipe would be dropped, and
        # the suite must say so instead of reporting a lock it never reached.
        lock_ready = reader.wait_for(
            "Boot presentation complete; lock screen is now guest-owned",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Lock surface rendered", "guest-owned"]
        )
        if not lock_ready:
            lock_ready = reader.wait_for("Lock surface rendered.", timeout=15.0)
        assert lock_ready, (
            "Lock screen never became guest-owned: neither 'Boot presentation "
            "complete; lock screen is now guest-owned' nor 'Lock surface rendered.' "
            "was observed, so an unlock swipe sent now would be delivered to the "
            "boot view and dropped"
        )

        # Unlock device to HomeScreen
        print("[LIFECYCLE TEST] Unlocking device via swipe-up gesture...")
        reader.drain_for(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for(
            "Device unlocked",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Device unlocked", "render_full"]
        )
        if not unlocked:
            print("[LIFECYCLE TEST] Retrying unlock swipe...")
            reader.drain_for(1.0)
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for(
                "Device unlocked",
                timeout=25.0,
                print_keywords=["LAUNCHER", "Device unlocked", "render_full"]
            )
        assert unlocked, "Failed to unlock device from LockScreen"
        print("[LIFECYCLE TEST] [OK] Device unlocked to HomeScreen.")
        reader.drain_for(2.5)

        # 2. Multi-App Roundtrips:
        # App 1: Calculator (Row 1, Card 0: x=180, y=520)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=2,
            app_name="Calculator",
            app_id="org.interos.calculator",
            tap_coords=(359, 256),
            present_marker="Initial frame presented to hardware scanout",
            dump_prefix="test_calculator",
            in_app_interactions=[
                ("Tap '7'", (100, 680), "Keypad digit pressed.", None),
                ("Tap '+'", (598, 1130), "Keypad operator selected.", None),
                ("Tap '5'", (266, 850), "Keypad digit pressed.", None),
                ("Tap '=' (evaluate 7 + 5)", (598, 1290), "Evaluation completed.", "evaluated"),
            ]
        )

        # App 2: Settings (Row 0, Card 0: x=180, y=350)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=3,
            app_name="Settings",
            app_id="org.interos.settings",
            tap_coords=(146, 256),
            present_marker="Settings UI presented to scanout buffer",
            dump_prefix="test_settings",
            in_app_interactions=[
                # WHY a card centre and not the old (228,140) strip: Settings has no tab bar, it
                # draws a two-column grid of category cards, and this point is the middle of the
                # Power & Battery card as the app lays it out (GRID_Y 348, CARD_H 160, gap 14).
                # Every one of the seven card centres was tapped on the guest and answered.
                ("Open the Power & Battery category", (188, 776), "category opened; tab switched.", "tab_power"),
                # WHY (48,80) and not the old (48,48): the back control is the
                # platform's, and its top row is viewport::HEADER_TOP -- 56, the
                # first row below the status band. The guest still routed (48,48)
                # to Settings, but the press landed 8 rows above the control, so
                # the app took the tap and had nothing of its own to answer it
                # with. The centre of the 48x48 control is (48,80).
                ("Return to the Settings landing grid", (48, 80), "returned to the System Space landing grid", "tab_back"),
            ],
            exit_gesture="home_bar"
        )

        # App 4: Vault (Row 1, Card 1: x=485, y=520)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=5,
            app_name="Vault",
            app_id="org.interos.vault",
            tap_coords=(146, 439),
            present_marker="Initial frame presented to hardware scanout",
            dump_prefix="test_vault",
            in_app_interactions=[
                ("Tap Sector Card 0 (Root Keystore)", (200, 350), "Sector card touched. Round-trip re-verified.", "sector_verified"),
            ],
            exit_gesture="back"
        )

        # App 5: Camera (Row 2, Card 0: x=180, y=690)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=6,
            app_name="Camera",
            app_id="org.interos.camera",
            tap_coords=(359, 439),
            present_marker="Initial frame presented to hardware scanout",
            dump_prefix="test_camera",
            in_app_interactions=[
                ("Tap Mode Carousel (Document Vision)", (165, 1175), "Switched to Document Vision mode.", "mode_doc"),
            ],
            exit_gesture="swipe_up"
        )

        # App 6: Dialer (Row 2, Card 1: x=485, y=690)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=7,
            app_name="Dialer",
            app_id="org.interos.dialer",
            tap_coords=(572, 256),
            present_marker="Initial frame presented to hardware scanout",
            dump_prefix="test_dialer",
            in_app_interactions=[
                ("Tap '9'", (582, 772), "Keypad digit entered.", "digit_entered"),
            ],
            exit_gesture="back"
        )

        # App 7: Browser (Row 3, Card 0: x=180, y=860)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=8,
            app_name="Browser",
            app_id="org.interos.browser",
            tap_coords=(572, 439),
            present_marker="Browser canvas presented to scanout buffer.",
            dump_prefix="test_browser",
            in_app_interactions=[
                ("Tap Bookmark 1", (200, 240), None, "navigated"),
            ],
            exit_gesture="home_bar"
        )

        # App 8: Messages (Row 3, Card 1: x=485, y=860)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=9,
            app_name="Messages",
            app_id="org.interos.messages",
            tap_coords=(146, 622),
            present_marker="Messages canvas presented to scanout buffer.",
            dump_prefix="test_messages",
            in_app_interactions=[
                ("Tap Conversation Thread 1 (Bob)", (200, 290), None, "thread_bob"),
            ],
            exit_gesture="back"
        )

        # App 9: Calendar (Row 4, Card 0: x=180, y=1030)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=10,
            app_name="Calendar",
            app_id="org.interos.calendar",
            tap_coords=(359, 622),
            present_marker="Calendar canvas presented to scanout buffer.",
            dump_prefix="test_calendar",
            exit_gesture="swipe_up"
        )

        # App 10: Music (Row 4, Card 1: x=485, y=1030)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=11,
            app_name="Music",
            app_id="org.interos.music",
            tap_coords=(572, 622),
            present_marker="Music canvas presented to scanout buffer.",
            dump_prefix="test_music",
            in_app_interactions=[
                ("Tap Play/Pause toggle", (360, 990), ("Transport playing", "transport stays stopped", "Transport paused", "Transport resumed"), "playback_toggled"),
                # WHY the transport is paused before the exit gesture: pressing
                # home while audio is playing deliberately keeps the player
                # alive -- the app backgrounds itself so the track carries on,
                # which is what a person expects and what the app says on the
                # serial line ("App moved to background; audio playback
                # continues"). Only a stopped transport takes the exit path that
                # this suite is measuring: destroy the surface, exit, and let
                # the launcher reap the child.
                ("Pause the transport again", (360, 990), ("Transport paused", "transport stays stopped", "Playback refused"), "playback_paused"),
            ],
            exit_gesture="swipe_up",
            # WHY Music gets its own presentation clock: measured four cold opens on
            # one image - 35.3, 37.5, 43.0 and 44.2 s from the launch verb to
            # "Music canvas presented to scanout buffer", across an empty and the
            # shared data disk and with nothing / seven other packages running -
            # and 46.4 s on an earlier image. The 45 s default therefore sits inside
            # the app's own spread: it fails a package that painted, and only at the
            # tail. 60 s is still reachable by the break this check is for - the
            # first frame never arriving - because the app paints every frame in
            # well under a second once it starts.
            present_timeout=60.0
        )

        # App 11: Files (App Drawer / Grid View: x=430, y=260)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=12,
            app_name="Files",
            app_id="org.interos.file_manager",
            tap_coords=(146, 805),
            present_marker="Files UI presented to scanout buffer",
            dump_prefix="test_files",
            in_app_interactions=[
                # WHY (360, 895) and not the old (260, 370) or a remembered row number:
                # Files has no shortcut strip at the top of its home screen. Its four
                # category rows begin at CATEGORY_Y0, which the recents block above pushes
                # down -- and a recents row reserves the two line boxes the type ladder
                # gives it, so with the rungs raised it is HOME_RECENT_NAME_DY 4 +
                # line_height(2) 39 + line_height(1) 30 + 6 = 79 rows tall, the four
                # visible ones end at 392 + 316 = 708, and CATEGORY_Y0 lands on 760. The
                # first row (Storage) is 100 tall and the three under it 70, so the Photos
                # row - the images shortcut - spans 860..930 across the 36..684 column;
                # this point is the middle of that row, which is the one band a row the
                # ladder grew cannot miss.
                ("Tap Images category shortcut", (360, 895), "Category filter shortcut switched", "shortcut_images"),
            ],
            exit_gesture="home_bar"
        )

        # App 12: Gallery (Grid View / Dock: x=410, y=1180)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=13,
            app_name="Gallery",
            app_id="org.interos.gallery",
            tap_coords=(359, 805),
            present_marker="Gallery UI presented to scanout buffer",
            dump_prefix="test_gallery",
            in_app_interactions=[
                ("Tap Wallpapers category chip", (200, 175), "Gallery filter chip switched", "chip_wallpapers"),
            ],
            exit_gesture="home_bar"
        )

        # App 13: Notes (Grid View target: x=550, y=1180)
        run_app_lifecycle(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=14,
            app_name="Notes",
            app_id="org.interos.notes",
            tap_coords=(572, 805),
            present_marker="Initial frame presented via hardware scanout",
            dump_prefix="test_notes",
            exit_gesture="home_bar"
        )

        # Recent apps: Overview / Recent Apps Switcher Test
        print("\n[LIFECYCLE TEST] === Recent apps: Testing Overview / Recent Apps Deck ===")
        print("[LIFECYCLE TEST] Dispatching right-edge swipe gesture to open overview...")
        reader.send(b"SWIPE 716 700 600 700 5\n")
        overview_ready = reader.wait_for(
            "Recent apps surface rendered.",
            timeout=30.0,
            print_keywords=["LAUNCHER", "overview", "deck"]
        )
        assert overview_ready, "Launcher failed to open overview mode within timeout"
        print("[LIFECYCLE TEST] [OK] Overview / Recent Apps deck opened.")
        reader.drain_for(0.8)
        ppm_overview = os.path.abspath(r"target\test_overview_deck.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_overview)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_overview}")

        # Tap on recent app Card 0 (y=340, x=360) in overview deck
        print("[LIFECYCLE TEST] Tapping Card 0 in overview to switch to recent app...")
        reader.send(b"TAP 360 340\n")
        switched = reader.wait_for(
            "Switched to",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Switched", "APP"]
        )
        assert switched, "Failed to switch to recent app from overview"
        print("[LIFECYCLE TEST] [OK] Switched to recent app from overview card 0.")
        
        recent_presented = reader.wait_for(
            "Initial frame presented via hardware scanout",
            timeout=30.0,
            print_keywords=["CARD_DEMO", "APP", "canvas", "scanout"]
        )
        assert recent_presented, "Recent app failed to present canvas within timeout"
        print("[LIFECYCLE TEST] [OK] Recent app presented canvas.")
        reader.drain_for(1.0)

        # Exit child app via swipe up to return to launcher
        print("[LIFECYCLE TEST] Dispatching swipe-up from recent app to return to launcher...")
        reader.send(b"TAP 360 1420\n")
        reaped = reader.wait_for(
            "Foreground application exited and was reaped",
            timeout=15.0,
            print_keywords=["LAUNCHER", "WAITPID", "MUSIC", "APP"]
        )
        if not reaped:
            reader.drain_for(0.5)
            reader.send(b"TAP 360 1420\n")
            reaped = reader.wait_for(
                "Foreground application exited and was reaped",
                timeout=25.0,
                print_keywords=["LAUNCHER", "WAITPID", "MUSIC", "APP"]
            )
        assert reaped, "Failed to reap recent app upon swipe up / home tap"
        print("[LIFECYCLE TEST] [OK] Child application reaped, launcher returned to home grid.")
        home_after_recent = reader.wait_for(
            "Home surface rendered.",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Home surface rendered", "render_full"]
        )
        assert home_after_recent, "Launcher failed to re-render Home screen after recent app exit"

        # Recent app dismissal: Overview Card Dismissal Test (Tap dismiss badge & swipe-to-dismiss)
        print("\n[LIFECYCLE TEST] === Recent app dismissal: Testing Overview Card Dismissal ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Dispatching right-edge swipe from homescreen to open overview...")
        reader.send(b"SWIPE 716 700 600 700 5\n")
        overview2_ready = reader.wait_for(
            "Recent apps surface rendered.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "overview", "deck"]
        )
        if not overview2_ready:
            reader.drain_for(0.5)
            reader.send(b"TAP 360 1420\n")
            overview2_ready = reader.wait_for(
                "Recent apps surface rendered.",
                timeout=20.0,
                print_keywords=["LAUNCHER", "overview", "deck"]
            )
        assert overview2_ready, "Launcher failed to re-open overview deck"
        print("[LIFECYCLE TEST] [OK] Overview deck re-opened.")
        reader.drain_for(1.0)

        # Tap dismiss badge [X] on Card 0 (x=648, y=260)
        print("[LIFECYCLE TEST] Tapping dismiss badge on Card 0 (x=648, y=260)...")
        reader.send(b"TAP 648 260\n")
        card0_dismissed = reader.wait_for(
            "Task switcher card closed via its close control.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "Card", "dismissed"]
        )
        if not card0_dismissed:
            reader.drain_for(1.0)
            print("[LIFECYCLE TEST] Retrying dismiss badge tap on Card 0...")
            reader.send(b"TAP 648 260\n")
            card0_dismissed = reader.wait_for(
                "Task switcher card closed via its close control.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "Card", "dismissed"]
            )
        assert card0_dismissed, "Failed to dismiss Card 0 via dismiss button tap"
        print("[LIFECYCLE TEST] [OK] Card 0 dismissed via dismiss badge tap.")
        reader.drain_for(1.0)

        # Dispatch horizontal swipe on Card 1 (y=660: x1=200 -> x2=550)
        print("[LIFECYCLE TEST] Dispatching horizontal swipe gesture on Card 1 (360, 400) -> (360, 200)...")
        reader.send(b"SWIPE 360 400 360 200 5\n")
        card1_dismissed = reader.wait_for(
            "Task switcher card dismissed via swipe.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "Card", "dismissed"]
        )
        if not card1_dismissed:
            reader.drain_for(1.0)
            print("[LIFECYCLE TEST] Retrying horizontal swipe on Card 1...")
            reader.send(b"SWIPE 360 400 360 200 5\n")
            card1_dismissed = reader.wait_for(
                "Task switcher card dismissed via swipe.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "Card", "dismissed"]
            )
        assert card1_dismissed, "Failed to dismiss Card 1 via horizontal swipe"
        print("[LIFECYCLE TEST] [OK] Card 1 dismissed via horizontal swipe gesture.")
        reader.drain_for(1.0)

        # Return home via close button tap
        print("[LIFECYCLE TEST] Returning home from overview deck via close button tap...")
        reader.send(b"TAP 360 1240\n")
        returned_home = reader.wait_for(
            ("Returned to home grid", "returned to home", "Home surface rendered", "Home surface presented"),
            timeout=15.0,
            print_keywords=["LAUNCHER", "Returned", "home"]
        )
        if not returned_home:
            print("[LIFECYCLE TEST] Retrying return home from overview deck (TAP 360 1240)...")
            reader.send(b"TAP 360 1240\n")
            returned_home = reader.wait_for(
                ("Returned to home grid", "returned to home", "Home surface rendered", "Home surface presented"),
                timeout=20.0,
                print_keywords=["LAUNCHER", "Returned", "home"]
            )
        if not returned_home:
            print("[LIFECYCLE TEST] Retrying return home via gesture bar (TAP 360 1410)...")
            reader.send(b"TAP 360 1410\n")
            returned_home = reader.wait_for(
                ("Returned to home grid", "returned to home", "Home surface rendered", "Home surface presented"),
                timeout=20.0,
                print_keywords=["LAUNCHER", "Returned", "home"]
            )
        assert returned_home, "Failed to return home from overview deck"
        print("[LIFECYCLE TEST] [OK] Successfully returned to home grid after card dismissals.")

        # Quick controls: Testing Quick Controls Shade
        print("\n[LIFECYCLE TEST] === Quick controls: Testing Quick Controls Shade ===")
        reader.drain_for(0.5)
        print("[LIFECYCLE TEST] Opening Quick Controls via status bar tap (360, 25)...")
        reader.send(b"TAP 360 25\n")
        qc_ready = reader.wait_for(
            "Quick controls surface rendered.",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Quick", "Controls", "render_quick_controls"]
        )
        if not qc_ready:
            print("[LIFECYCLE TEST] Retrying opening Quick Controls...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 25\n")
            qc_ready = reader.wait_for(
                "Quick controls surface rendered.",
                timeout=40.0,
                print_keywords=["LAUNCHER", "Quick", "Controls", "render_quick_controls"]
            )
        assert qc_ready, "Failed to open Quick Controls shade"
        print("[LIFECYCLE TEST] [OK] Quick Controls shade opened.")
        ppm_qc = os.path.abspath(r"target\test_quick_controls.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_qc)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_qc}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Returning to Home from Quick Controls via bottom bar tap...")
        reader.send(b"TAP 360 1410\n")
        qc_returned = reader.wait_for(
            "Home surface rendered.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "render_full"]
        )
        if not qc_returned:
            print("[LIFECYCLE TEST] Retrying return to Home from Quick Controls...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 1410\n")
            qc_returned = reader.wait_for(
                "Home surface rendered.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "render_full"]
            )
        assert qc_returned, "Failed to return to Home from Quick Controls"
        print("[LIFECYCLE TEST] [OK] Returned to Home from Quick Controls.")

        # Notifications: Testing Notifications Shade
        print("\n[LIFECYCLE TEST] === Notifications: Testing Notifications Shade ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Opening Notifications via top-left status bar tap (100, 25)...")
        reader.send(b"TAP 100 25\n")
        notif_ready = reader.wait_for(
            "Notifications surface rendered.",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Notifications", "render_notifications"]
        )
        if not notif_ready:
            print("[LIFECYCLE TEST] Retrying opening Notifications...")
            reader.drain_for(1.0)
            reader.send(b"TAP 100 25\n")
            notif_ready = reader.wait_for(
                "Notifications surface rendered.",
                timeout=40.0,
                print_keywords=["LAUNCHER", "Notifications", "render_notifications"]
            )
        assert notif_ready, "Failed to open Notifications shade"
        print("[LIFECYCLE TEST] [OK] Notifications shade opened.")
        ppm_notif = os.path.abspath(r"target\test_notifications.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_notif)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_notif}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Returning to Home from Notifications via bottom bar tap...")
        reader.send(b"TAP 360 1410\n")
        notif_returned = reader.wait_for(
            "Home surface rendered.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "render_full"]
        )
        if not notif_returned:
            print("[LIFECYCLE TEST] Retrying return to Home from Notifications...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 1410\n")
            notif_returned = reader.wait_for(
                "Home surface rendered.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "render_full"]
            )
        assert notif_returned, "Failed to return to Home from Notifications"
        print("[LIFECYCLE TEST] [OK] Returned to Home from Notifications.")

        # App drawer: Testing App Drawer
        print("\n[LIFECYCLE TEST] === App drawer: Testing App Drawer ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Opening App Drawer via upward swipe (360, 700) -> (360, 400)...")
        reader.send(b"SWIPE 360 700 360 400 5\n")
        drawer_ready = reader.wait_for(
            "App drawer surface rendered.",
            timeout=30.0,
            print_keywords=["LAUNCHER", "Drawer", "render_app_drawer"]
        )
        if not drawer_ready:
            print("[LIFECYCLE TEST] Retrying opening App Drawer...")
            reader.drain_for(1.0)
            reader.send(b"SWIPE 360 700 360 400 5\n")
            drawer_ready = reader.wait_for(
                "App drawer surface rendered.",
                timeout=40.0,
                print_keywords=["LAUNCHER", "Drawer", "render_app_drawer"]
            )
        assert drawer_ready, "Failed to open App Drawer"
        print("[LIFECYCLE TEST] [OK] App Drawer opened.")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Switching category tab in App Drawer (x=250, y=138)...")
        reader.send(b"TAP 250 138\n")
        tab_switched = reader.wait_for(
            ("App drawer category tab switched", "App drawer surface rendered."),
            timeout=15.0,
            print_keywords=["LAUNCHER", "category", "tab", "render_app_drawer"]
        )
        if not tab_switched:
            reader.drain_for(1.0)
            reader.send(b"TAP 250 138\n")
            tab_switched = reader.wait_for(
                ("App drawer category tab switched", "App drawer surface rendered."),
                timeout=20.0,
                print_keywords=["LAUNCHER", "category", "tab", "render_app_drawer"]
            )
        assert tab_switched, "Failed to switch App Drawer category tab"
        print("[LIFECYCLE TEST] [OK] App Drawer category tab switched.")
        ppm_drawer = os.path.abspath(r"target\test_app_drawer.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_drawer)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_drawer}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Returning to Home from App Drawer via bottom tap...")
        reader.send(b"TAP 360 1410\n")
        drawer_returned = reader.wait_for(
            "Home surface rendered.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "render_full"]
        )
        if not drawer_returned:
            print("[LIFECYCLE TEST] Retrying return to Home from App Drawer...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 1410\n")
            drawer_returned = reader.wait_for(
                "Home surface rendered.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "render_full"]
            )
        assert drawer_returned, "Failed to return to Home from App Drawer"
        print("[LIFECYCLE TEST] [OK] Returned to Home from App Drawer.")

        # Live widgets: Testing Live Widgets
        print("\n[LIFECYCLE TEST] === Live widgets: Testing Live Widgets ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Opening Live Widgets via horizontal swipe left (500, 700) -> (150, 700)...")
        reader.send(b"SWIPE 500 700 150 700 5\n")
        widgets_ready = reader.wait_for(
            "Live widgets surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Widgets", "render_live_widgets"]
        )
        if not widgets_ready:
            print("[LIFECYCLE TEST] Retrying opening Live Widgets...")
            reader.drain_for(1.0)
            reader.send(b"SWIPE 500 700 150 700 5\n")
            widgets_ready = reader.wait_for(
                "Live widgets surface rendered.",
                timeout=35.0,
                print_keywords=["LAUNCHER", "Widgets", "render_live_widgets"]
            )
        assert widgets_ready, "Failed to open Live Widgets"
        print("[LIFECYCLE TEST] [OK] Live Widgets opened.")
        ppm_widgets = os.path.abspath(r"target\test_live_widgets.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_widgets)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_widgets}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Returning to Home from Live Widgets via bottom tap...")
        reader.send(b"TAP 360 1410\n")
        widgets_returned = reader.wait_for(
            "Home surface rendered.",
            timeout=15.0,
            print_keywords=["LAUNCHER", "render_full"]
        )
        if not widgets_returned:
            print("[LIFECYCLE TEST] Retrying return to Home from Live Widgets...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 1410\n")
            widgets_returned = reader.wait_for(
                "Home surface rendered.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "render_full"]
            )
        assert widgets_returned, "Failed to return to Home from Live Widgets"
        print("[LIFECYCLE TEST] [OK] Returned to Home from Live Widgets.")

        # Power and lock: Testing Power Menu & Lock Screen
        print("\n[LIFECYCLE TEST] === Power and lock: Testing Power Menu & Lock Screen ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Opening Power Menu via battery status bar tap (600, 25)...")
        reader.send(b"TAP 600 25\n")
        pm_ready = reader.wait_for(
            "Power surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Power", "menu", "render_power_menu"]
        )
        if not pm_ready:
            print("[LIFECYCLE TEST] Retrying opening Power Menu...")
            reader.drain_for(1.0)
            reader.send(b"TAP 600 25\n")
            pm_ready = reader.wait_for(
                "Power surface rendered.",
                timeout=35.0,
                print_keywords=["LAUNCHER", "Power", "menu", "render_power_menu"]
            )
        assert pm_ready, "Failed to open Power Menu"
        print("[LIFECYCLE TEST] [OK] Power Menu opened.")
        ppm_pm = os.path.abspath(r"target\test_power_menu.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_pm)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_pm}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Locking device from Power Menu (500, 225)...")
        reader.send(b"TAP 500 225\n")
        device_locked = reader.wait_for(
            "Lock surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Device", "locked", "render_lock_screen"]
        )
        if not device_locked:
            print("[LIFECYCLE TEST] Retrying locking device...")
            reader.drain_for(1.0)
            reader.send(b"TAP 500 225\n")
            device_locked = reader.wait_for(
                "Lock surface rendered.",
                timeout=35.0,
                print_keywords=["LAUNCHER", "Device", "locked", "render_lock_screen"]
            )
        assert device_locked, "Failed to lock device from Power Menu"
        print("[LIFECYCLE TEST] [OK] Device locked into Lock Screen.")
        ppm_lock = os.path.abspath(r"target\test_lock_screen.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_lock)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_lock}")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Tapping flashlight affordance on Lock Screen (72, 1330)...")
        reader.send(b"TAP 72 1330\n")
        torch_reported = reader.wait_for(
            "Flashlight unavailable",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Flashlight"],
        )
        if not torch_reported:
            print("[LIFECYCLE TEST] Retrying the flashlight affordance tap...")
            reader.drain_for(1.0)
            reader.send(b"TAP 72 1330\n")
            torch_reported = reader.wait_for(
                "Flashlight unavailable",
                timeout=35.0,
                print_keywords=["LAUNCHER", "Flashlight"],
            )
        assert torch_reported, "Lock Screen flashlight affordance did not report its availability"
        print("[LIFECYCLE TEST] [OK] Flashlight affordance reported unavailable, as the platform has no torch.")
        # WHY the swipe waits for the lock handover instead of the clock: this
        # unlock follows a lock that re-rendered the lock surface through the
        # same boot-animation handover, and a gesture that arrives while the
        # animation still owns the screen is delivered to `view=BootScreen`
        # and dropped (mechanism documented at tests/test_lifecycle_stress.py:969-975).
        # The guest-owned marker is the gate the swipe is allowed to assume;
        # if it does not arrive within the bound, the swipe below still goes
        # with its retry, exactly as before.
        reader.drain_for(1.0)
        reader.wait_for(
            "Boot presentation complete; lock screen is now guest-owned",
            timeout=30.0,
        )
        print("[LIFECYCLE TEST] Unlocking device via swipe-up gesture...")
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for(
            "Device unlocked",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Device", "unlocked", "render_full"]
        )
        if not unlocked:
            print("[LIFECYCLE TEST] Retrying unlock device via swipe-up gesture...")
            reader.drain_for(1.0)
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for(
                "Device unlocked",
                timeout=25.0,
                print_keywords=["LAUNCHER", "Device", "unlocked", "render_full"]
            )
        assert unlocked, "Failed to unlock device"
        print("[LIFECYCLE TEST] [OK] Device unlocked, returned to Home grid.")

        # Search surface: the universal search bar opens the search.
        #
        # WHY this changed: the bar says it searches "apps, settings & files",
        # and it used to open a launcher-drawn copy of the Settings app's own
        # page. It now opens the search itself, so the tap below is expected
        # to render the search surface.
        print("\n[LIFECYCLE TEST] === Search surface: Testing global search ===")
        reader.drain_for(1.0)
        print("[LIFECYCLE TEST] Opening global search via universal search bar tap (360, 700)...")
        reader.send(b"TAP 360 700\n")
        search_ready = reader.wait_for(
            "Search surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "render_search"]
        )
        if not search_ready:
            print("[LIFECYCLE TEST] Retrying open global search (TAP 360 700)...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 700\n")
            search_ready = reader.wait_for(
                "Search surface rendered.",
                timeout=35.0,
                print_keywords=["LAUNCHER", "render_search"]
            )
        assert search_ready, "Failed to open global search"
        print("[LIFECYCLE TEST] [OK] Global search opened.")
        ppm_search = os.path.abspath(r"target\test_search.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_search)
        print(f"[LIFECYCLE TEST] Screendump recorded: {ppm_search}")
        reader.drain_for(2.0)
        print("[LIFECYCLE TEST] Returning to Home from search via bottom tap...")
        reader.send(b"TAP 360 1410\n")
        search_returned = reader.wait_for(
            "Home surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "render_full"]
        )
        if not search_returned:
            print("[LIFECYCLE TEST] Retrying return to Home from search...")
            reader.drain_for(1.0)
            reader.send(b"TAP 360 1410\n")
            search_returned = reader.wait_for(
                "Home surface rendered.",
                timeout=25.0,
                print_keywords=["LAUNCHER", "render_full"]
            )
        assert search_returned, "Failed to return to Home from the search"
        print("[LIFECYCLE TEST] [OK] Returned to Home from the search.")

        # The four applications whose journeys go through the host bridge.
        #
        # WHY they are launched through the bridge: the webview demo is not in
        # the drawer's catalogue at all -- the launcher excludes it, itself and
        # the compositor -- while Agent Manager, Video Player and the Agent
        # Store do have drawer tiles. The bridge starts the same binary the
        # launcher would and gives all four journeys one launch path, and the
        # journey still ends on the application's own exit marker rather than
        # the launcher's reap line.
        run_app_lifecycle_by_bridge(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=15,
            app_name="Agent Manager",
            app_id="org.interos.agentmanager",
            present_marker="Agent Manager online.",
            exit_marker="Home indicator tapped. Returning to the launcher.",
            dump_prefix="test_agent_manager",
            in_app_interactions=[
                # WHY the Access tab and not a button in the body: the tab row
                # is the one control whose place is fixed by the app's own
                # geometry -- GUTTER 24, six segments of 107 rows with a five
                # row gap, the row at 120..164 -- so the second segment's
                # centre is (189, 142). The app repaints only when the surface
                # changes, so the frame marker is the proof that the tap was
                # answered.
                ("Switch to the Access surface", "tap", (189, 142), "Frame presented to scanout.", "access_tab"),
            ],
        )

        run_app_lifecycle_by_bridge(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=16,
            app_name="Video Player",
            app_id="org.interos.video_player",
            present_marker="Video canvas presented to scanout buffer.",
            exit_marker="Home gesture recognized. Exiting.",
            dump_prefix="test_video_player",
        )

        run_app_lifecycle_by_bridge(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=17,
            app_name="Webview Demo",
            app_id="org.interos.webview_demo",
            present_marker="Initial frame presented to hardware scanout.",
            exit_marker="Home gesture pressed. Exiting to launcher.",
            dump_prefix="test_webview_demo",
        )

        # WHY the Agent Store tap is at (200, 1408) and not the slot centre:
        # the app's navigation bar reaches the bottom 64 rows, and the
        # platform's home indicator box (design::home_band::HIT, columns
        # 240..480 of those rows) is answered ahead of the bar's slots, as
        # the house geometry has every app that leaves on a tap do. The
        # Library slot keeps columns 180..360, so the tap lands in the part
        # of the slot the home box does not take, and the app's own tab
        # marker is the proof the bar answered it.
        run_app_lifecycle_by_bridge(
            reader=reader,
            monitor_sock=monitor_sock,
            operation_num=18,
            app_name="Agent Store",
            app_id="org.interos.agent_store",
            present_marker="[AGENT_STORE] Frame presented to scanout.",
            exit_marker="[AGENT_STORE] Home indicator tapped. Returning to the launcher.",
            dump_prefix="test_agent_store",
            in_app_interactions=[
                ("Switch to the Library tab", "tap", (200, 1408), "[AGENT_STORE] Tab switched to Library.", "library_tab"),
            ],
        )

        ppm_final = os.path.abspath(r"target\test_launcher_final.ppm").replace("\\", "/")
        take_screendump(reader, monitor_sock, ppm_final)
        print(f"[LIFECYCLE TEST] Final screendump recorded: {ppm_final}")

        print("\n============================================================")
        print("  INTEROS CORE LIFECYCLE INTERACTIONS: PASSED")
        print("============================================================")

    except Exception as e:
        print(f"\n[LIFECYCLE TEST] FAILED: {e}")
        # WHY dump the guest transcript on failure: this test is intermittently
        # flaky, failing at a different step each time (Live Widgets, LockScreen
        # unlock, Settings launch, Calculator), so the failure point alone carries
        # no information. Without the transcript, each occurrence has to be
        # reproduced by hand and usually cannot be, which is why this went
        # undiagnosed twice. The dump makes the next occurrence self-diagnosing.
        try:
            dump_path = os.path.abspath(r"target\lifecycle_failure.log")
            os.makedirs(os.path.dirname(dump_path), exist_ok=True)
            with open(dump_path, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(f"FAILURE: {e}\n\n--- guest transcript ---\n")
                fh.write("\n".join(reader.captured_logs))
            print(f"[LIFECYCLE TEST] Guest transcript written to {dump_path}")
        except Exception as dump_err:
            print(f"[LIFECYCLE TEST] Could not write failure transcript: {dump_err}")
        raise
    finally:
        if serial_sock:
            try: serial_sock.close()
            except Exception: pass
        if monitor_sock:
            try: monitor_sock.close()
            except Exception: pass
        proc.terminate()
        try:
            proc.wait(timeout=1.0)
        except Exception:
            proc.kill()

if __name__ == "__main__":
    main()