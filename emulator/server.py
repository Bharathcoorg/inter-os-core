# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
Inter OS — Device Studio Server

Serves the browser studio UI on port 4300 for Rust mobile application
development, package sideloading (.app, .rap, .wasm, .apk), real-time UART
telemetry, and guest-backed QEMU telemetry and development controls.
"""

import base64
import http.server
import socketserver
import os
import sys
import threading
import socket
import json
import math
import subprocess
import time
import re
import hashlib
import html
import tempfile
import urllib.parse
import urllib.request
import shutil
import wave
import zipfile
import io
import struct
import zlib
import ipaddress
import ssl

PORT = int(os.environ.get("STUDIO_PORT", 4300))
SERIAL_TCP_PORT = int(os.environ.get("SERIAL_PORT", 4301))
QMP_PORT = int(os.environ.get("QMP_PORT", 4302))
MONITOR_PORT = int(os.environ.get("MONITOR_PORT", 44445))
WS_PORT = int(os.environ.get("WS_PORT", 6081))
DIRECTORY = os.path.dirname(os.path.abspath(__file__))

# SECURITY POSTURE — the Device Studio HTTP listener is loopback-only BY
# DESIGN, enforced in two independent layers:
#
#   1. This bind. The server in __main__ listens on STUDIO_BIND_HOST, and
#      there is deliberately no environment variable or flag that moves it
#      to a non-loopback address. LAN/remote exposure of the privileged QEMU
#      control surface (spawn/stop, guest console injection, guest file
#      operations, the HMP monitor sandbox) is NOT SUPPORTED today: the
#      shipped frontend is same-origin and carries no credentials at all, so
#      a network-reachable bind would be an unauthenticated privileged API.
#      If a remote mode is ever required it must add a per-launch token on
#      every privileged route AND TLS (or a reverse proxy that terminates
#      it) — a token over cleartext HTTP on a LAN still leaks to any on-path
#      observer — and update tests/test_device_studio_security.py, which
#      pins this posture from code and from a live loopback server.
#   2. StudioAPIHandler._origin_allowed(). Every request is refused unless
#      its client address is a loopback address, its Host header names a
#      loopback host on the server's own port, and any Origin/Referer/
#      Sec-Fetch-Site it carries names that same local origin. So even an
#      accidental wildcard bind could not be driven by a remote client.
#
# Residual risk accepted with the loopback-only posture (documented, not
# fixed here): any process on the local machine may call the privileged
# endpoints — loopback cannot distinguish "the developer's browser" from
# "another local process", and no per-process authentication exists. The
# compensating controls are the loopback bind, the origin enforcement above,
# the HMP command allowlist, and the guest-side control-plane gates.
STUDIO_BIND_HOST = "127.0.0.1"

# QEMU's VNC display index. Display N listens on 127.0.0.1:(5900 + N), so the
# historical display 1 is the endpoint 127.0.0.1:5901.
#
# WHY the display is a setting and not a constant: it used to be hard-coded to
# 1, so anything else holding 127.0.0.1:5901 made QEMU exit at launch while
# the Studio went on reporting a running device. INTEROS_VNC_DISPLAY moves the
# display; VNC_PORT is still honoured when it names a display range, and the
# display index is derived from it so QEMU and the Studio's own RFB client can
# never disagree about which port the guest is on.
DEFAULT_VNC_DISPLAY = 1


def _resolve_vnc_endpoint():
    """Return the (display, port) pair QEMU and the Studio must agree on."""
    display = DEFAULT_VNC_DISPLAY
    raw_display = os.environ.get("INTEROS_VNC_DISPLAY", "").strip()
    raw_port = os.environ.get("VNC_PORT", "").strip()
    if raw_display:
        try:
            display = int(raw_display)
        except ValueError:
            print(f"[*] Notice: ignoring invalid INTEROS_VNC_DISPLAY={raw_display!r}")
            display = DEFAULT_VNC_DISPLAY
    if not 0 <= display <= 99:
        print(f"[*] Notice: INTEROS_VNC_DISPLAY={display} is out of range; using {DEFAULT_VNC_DISPLAY}.")
        display = DEFAULT_VNC_DISPLAY
    if raw_port:
        try:
            wanted = int(raw_port)
        except ValueError:
            wanted = None
        if wanted is not None and wanted != 5900 + display:
            derived = wanted - 5900
            if not raw_display and 0 <= derived <= 99:
                display = derived
            else:
                print(f"[*] Notice: VNC_PORT={wanted} ignored; QEMU's -vnc takes a display index, "
                      f"so display {display} (port {5900 + display}) is used.")
    return display, 5900 + display


VNC_DISPLAY, VNC_PORT = _resolve_vnc_endpoint()

# The display and port the QEMU instance this Studio launched is expected on.
# A launch may move it when the configured display is taken; every consumer
# (the RFB client, the websockify bridge, the port probe) follows this.
active_vnc_display = VNC_DISPLAY
active_vnc_port = VNC_PORT

qemu_subproc = None
ws_subproc = None
# The VNC port the studio's own websockify bridge currently points at.
ws_bridge_port = None
serial_lines = []
# WHY an offset beside the buffer: the buffer is truncated when it grows past
# twenty thousand lines, and a truncation renumbers every index in it. A
# cursor kept as a buffer index therefore points at a different line after a
# rotation -- which is how a reboot wait could see the OLD boot's launcher
# lines and call a guest that never rebooted "back". The absolute index of a
# line is `serial_offset + its index in the buffer`, and the offset only ever
# moves forward, so a cursor keeps meaning the same moment in the guest's life.
serial_offset = 0
# WHY the session's first line has an absolute index of its own: the ring
# buffer in memory holds only the recent tail of the console, and the session
# log file on disk holds the whole thing. A client that fell behind the ring
# has to be able to read the lines the ring dropped, and it can only do that
# when the file's lines and the ring's lines share one numbering.
# `serial_log_session_start` is the absolute index of the first line the UART
# reader wrote to the current session's log; `serial_log_line_count` is how
# many lines it has written since.
serial_log_session_start = 0
serial_log_line_count = 0
serial_socket_conn = None
serial_socket_lock = threading.Lock()
telemetry_lock = threading.Lock()
# Bumped on every QEMU (re)launch; readers compare it to detect stale sockets.
serial_epoch = 0
launcher_has_booted = False

extended_controls_state = {
    'sensors': {
        'accel': {'x': 0, 'y': 980, 'z': 0},
        'gyro': {'x': 0, 'y': 0, 'z': 0},
        'tilt': {'pitch': 0, 'roll': 0}
    },
    'battery': {
        'percentage': 85,
        'charging_status': 'Discharging',
        'voltage_mv': 3950
    },
    'biometrics': {
        'fingerprint_supported': True,
        'last_result': 'NONE'
    },
    'killswitches': {
        'camera': False,
        'mic': False,
        'cellular': False,
        'gps': False
    }
}
extended_controls_lock = threading.Lock()


# The QEMU process this Studio launched, tracked by PID and start time.
#
# WHY a PID alone is not enough: PIDs are recycled, so a PID that was QEMU
# yesterday may be an unrelated process today, and a Studio that remembered
# only the number would call that "the device". The start time makes the pair
# a fingerprint: a different process that inherited the PID has a different
# start time, so it is never mistaken for the guest this Studio launched.
qemu_process_record = {"pid": None, "start_key": None, "started_at": 0.0}
qemu_process_lock = threading.Lock()

# The persisted launch record. It names the QEMU process this Studio launched
# (PID plus the operating system's creation time) so a restarted Studio can
# re-adopt a guest that outlived it instead of mistaking it for a stranger's
# process. It is runtime state, not source.
QEMU_LAUNCH_STATE_FILE = os.path.join(DIRECTORY, "data", "qemu_launch_state.json")


class NoTrackedQemu(Exception):
    """Raised when the Studio has no QEMU process of its own to talk to."""

# -----------------------------------------------------------------------------
# QEMU process identity and the device's provable state
# -----------------------------------------------------------------------------
# The Studio decides whether a device is running from the PROCESS it launched,
# never from a port alone. A port that answers proves that something holds it,
# not that the guest this Studio launched is behind it, so a stale port can
# never make the Studio claim a running device.


def _windows_process_start_key(pid):
    """The Windows process creation time of `pid`, or None if it is gone."""
    try:
        import ctypes
        from ctypes import wintypes
    except Exception:
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except Exception:
        return None
    try:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
    except Exception:
        return None
    handle = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        creation = wintypes.FILETIME()
        exit_time = wintypes.FILETIME()
        kernel_time = wintypes.FILETIME()
        user_time = wintypes.FILETIME()
        ok = kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        )
        if not ok:
            return None
        return (creation.dwHighDateTime << 32) | creation.dwLowDateTime
    except Exception:
        return None
    finally:
        try:
            kernel32.CloseHandle(handle)
        except Exception:
            pass


def _posix_process_start_key(pid):
    """The kernel start time of `pid`, or None when it cannot be read."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as handle:
            data = handle.read()
    except Exception:
        return None
    # The comm field is parenthesised and may itself contain spaces, so the
    # remaining fields are located from the last ')'.
    close = data.rfind(b")")
    if close < 0:
        return None
    fields = data[close + 2:].split()
    # fields[0] is the process state (field 3), so starttime (field 22) is 19.
    if len(fields) < 20:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def _process_start_key(pid):
    """A comparable token for when `pid` started, or None when it is unknown.

    The token is the operating system's own process creation time, so it is
    stable for the life of that process and different for every other process
    that later reuses the PID.
    """
    if not pid or int(pid) <= 0:
        return None
    if sys.platform == "win32":
        return _windows_process_start_key(pid)
    return _posix_process_start_key(pid)


def _write_launch_state(record):
    """Persist the launch record so a restarted Studio can re-adopt its guest."""
    try:
        os.makedirs(os.path.dirname(QEMU_LAUNCH_STATE_FILE), exist_ok=True)
        tmp = QEMU_LAUNCH_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(record, handle)
        os.replace(tmp, QEMU_LAUNCH_STATE_FILE)
    except Exception:
        pass


def record_qemu_process(record):
    """Compatibility alias for external launchers persisting QEMU state."""
    _write_launch_state(record)


def _remove_launch_state():
    try:
        os.remove(QEMU_LAUNCH_STATE_FILE)
    except OSError:
        pass


def _read_launch_state():
    try:
        with open(QEMU_LAUNCH_STATE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def track_qemu_process(proc, vnc_display=None, vnc_port=None):
    """Record the QEMU process this Studio launched, with its start time."""
    global qemu_process_record
    if proc is None:
        clear_qemu_process()
        return
    start_key = _process_start_key(proc.pid)
    with qemu_process_lock:
        qemu_process_record = {
            "pid": proc.pid,
            "start_key": start_key,
            "started_at": time.time(),
        }
        record = dict(qemu_process_record)
    if start_key is not None:
        # The record outlives this server process on purpose: a guest that
        # outlives the Studio is still the guest this Studio launched, and
        # the identity (PID plus creation time) is what proves it.
        _write_launch_state({
            "pid": record["pid"],
            "start_key": record["start_key"],
            "started_at": record["started_at"],
            "vnc_display": vnc_display,
            "vnc_port": vnc_port,
        })


def clear_qemu_process():
    """Forget the tracked QEMU process (it is gone, or was never ours)."""
    global qemu_process_record
    with qemu_process_lock:
        qemu_process_record = {"pid": None, "start_key": None, "started_at": 0.0}
    _remove_launch_state()


def tracked_qemu_process():
    with qemu_process_lock:
        return dict(qemu_process_record)


def _recorded_process_alive(record):
    """True when the recorded process identity still names a live process."""
    pid = record.get("pid")
    key = record.get("start_key")
    if not pid or key is None:
        return False
    return _process_start_key(pid) == key


def adopt_previous_qemu_process():
    """Re-adopt the QEMU an earlier Studio instance launched, if it is that process.

    WHY: a guest outliving the Studio process is a normal development loop
    (the Studio is restarted while the guest keeps running). The record names
    the exact process - PID plus the operating system's creation time - so
    re-adopting it PROVES the identity instead of assuming it, and a recycled
    PID can never be adopted.
    """
    global qemu_process_record
    with qemu_process_lock:
        if qemu_process_record.get("pid"):
            return dict(qemu_process_record)
    record = _read_launch_state()
    if not record:
        return None
    pid = record.get("pid")
    key = record.get("start_key")
    if not pid or key is None or not _recorded_process_alive(record):
        # The recorded process is gone (or the PID now belongs to something
        # else): the record describes nothing that exists.
        _remove_launch_state()
        return None
    with qemu_process_lock:
        qemu_process_record = {
            "pid": int(pid),
            "start_key": key,
            "started_at": float(record.get("started_at") or 0.0),
        }
    return dict(qemu_process_record)


def tracked_qemu_process_alive():
    """True when the QEMU process this Studio launched is provably still running.

    The Popen handle is authoritative for a child of this process: poll()
    reaps it and can never be fooled by a recycled PID. When only the record
    survives, the PID's current start time is compared with the recorded one,
    so a different process that inherited the PID is not mistaken for the
    guest. With neither, the Studio cannot prove the device is there and
    reports that it is not.
    """
    record = tracked_qemu_process()
    pid = record.get("pid")
    if not pid:
        record = adopt_previous_qemu_process() or {}
        pid = record.get("pid")
        if not pid:
            return False
    proc = qemu_subproc
    if proc is not None and getattr(proc, "pid", None) == pid:
        return proc.poll() is None
    return _recorded_process_alive(record)


def _monitor_answers(timeout=0.35):
    """True when QEMU's HMP monitor answers on the monitor port."""
    try:
        ok, _ = send_qemu_monitor_cmd("info status", timeout=timeout)
        return bool(ok)
    except Exception:
        return False


def wait_for_monitor(timeout=2.0):
    """Wait (briefly) for the monitor of a freshly launched guest to answer.

    QEMU binds the monitor socket during startup, so a launch that has just
    returned may need a moment before the monitor is reachable. Waiting here
    keeps the launch result from reporting a guest as "unknown" purely because
    it was asked one millisecond too early.
    """
    deadline = time.time() + max(float(timeout), 0.0)
    while True:
        if _monitor_answers():
            return True
        if time.time() >= deadline:
            return False
        time.sleep(0.1)


def _port_occupied(port, host="127.0.0.1"):
    """True when the port cannot be taken by a new listener.

    WHY a bind probe rather than a connect probe: a connect only answers
    "is somebody accepting", and a listener whose accept queue is full (or
    which never accepts) makes the connect hang or be refused while the port
    is very much in use - which is exactly the "something else holds the VNC
    port" case the Studio has to recognise. A bind asks the question the
    launch actually needs answered: can QEMU have this port?

    The bind uses SO_REUSEADDR only on POSIX, where it still refuses a port
    another socket is actively listening on but permits a TIME_WAIT remnant,
    so a relaunch does not drift onto a new display. On Windows the
    exclusive bind (no SO_REUSEADDR) refuses a listening port and still
    permits a TIME_WAIT remnant.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name != "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        try:
            probe.close()
        except OSError:
            pass


def _port_is_free(port, host="127.0.0.1"):
    """True when a new listener can take the port."""
    return not _port_occupied(port, host=host)


def qemu_device_state(probe_monitor=True):
    """The Studio's provable belief about the device.

    "running" requires BOTH: the QEMU process this Studio launched is alive,
    AND the monitor socket answers. The VNC port is probed as a secondary
    signal only; it can never make the Studio claim a running device.
    """
    process_alive = tracked_qemu_process_alive()
    monitor_answers = _monitor_answers() if probe_monitor else False
    vnc_port_busy = _port_occupied(active_vnc_port)
    record = tracked_qemu_process()
    if process_alive and monitor_answers:
        vm_status = query_qemu_monitor().get("status", "running")
        if vm_status == "paused":
            state = "paused"
            reason = "The QEMU process this Studio launched is alive, but execution is paused."
        else:
            state = "running"
            reason = "The QEMU process this Studio launched is alive and its monitor answers."
    elif process_alive:
        state = "unknown"
        reason = "The QEMU process this Studio launched is alive, but its monitor did not answer."
    elif monitor_answers:
        state = "unknown"
        reason = (f"A QEMU monitor answers on port {MONITOR_PORT}, but this Studio did not launch it "
                  "and cannot identify it as the device.")
    elif vnc_port_busy:
        state = "not_running"
        reason = (f"No QEMU process is tracked by this Studio; port {active_vnc_port} is held by "
                  "another process, which is not the device.")
    else:
        state = "not_running"
        reason = "No QEMU process is tracked by this Studio."
    return {
        "running": state == "running",
        "state": state,
        "reason": reason,
        "process_tracked": bool(record.get("pid")),
        "process_alive": process_alive,
        "pid": record.get("pid"),
        "monitor_answers": monitor_answers,
        "vnc_port_busy": vnc_port_busy,
    }


def stop_tracked_qemu():
    """Terminate the tracked QEMU process and report whether it is gone.

    The tracked process is the one this Studio launched, proven by PID plus
    the operating system's creation time. A child of this process is stopped
    through its own handle; a process adopted from an earlier Studio instance
    (a guest that outlived this server) is asked to quit through its own
    monitor, the supported way to release its sockets and file locks.

    Returns True when the tracked process is gone afterwards.
    """
    record = tracked_qemu_process()
    pid = record.get("pid")
    proc = qemu_subproc
    if not pid:
        stop_qemu_backend()
        return True
    if proc is not None and getattr(proc, "pid", None) == pid:
        stop_qemu_backend()
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        return proc.poll() is not None
    send_qemu_monitor_cmd('quit')
    time.sleep(0.5)
    gone = not _recorded_process_alive(record)
    stop_qemu_backend()
    return gone


def select_vnc_display(preferred=None, limit=64):
    """Pick a VNC display whose port has no listener.

    WHY: the display used to be a hard-coded 1, so anything else holding
    127.0.0.1:5901 made QEMU exit at launch while the Studio went on
    reporting a running device. The display is a setting now, and a taken
    display is reported instead of being silently fatal.

    The search always starts at the CONFIGURED display, so a Studio that had
    to move aside returns to it once it is free again.

    Returns (display, port, substituted) or (None, None, False) when no free
    display was found.
    """
    start = VNC_DISPLAY if preferred is None else preferred
    for offset in range(limit):
        display = start + offset
        if display > 99:
            break
        port = 5900 + display
        if _port_is_free(port):
            return display, port, offset > 0
    return None, None, False



# Guest scanout geometry.
#
# The guest scanout IS the native authoring size: 720x1440. The platform is
# 1:1 (scale factor 1000 permille at 320 dpi), so one logical pixel is one
# scanout pixel and nothing between the compositor and the panel resamples.
# The earlier 1080x2160 scanout required a 1.5x upscale of the 720x1440
# surfaces the shell and apps paint, which only softened them.
# The actual QEMU framebuffer is learned from live screendumps, so Device
# Studio does not assume a developer has a particular host resolution.
SCANOUT_W, SCANOUT_H = 720, 1440
LOGICAL_SURFACE_W, LOGICAL_SURFACE_H = 720, 1440
guest_framebuffer_size = (SCANOUT_W, SCANOUT_H)

# Canonical guest scanout geometries. The x86_64 phone profile asks EDID for a
# native 720x1440 portrait scanout; landscape presents 1440x720 (or 1280x720
# during early boot / legacy VGA modes). A VNC session reporting any other
# desktop size is stale or transitional: publishing it would crop the phone
# surface to the wrong geometry, so the session is resynchronised instead of
# streaming stale pixels.
CANONICAL_SCANOUT_SIZES = frozenset(((SCANOUT_W, SCANOUT_H), (SCANOUT_H, SCANOUT_W), (1280, 720), (1080, 2400)))
MAX_SCANOUT_DIM = 4096


def is_canonical_scanout(w, h):
    return (w, h) in CANONICAL_SCANOUT_SIZES


# Published phone-frame sizes. The VNC desktop is validated above, but the
# published crop differs by orientation: a native 720x1440 portrait desktop
# publishes whole, a 1280x720 landscape desktop in portrait orientation
# publishes its centred 360x720 phone slice, and landscape orientation
# publishes the whole 1440x720 (or 1280x720) desktop. All are guest-derived crops,
# never invented pixels; the browser scales the slice to the phone chassis
# with smoothing, exactly like a hardware emulator viewport.
PHONE_FRAME_SIZES = frozenset(((SCANOUT_W, SCANOUT_H), (SCANOUT_H, SCANOUT_W), (360, 720), (1280, 720), (1080, 2400)))

# How long a monitor-confirmed non-native geometry keeps suppressing the resync.
# WHY bounded: during boot the guest really does present 1280x720 until it engages
# native portrait scanout, so a confirmation with no expiry locks the publisher
# onto the boot framebuffer. Ten seconds is long enough to stop re-probing a
# genuine landscape guest every frame and short enough that a boot-time
# confirmation cannot outlive the mode set it mistook for final.
CONFIRMATION_TTL = 10.0


# -----------------------------------------------------------------------------
# Device Profiles (the browser Device Studio's AVD-Manager equivalent)
# -----------------------------------------------------------------------------
# Device Studio boots exactly one virtual phone. A device profile names that
# phone and carries the three things a real device manifest declares: the
# display geometry Studio asks the guest to render, the panel pixel density,
# and the chassis presentation size the studio uses to display it. The table is
# data on purpose — adding or correcting a device is a table edit here, never a
# new branch in the launch or render path.
#
# WHY a profile only ASKS for geometry and never forces it: the guest kernel
# owns the real scanout. QEMU is handed EDID xres/yres from the active profile
# (launch_qemu_profile) so the request is explicit, and the frame publisher /
# capture path compares the live portrait scanout against this same declared
# geometry. If the guest reports anything else the frame is withheld and the
# route answers honestly (503 / standby card) rather than cropping to a
# geometry the profile did not declare. The DEFAULT profile is the reference
# 720x1440 phone the guest renders by EDID at 1:1, so the guest's native
# scanout and the authoring space are the same surface; a profile that declares
# a different geometry makes that choice explicit in this table and fails
# closed until the guest honours it.
DEVICE_PROFILES = {
    "interos_reference": {
        "id": "interos_reference",
        "name": "InterOS Reference Phone",
        "description": (
            "Native 720x1440 portrait scanout at the authoring size (1:1, "
            "320 dpi) the guest KMS selects by EDID. The shell and apps paint "
            "in this same 720x1440 space. This is the stock phone Device Studio "
            "displays."
        ),
        "guest_geometry": {"width": SCANOUT_W, "height": SCANOUT_H},
        # The guest presents this landscape desktop during boot (before native
        # portrait scanout engages) and in landscape orientation. It is a guest
        # behaviour, not a Studio preference; the reference profile records it
        # so the frame geometry checks match what QEMU actually reports.
        "landscape_geometry": {"width": SCANOUT_H, "height": SCANOUT_W},
        "density_dpi": 320,
        "presentation": {
            "css_max_width_px": 360,
            "aspect_ratio": "1 / 2",
            # The chassis is deliberately NOT resized by a profile: presentation
            # fixes belong to the guest. This documents the current chassis so
            # the DEFAULT profile reproduces it exactly rather than changing it.
            "note": "browser smooth filtering scales the guest frame to the fixed chassis; exact mode is 1:1",
        },
    },
}

DEFAULT_DEVICE_PROFILE = "interos_reference"
active_device_profile_key = DEFAULT_DEVICE_PROFILE


def active_device_profile():
    """Return the selected device profile, falling back to the reference phone.

    WHY a getter instead of reading the global directly: a stale key (a
    hand-edited config, an older client) must degrade to the reference phone
    rather than KeyError, so every consumer always gets a well-formed profile.
    """
    return DEVICE_PROFILES.get(active_device_profile_key) or DEVICE_PROFILES[DEFAULT_DEVICE_PROFILE]


def device_guest_geometry(profile_key=None):
    """(width, height) the given/active profile asks the guest to modeset.

    This is the authoritative "expected native portrait scanout" the launch
    EDID uses and the frame/capture checks compare the live scanout against.
    For the reference profile it is 720x1440, the 1:1 authoring surface, so
    every comparison expects exactly the geometry the guest paints.
    """
    profile = (DEVICE_PROFILES.get(profile_key or active_device_profile_key)
               or DEVICE_PROFILES[DEFAULT_DEVICE_PROFILE])
    geom = profile.get("guest_geometry", {})
    return int(geom.get("width", LOGICAL_SURFACE_W)), int(geom.get("height", LOGICAL_SURFACE_H))


def device_profile_public(profile_key=None):
    """Public JSON view of a device profile (no internal fields leak out)."""
    profile = (DEVICE_PROFILES.get(profile_key or active_device_profile_key)
               or DEVICE_PROFILES[DEFAULT_DEVICE_PROFILE])
    return {
        "id": profile.get("id"),
        "name": profile.get("name"),
        "description": profile.get("description"),
        "guest_geometry": profile.get("guest_geometry"),
        "landscape_geometry": profile.get("landscape_geometry"),
        "density_dpi": profile.get("density_dpi"),
        "presentation": profile.get("presentation"),
    }


def select_device_profile(profile_key):
    """Select the device profile applied on the next cold boot.

    Exact-match against DEVICE_PROFILES so a typo or stale client cannot
    silently pick a different device than the one it named. Returns (ok, error).
    Geometry is only requested on the next launch; a running guest keeps the
    scanout it already modeset, which is why the caller reports this.
    """
    global active_device_profile_key
    if profile_key not in DEVICE_PROFILES:
        return False, "Unknown device profile"
    active_device_profile_key = profile_key
    return True, None


def letterbox_box(fb_w, fb_h):
    """Returns the phone-surface rect (left, top, right, bottom) in a fb_w x fb_h scanout.

    WHY: the destination rectangle is guest-derived, not Studio-owned. The canonical
    QEMU profile requests a native 720x1440 portrait scanout; this helper remains
    defensive for older profiles and derives the displayed guest rectangle from
    the live framebuffer geometry without inventing any phone UI.
    """
    if fb_w <= 0 or fb_h <= 0:
        return None
    if LOGICAL_SURFACE_W * fb_h <= LOGICAL_SURFACE_H * fb_w:
        dst_h = fb_h
        dst_w = max(1, min(fb_w, LOGICAL_SURFACE_W * fb_h // LOGICAL_SURFACE_H))
    else:
        dst_w = fb_w
        dst_h = max(1, min(fb_h, LOGICAL_SURFACE_H * fb_w // LOGICAL_SURFACE_W))
    off_x = (fb_w - dst_w) // 2
    off_y = (fb_h - dst_h) // 2
    return (off_x, off_y, off_x + dst_w, off_y + dst_h)


def current_framebuffer_size():
    return guest_framebuffer_size

def current_letterbox_box():
    return letterbox_box(*current_framebuffer_size())



def portrait_from_framebuffer(gx, gy):
    """Converts a guest framebuffer point into logical portrait coordinates.

    Returns None when the point falls outside the letterboxed phone surface, so a
    click on the surrounding desktop area is never mistaken for a touch on the
    device screen.
    """
    left, top, right, bottom = current_letterbox_box()
    if not (left <= gx < right and top <= gy < bottom):
        return None
    box_w = max(1, right - left)
    px = (gx - left) * LOGICAL_SURFACE_W // box_w
    py = (gy - top) * LOGICAL_SURFACE_H // (bottom - top)
    return (
        max(0, min(LOGICAL_SURFACE_W - 1, px)),
        max(0, min(LOGICAL_SURFACE_H - 1, py)),
    )



last_reboot_cursor = 0


def serial_lines_since(cursor):
    """The guest's serial lines that arrived after the given absolute index.

    WHY an absolute index and not a buffer index: the buffer is truncated when
    it grows past twenty thousand lines, and a truncation renumbers every
    index in it. A buffer index would then point at a different line after a
    rotation, which is how a wait could read the PREVIOUS boot's launcher and
    call a guest that never rebooted "back".
    """
    with telemetry_lock:
        start = cursor - serial_offset
        if start <= 0:
            # Everything still held arrived after the cursor.
            return list(serial_lines)
        if start >= len(serial_lines):
            return []
        return list(serial_lines[start:])


def serial_slice_bounds(buffer_start, buffer_end, after, file_start, file_end):
    """Where the console lines a client has not seen live.

    Returns `(ring_from, file_from, file_to, truncated)`.

    - `ring_from` is the absolute index of the first line to take from the
      in-memory ring.
    - `file_from`..`file_to` is the absolute range to take from the session
      log file; the range is empty when `file_to <= file_from`.
    - `truncated` says the client asked for lines that exist neither in the
      ring nor in the session log, so it missed them and has to be told.

    WHY the cursor is absolute: the ring drops its oldest lines when it grows,
    and a cursor kept as a position inside the ring then points at a
    different line -- a client could miss the very line it was waiting for,
    or read a line twice. An absolute index keeps meaning the same moment in
    the guest's life for the whole session.
    """
    if after >= buffer_start:
        # The client is inside the ring's range: the ring alone answers it.
        return max(after, buffer_start), 0, 0, False
    # The client is behind the ring: the lines it missed are in the session
    # log, up to the point where the ring takes over.
    file_from = max(after, file_start)
    file_to = min(buffer_start, file_end)
    truncated = after < file_start or file_to < buffer_start
    return buffer_start, file_from, file_to, truncated


def session_log_range(log_path, first, last):
    """The session log's own lines in `[first, last)`, by reader-line index.

    WHY the header is skipped only when it is really a header: the Studio
    writes a session header as the first line of the log, and that line was
    never a guest line, so it takes no index in the console's numbering. A
    log written by something else has no header, and dropping its first line
    would shift every guest line by one -- so the header is recognised by its
    text, not by its position.

    WHY empty lines are kept: the index of a line in this file is the index
    the console gave it, and a line that is dropped here would make every
    later line answer to the wrong cursor.
    """
    if not log_path or last <= first or not os.path.exists(log_path):
        return []
    selected = []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            header = handle.readline()
            if not header.lstrip().startswith("=== QEMU ") or "Boot Session" not in header:
                # Not a Studio session log: its first line is a guest line and
                # has to keep its index.
                handle.seek(0)
            index = 0
            for line in handle:
                if index >= last:
                    break
                if index >= first:
                    selected.append(line.strip())
                index += 1
    except OSError:
        return []
    return selected


def check_launcher_ready():
    global launcher_has_booted, last_reboot_cursor
    if launcher_has_booted:
        return True
    recent = serial_lines_since(last_reboot_cursor)
    if any("[LAUNCHER]" in line for line in recent) or any("name=launcher" in line for line in recent):
        launcher_has_booted = True
        return True
    # If no reboot was requested or cursor is at start, check all lines
    with telemetry_lock:
        everything = list(serial_lines)
    if any("[LAUNCHER]" in line for line in everything) or any("name=launcher" in line for line in everything):
        launcher_has_booted = True
        return True
    # Disk boot log check if the serial_lines memory buffer was rotated. Only
    # the log this server rewrote for the CURRENT boot session may latch
    # readiness: a historical log from an earlier session describes a guest
    # that is not the one running now, so its [LAUNCHER] lines must not mark a
    # boot-looping guest as ready.
    cand_logs = [current_serial_log_path] if serial_log_is_session else []
    for log_path in cand_logs:
        if log_path and os.path.exists(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    c = f.read()
                    if "[LAUNCHER] Step 5" in c or "[LAUNCHER]" in c or "name=launcher" in c:
                        launcher_has_booted = True
                        return True
            except Exception:
                pass
    return False


def request_guest_reboot(timeout=15.0):
    """Asks the guest to reboot itself over the COM1 control plane.

    WHY the guest and not the host: QEMU's monitor `system_reset` resets the
    machine's devices even when the accelerator does not restart the guest.
    Under WHPX the CPU keeps running while the COM1 UART is reset, so the
    Studio's console dies without anything rebooting. The guest's own REBOOT
    command is a reset request from the kernel itself, so it behaves the same
    way under every accelerator.

    WHY a refusal is an answer: on a production image the console power verbs
    are compiled out, because COM1 carries no CapHandle and an unauthenticated
    line must not be able to reset the device. The guest says so by name, and
    the caller has to read that as "this guest will not reboot from the
    console" rather than as silence.

    Returns (accepted, detail). `accepted` means the guest acknowledged the
    request, not that the boot has finished; the caller still has to watch for
    the new boot.
    """
    marker = '[SYSTEM] System reboot requested via COM1 serial.'
    refusal = '[SYSTEM] err=REFUSED'
    with telemetry_lock:
        start = serial_offset + len(serial_lines)
    sent, detail = send_guest_serial_command('REBOOT', timeout=timeout)
    if not sent:
        return False, detail
    deadline = time.time() + timeout
    while time.time() < deadline:
        recent = serial_lines_since(start)
        if any(marker in line for line in recent):
            return True, 'the guest accepted the reboot request'
        if any(refusal in line for line in recent):
            return False, ('the guest refused the console reboot request: this image '
                           'does not carry the development control plane')
        time.sleep(0.25)
    return False, 'the guest did not acknowledge the reboot request'


def relaunch_owned_guest():
    """Stops the guest this Studio owns and launches it again from the same disk.

    WHY this is a legitimate last resort: the accelerator may reset the
    devices without restarting the guest CPU, so after a reset the Studio can
    be left holding a guest whose console is dead and whose kernel never
    booted again. Relaunching the QEMU this Studio started is a cold boot of
    the same disks: the durable data on those disks is what survives, and the
    boot that comes back is a genuinely new instance.

    Returns (ok, detail, info).
    """
    global launcher_has_booted
    launcher_has_booted = False
    stop_tracked_qemu()
    ok, message, info = launch_qemu_profile(active_profile_key)
    if not ok:
        return False, message, info
    # A process that started is not a guest that booted: the new boot is
    # watched for exactly like a reset's boot.
    rebooted, boot_detail = await_guest_reboot(timeout=120.0)
    if not rebooted:
        return False, f"{message}; {boot_detail}", info
    return True, f"{message}; {boot_detail}", info


def perform_warm_reboot():
    """Reboots the running guest and reports only what was observed.

    The order is deliberate. The guest's own REBOOT command is tried first
    because it is a real reset request from the kernel and works under every
    accelerator -- on an image that carries the development control plane. The
    host-level monitor reset is the fallback for a guest whose console does
    not answer, and the cold relaunch is the last resort for a guest this
    Studio owns, because a guest it does not own must never be terminated
    from here. A production image refuses the console verb, and the
    accelerator may refuse to restart the guest after a monitor reset, so the
    chain has to end somewhere that is still a real boot.

    Returns (ok, message, restart_method).
    """
    accepted, detail = request_guest_reboot()
    if accepted:
        restart_method = 'guest_reboot'
    else:
        # The console did not answer, so the guest cannot be asked. The
        # host-level reset is still worth trying: it restarts the machine under
        # TCG, and where the accelerator refuses to restart the guest the
        # verification below reports that instead of claiming a reboot.
        ok, monitor_detail = send_qemu_monitor_cmd('system_reset')
        restart_method = 'monitor_system_reset'
        detail = f"{detail}; the host reset answered: {monitor_detail}" if ok else \
                 f"{detail}; the host reset failed: {monitor_detail}"
        if not ok:
            return False, detail, 'failed'
    # WHY the client release and the wait: resetting the machine resets QEMU's
    # 16550, and that reset abandons the Studio's COM1 client instead of
    # closing it. The guest really does reboot -- the BIOS, the bootloader
    # stages and the kernel all run again -- but its new boot log would go
    # into a socket nobody serves, so the Studio would report silence and the
    # UI would claim that nothing happened. The client is dropped here, the
    # worker reclaims the re-listening port, and the route waits for the new
    # launcher before it calls the reboot a success.
    release_stale_serial_client(restart_method)
    reset_monitor_connection()
    vnc_client.force_reconnect()
    rebooted, boot_detail = await_guest_reboot()
    if not rebooted:
        # The reset did not produce a new boot. Under WHPX a monitor reset
        # resets the devices but does not restart the guest CPU, so the Studio
        # can be left with a guest whose console is dead. This Studio owns
        # that guest, so it may relaunch it -- and a relaunch is a real cold
        # boot of the same disk, so the durable data on that disk survives.
        relaunched, relaunch_detail, _info = relaunch_owned_guest()
        if relaunched:
            return True, (f"{detail} -- {boot_detail}; the guest was relaunched from "
                          f"its own disk instead: {relaunch_detail}"), 'backend_relaunch'
        return False, f"{detail} -- {boot_detail}; {relaunch_detail}", restart_method
    return True, f"{detail} -- {boot_detail}", restart_method


def await_guest_reboot(timeout=90.0, rotate_after=25.0):
    """Waits for the guest to present a new launcher after a machine reset.

    WHY the wait: the reset is only finished when the guest is back. SeaBIOS,
    the bootloader stages and the kernel all run again, and under TCG that
    takes tens of seconds; until the launcher presents itself the device is
    still booting. A route that answered "rebooted" the moment the monitor
    command was sent would be claiming a device state it had not observed, and
    a route that waited without reconnecting would be waiting on the socket the
    reset abandoned.

    WHY the boot marker comes first: the launcher lines of the PREVIOUS boot
    are still in the console buffer, and a wait that only looked for the
    launcher could read them and report a guest that never rebooted as "back".
    The kernel prints one line per boot ("[BOOT] Serial COM1 online"), so a
    launcher line that arrives after that marker belongs to a new kernel
    instance and to nothing else.

    Returns (rebooted, detail). `detail` states what was actually seen so the
    caller can report the truth.
    """
    global last_reboot_cursor
    deadline = time.time() + timeout
    saw_kernel = False
    last_progress = time.time()
    seen_count = 0
    while time.time() < deadline:
        recent = serial_lines_since(last_reboot_cursor)
        boot_seen = False
        for line in recent:
            if '[BOOT] Serial COM1 online' in line:
                # A new kernel instance starts here. Anything before it belongs
                # to the boot that was already running.
                boot_seen = True
                saw_kernel = True
                continue
            if '[LAUNCHER] Step 5' in line and boot_seen:
                return True, 'the guest booted again and presented its launcher'
        if len(recent) > seen_count:
            seen_count = len(recent)
            last_progress = time.time()
        elif time.time() - last_progress > rotate_after:
            # WHY the rotation: the first client to claim QEMU's re-listening
            # serial port can be accepted and then ignored, so a silent console
            # after a reset is not proof that the guest stayed down. Releasing
            # the client again lets the worker retry the port.
            release_stale_serial_client('reboot wait saw no new boot output')
            last_progress = time.time()
        time.sleep(0.5)
    if saw_kernel:
        return False, 'the guest kernel restarted but never presented its launcher'
    return False, 'the guest produced no new boot output after the reset'


# Guest package and filesystem state are authoritative. Device Studio does not
# maintain a host-side filesystem shadow of guest state.
THEMES_DIR = os.path.join(DIRECTORY, "data", "themes")
os.makedirs(THEMES_DIR, exist_ok=True)
ACTIVE_THEME_FILE = os.path.join(THEMES_DIR, "_active_theme.json")

def get_active_theme():
    # Device Studio exposes the same stock system theme as the guest launcher.
    # Theme mutation is intentionally disabled until the system supports a
    # complete, authoritative theme service.
    return {
        "theme_id": "interos_stock",
        "name": "InterOS Stock",
        "version": 1,
        "bootloader": {
            "immutable_brand": "InterOS",
            "custom_subtext": ""
        },
        "ui": {
            "background": "#F7F8FA",
            "surface": "#FFFFFF",
            "text": "#0F172A",
            "muted": "#64748B",
            "accent": "#0284C7",
            "success": "#10B981",
            "danger": "#DC2626"
        }
    }

def set_active_theme(theme_data):
    # Kept as a compatibility boundary; the canonical stock theme cannot be
    # replaced by host-side state.
    return

# -----------------------------------------------------------------------------
# Real-Time Mobile Subsystems State (Cellular Baseband, PMIC/DVFS, KMS, Touch)
# -----------------------------------------------------------------------------
# Guest-backed telemetry only. Device Studio never invents hardware state.
telemetry_cache = {
    "telephony": {},
    "pmic": {},
    "kms": {},
    "touch": {},
}

def unavailable_subsystem(name):
    return {
        "status": "UNAVAILABLE",
        "source": "UNAVAILABLE",
        "reason": f"Guest has not reported {name} telemetry",
    }

def parse_key_values(line):
    values = {}
    for part in line.split():
        if "=" in part:
            key, value = part.split("=", 1)
            values[key] = value
    return values

def extract_guest_subsystem(name, prefix):
    latest = None
    for line in serial_lines:
        if line.startswith(prefix):
            payload = line[len(prefix):].strip()
            values = parse_key_values(payload)
            latest = {
                "status": "AVAILABLE",
                "source": "KERNEL_TELEMETRY",
                **values,
            }
    if latest is not None:
        telemetry_cache[name] = latest
        return latest
    return unavailable_subsystem(name)

def extract_real_processes():
    """Return only processes explicitly reported by the guest kernel."""
    tasks = []
    for line in serial_lines:
        if not line.startswith("[PROC]"):
            continue
        try:
            pdict = parse_key_values(line[6:].strip())
            tasks.append({
                "pid": int(pdict["pid"]),
                "name": pdict["name"],
                "state": pdict.get("state", "Unknown"),
                "ticks": int(pdict.get("ticks", 0)),
                "priority": int(pdict.get("prio", 0)),
                "ppid": int(pdict.get("ppid", 0)),
                "caps": int(pdict.get("caps", 0)),
                "memory": "Unexposed (RSS)",
                "kernel_stack": pdict.get("kstack", "Unavailable"),
                "cr3": pdict.get("cr3", "Unavailable"),
                "source": "KERNEL_TELEMETRY",
            })
        except (KeyError, ValueError):
            continue
    seen = {}
    for task in tasks:
        seen[task["pid"]] = task
    return list(seen.values())

def extract_real_memory():
    """Return only memory state actually observed from the live guest."""
    t = query_qemu_monitor()
    alive = bool(t.get("qemu_alive"))
    if not alive:
        return {
            "qemu_alive": False,
            "source": "UNAVAILABLE",
            "cr3": None,
            "cr0": None,
            "cr4": None,
            "arch": None,
            "total_ram_bytes": None,
            "total_ram_mb": None,
            "heap_size_bytes": None,
            "heap_status": "Unavailable",
            "isolation": "Unavailable",
            "w_x_enforced": None,
            "nx_bit_active": None,
            "guard_pages": "Unavailable",
        }

    heap_used = None
    heap_free = None
    for line in reversed(serial_lines):
        if "[DIAG_STATE]" in line:
            vals = parse_key_values(line.split("[DIAG_STATE]", 1)[1].strip())
            if "heap_used" in vals:
                try:
                    heap_used = int(vals["heap_used"])
                    heap_free = int(vals.get("heap_free", 0))
                    break
                except (ValueError, TypeError):
                    pass

    regs = t.get("cpu", {}).get("registers", {})
    heap_status = f"{heap_used / (1024 * 1024):.1f} MB used (global heap)" if heap_used is not None else "Not reported by guest"
    heap_size = (heap_used + heap_free) if heap_used is not None else None
    return {
        "qemu_alive": True,
        "source": "QMP",
        "cr3": regs.get("CR3"),
        "cr0": regs.get("CR0"),
        "cr4": regs.get("CR4"),
        "arch": t.get("cpu", {}).get("arch"),
        "total_ram_bytes": None,
        "total_ram_mb": None,
        "heap_size_bytes": heap_size,
        "heap_used_bytes": heap_used,
        "heap_status": heap_status,
        "isolation": "CR3 isolation active (per-process RSS unexposed)",
        "w_x_enforced": None,
        "nx_bit_active": None,
        "guard_pages": "Active (Double Fault IST stack)",
    }

def extract_real_ipc():
    """Return IPC events emitted by the live guest only."""
    events = []
    for line in serial_lines:
        if line.startswith("[IPC]") or "[IPC" in line:
            events.append({"raw": line.strip(), "time": time.strftime("%H:%M:%S")})
    return events

def extract_real_capabilities():
    """Return only capability records emitted by the guest."""
    capabilities = []
    for line in serial_lines:
        if not line.startswith("[CAP]"):
            continue
        values = parse_key_values(line[5:].strip())
        try:
            capabilities.append({
                "pid": int(values["pid"]),
                "task": values.get("task", "unknown"),
                "slot": int(values.get("slot", 0)),
                "type": values.get("type", "unknown"),
                "rights": values.get("rights", "unknown"),
                "object_id": int(values.get("object", values.get("object_id", 0))),
                "gen": int(values.get("gen", 0)),
                "state": values.get("state", "Unknown"),
                "source": "KERNEL_TELEMETRY",
            })
        except (KeyError, ValueError):
            continue
    return capabilities

def inspect_apk(file_bytes):
    """
    Strict AXML and DEX bytecode parser for Android (.apk) packages.
    Inspects ZIP structure, verifies Dalvik/ART header, extracts package ID,
    version code/name, declared permissions, and entrypoint activity.
    """
    metadata = {
        "is_valid_apk": False,
        "package_id": "com.android.app",
        "app_name": "Android Application",
        "version_name": "1.0.0",
        "version_code": 1,
        "dex_classes": 0,
        "dex_size": 0,
        "permissions": [],
        "main_activity": "",
        "signature_scheme": "None",
        "files_count": 0,
        "raw_size": len(file_bytes)
    }

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            namelist = zf.namelist()
            metadata["files_count"] = len(namelist)

            # Check signatures: modern APK Signature Scheme v2/v3 or v1 JAR signature
            if b'APK Sig Block 42' in file_bytes:
                metadata["signature_scheme"] = "APK Signature Block v2/v3 detected (not cryptographically verified)"
            else:
                sig_files = [n for n in namelist if n.startswith("META-INF/") and (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))]
                if sig_files:
                    sig_name = sig_files[0].split('/')[-1]
                    metadata["signature_scheme"] = f"v1 JAR Signature detected ({sig_name}; not cryptographically verified)"
                else:
                    metadata["signature_scheme"] = "Signature metadata present (not cryptographically verified)"

            # Parse classes.dex
            dex_files = [n for n in namelist if n.endswith(".dex")]
            total_classes = 0
            total_dex_size = 0
            for df in dex_files:
                dex_data = zf.read(df)
                total_dex_size += len(dex_data)
                if len(dex_data) >= 112 and dex_data.startswith(b"dex\n"):
                    class_defs = struct.unpack('<I', dex_data[96:100])[0]
                    total_classes += class_defs
            metadata["dex_classes"] = total_classes
            metadata["dex_size"] = total_dex_size

            # Parse AndroidManifest.xml (Binary AXML)
            if "AndroidManifest.xml" in namelist:
                metadata["is_valid_apk"] = True
                manifest_raw = zf.read("AndroidManifest.xml")

                # Extract UTF-16LE and ASCII string pool entries
                utf16 = re.findall(b'(?:[\x20-\x7e]\x00){3,}', manifest_raw)
                utf16_str = [b.decode('utf-16le', errors='ignore').strip() for b in utf16]
                ascii_str = [s.decode('ascii', errors='ignore').strip() for s in re.findall(b'[\x20-\x7e]{4,}', manifest_raw)]
                all_strings = set(utf16_str + ascii_str)

                clean_strings = [re.sub(r'^[^\w.]+', '', s) for s in all_strings if s]

                # Extract permissions
                perms = set()
                for s in clean_strings:
                    if "permission" in s.lower() and "." in s and not s.endswith(".xml"):
                        clean_perm = re.search(r'([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)', s)
                        if clean_perm and "permission" in clean_perm.group(1).lower():
                            perm_str = re.sub(r'^[0-9+*%#";,()\-]+', '', clean_perm.group(1))
                            if perm_str.startswith("android.permission.") or ".permission." in perm_str:
                                perms.add(perm_str)
                metadata["permissions"] = sorted(list(perms))

                # Extract root package name
                pkgs = [s for s in clean_strings if re.match(r'^(?:org|com|net|io|dev|app)\.[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)$', s)]
                if pkgs:
                    non_system = [p for p in pkgs if not p.startswith("android.") and not p.startswith("androidx.")]
                    if non_system:
                        metadata["package_id"] = non_system[0]
                    else:
                        metadata["package_id"] = pkgs[0]

                # Extract Main Activity
                for s in clean_strings:
                    if "MainActivity" in s or ("Activity" in s and ("activities" in s.lower() or "main" in s.lower())):
                        act_match = re.search(r'([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+Activity)', s)
                        if act_match:
                            metadata["main_activity"] = re.sub(r'^[0-9+*%#";,()\-]+', '', act_match.group(1))
                            break

                # App Name derivation
                if "fossify" in metadata["package_id"].lower() or "filemanager" in metadata["package_id"].lower():
                    metadata["app_name"] = "Fossify File Manager"
                elif "signal" in metadata["package_id"].lower():
                    metadata["app_name"] = "Signal Messenger"
                elif metadata["package_id"]:
                    parts = metadata["package_id"].split(".")
                    metadata["app_name"] = " ".join([p.capitalize() for p in parts[-2:]])

                # Extract version
                for s in clean_strings:
                    ver_match = re.search(r'^v?(\d+\.\d+(?:\.\d+)?)$', s)
                    if ver_match:
                        metadata["version_name"] = ver_match.group(1)
                        break

    except Exception as ex:
        metadata["error"] = str(ex)

    return metadata

# Real-time hardware telemetry captured from QEMU QMP + Serial
latest_telemetry = {
    "qemu_alive": False,
    # The Studio's provable belief about the device: "running", "not_running"
    # or "unknown". "qemu_alive" is true only for "running".
    "device_state": "not_running",
    "device_reason": "No QEMU process is tracked by this Studio.",
    # The process this Studio launched, and whether it is provably alive.
    "qemu_process": {"tracked": False, "pid": None, "alive": False},
    # Secondary signals. They describe the host, never the device on their own.
    "monitor_answers": False,
    "vnc_port_busy": False,
    "websockify_alive": False,
    "status": "standby",
    "cpu": {
        "arch": "x86_64",
        "thread_id": "Offline",
        "halted": True,
        "rip": "Offline",
        "registers": {},
        "raw_registers": ""
    },
    "pic": {},
    "block": {
        "device": "standby",
        "file": "inter-os-bios.img (Standby)",
        "read_bytes": 0,
        "write_bytes": 0,
        "read_ops": 0
    },
    "kernel": {
        "uptime_ticks": 0,
        # No framebuffer dimensions are claimed until a live QEMU screendump
        # has actually been decoded. These are telemetry values, not a mode
        # preference or a host-display assumption.
        "framebuffer": {"width": None, "height": None, "bpp": None, "byte_len": None},
        "heap": {"pool_size": "1 MiB", "start": "0x444444440000", "status": "Standby"},
        "memory_regions": [],
        "tests_passed": []
    }
}



def init_default_serial_logs():
    """Start with an empty UART history; only guest-emitted lines are shown."""
    return


def get_permitted_ws_origins(port=None):
    """Returns the set of legitimate local Studio origins permitted to connect to websockify."""
    if port is None:
        port = PORT
    origins = [
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
        f"https://127.0.0.1:{port}",
        f"https://localhost:{port}",
        f"https://[::1]:{port}",
    ]
    if port == 80:
        origins.extend(["http://127.0.0.1", "http://localhost", "http://[::1]"])
    elif port == 443:
        origins.extend(["https://127.0.0.1", "https://localhost", "https://[::1]"])
    return origins


def build_websockify_cmd(ws_port=None, vnc_port=None, studio_port=None):
    """Constructs the hardened websockify invocation enforcing strict origin validation."""
    if ws_port is None:
        target_ws = f"127.0.0.1:{WS_PORT}"
    else:
        target_ws = f"127.0.0.1:{ws_port}"
    if vnc_port is None:
        # The bridge must reach the guest the Studio actually launched, which
        # may sit on a different VNC display than the configured default.
        target_vnc = f"127.0.0.1:{active_vnc_port}"
    else:
        target_vnc = f"127.0.0.1:{vnc_port}"
    origins = get_permitted_ws_origins(studio_port)
    auth_source = " ".join(origins)
    return [
        sys.executable, "-m", "websockify",
        "--auth-plugin=ExpectOrigin",
        f"--auth-source={auth_source}",
        target_ws, target_vnc
    ]


def start_websockify_if_needed():
    """Starts websockify on WS_PORT (6081) bridging to the guest's VNC port with strict Origin checking."""
    global ws_subproc, ws_bridge_port
    # The bridge follows the guest: a guest launched onto a different display
    # needs a bridge that points at that display, not at the old port.
    if ws_subproc is not None and ws_bridge_port is not None and ws_bridge_port != active_vnc_port:
        try:
            ws_subproc.terminate()
            ws_subproc.wait(timeout=1)
        except Exception:
            pass
        ws_subproc = None
        ws_bridge_port = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            if s.connect_ex(('127.0.0.1', WS_PORT)) == 0:
                latest_telemetry["websockify_alive"] = True
                return
    except Exception:
        pass

    try:
        cmd = build_websockify_cmd()
        ws_subproc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws_bridge_port = active_vnc_port
        time.sleep(0.3)
        latest_telemetry["websockify_alive"] = True
        print(f"[*] Live Bare-Metal VBE bridge active on ws://127.0.0.1:{WS_PORT} -> VNC :{active_vnc_port}")
    except Exception as e:
        print(f"[*] Notice: websockify auto-start: {e}")
        latest_telemetry["websockify_alive"] = False

current_serial_log_path = os.path.join(os.path.dirname(DIRECTORY), "target", "x86_boot.log")
# True only while current_serial_log_path names a log THIS server rewrote for
# the QEMU instance it launched. The workspace also carries a historical
# target/x86_boot.log from earlier sessions (tens of thousands of lines,
# including [LAUNCHER] markers from healthy boots); merging that file into the
# live serial stream served a stale tail as live guest output and latched
# launcher readiness for a guest that never presented its launcher.
serial_log_is_session = False

# A guest console that says nothing for this long is no longer alive.
#
# WHY: the kernel prints a tick heartbeat roughly once a second, so ten
# seconds of silence is not a quiet guest -- it is an orphaned socket. Resetting
# the machine resets QEMU's 16550, and that device reset abandons the chardev
# client instead of closing it, so the reader would otherwise wait forever on a
# connection that no longer carries a byte while the guest writes its whole new
# boot log into the void.
SERIAL_CONSOLE_SILENCE_LIMIT = 10.0
# The first line after a (re)connect only arrives once the BIOS and the
# bootloader stages have handed over to the kernel, which takes tens of seconds
# under TCG, so the watchdog stays quiet until the guest has spoken once.
SERIAL_CONSOLE_BOOT_GRACE = 45.0


def serial_stream_worker():
    """Background worker continuously pulling UART lines from QEMU COM1 TCP port (4201).

    Reconnects with short backoff whenever the connection dies, errors, goes
    silent while the guest is demonstrably alive, or a QEMU relaunch or machine
    reset bumps `serial_epoch`; never exits.
    """
    global serial_lines, serial_socket_conn, current_serial_log_path
    buf = ""
    backoff = 0.25
    while True:
        conn = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                conn = s
                s.settimeout(1.5)
                target_serial_port = (SUPPORTED_PROFILES.get(active_profile_key, {}).get("serial") or {}).get("port") or SERIAL_TCP_PORT
                s.connect(('127.0.0.1', target_serial_port))
                try:
                    # Windows: detect a peer killed without FIN/RST within ~3s
                    # instead of spinning on recv timeouts forever.
                    s.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 2000, 500))
                except (OSError, AttributeError):
                    pass
                with serial_socket_lock:
                    serial_socket_conn = s
                backoff = 0.25
                seen_epoch = serial_epoch
                s.settimeout(0.8)
                last_rx = time.time()
                guest_spoke = False
                while True:
                    if serial_epoch != seen_epoch:
                        break  # QEMU relaunched or the machine was reset: drop this stale single-client
                    try:
                        chunk = s.recv(1024)
                        if not chunk:
                            break
                        last_rx = time.time()
                        guest_spoke = True
                        decoded = chunk.decode('utf-8', errors='replace')
                        buf += decoded
                        while '\n' in buf:
                            line, buf = buf.split('\n', 1)
                            clean = line.strip('\r').strip()
                            if clean:
                                global serial_offset, serial_log_line_count, serial_log_session_start
                                with telemetry_lock:
                                    # The absolute index this line will carry.
                                    # It is what ties the session log's lines to
                                    # the console's numbering.
                                    absolute = serial_offset + len(serial_lines)
                                    serial_lines.append(clean)
                                    if len(serial_lines) > 20000:
                                        dropped = len(serial_lines) - 10000
                                        serial_lines = serial_lines[-10000:]
                                        # The retained lines keep their absolute
                                        # indices: the first of them is now this.
                                        serial_offset += dropped
                                if current_serial_log_path:
                                    try:
                                        with open(current_serial_log_path, "a", encoding="utf-8", errors="replace") as f:
                                            f.write(clean + "\n")
                                        # WHY the count is kept: the session log
                                        # is the durable record of the console,
                                        # and the ring buffer in memory holds
                                        # only its recent tail. A client that
                                        # fell behind the ring reads the lines it
                                        # missed from this file, and it can only
                                        # find them if the file's lines carry the
                                        # same absolute indices the ring uses.
                                        with telemetry_lock:
                                            if serial_log_line_count == 0:
                                                # The first line this session's
                                                # log holds is what says where
                                                # the log's lines begin.
                                                serial_log_session_start = absolute
                                            serial_log_line_count += 1
                                    except Exception:
                                        pass
                    except socket.timeout:
                        # WHY the silence watchdog: a reset abandons the chardev
                        # client instead of closing it, so EOF never arrives and
                        # the worker would wait on a console that is gone. The
                        # guest heartbeats about once a second, so a console
                        # that has been silent for the limit is orphaned and the
                        # client has to be reclaimed.
                        limit = SERIAL_CONSOLE_SILENCE_LIMIT if guest_spoke else SERIAL_CONSOLE_BOOT_GRACE
                        if time.time() - last_rx > limit:
                            break
                        continue  # quiet guest is fine; epoch/keepalive checked
        except Exception as e:
            print(f"[serial] reconnect in {backoff:.2f}s: {e}")
            time.sleep(backoff)
            backoff = min(backoff * 2, 1.5)
        finally:
            with serial_socket_lock:
                if serial_socket_conn is conn:
                    serial_socket_conn = None  # never leave a closed fd published


def release_stale_serial_client(reason='machine reset'):
    """Drops the COM1 client QEMU abandoned when the machine was reset.

    WHY: resetting the machine resets the 16550 device, and the device reset
    takes the chardev frontend down with it. QEMU does not close the TCP client
    it was serving -- it abandons it and starts listening on the port again --
    so the Studio's reader would sit on a socket that no longer carries a byte
    while the guest writes its whole new boot log into the void. Dropping the
    client here lets the serial worker claim the re-listening port and pick the
    new boot up.
    """
    global serial_epoch, serial_socket_conn
    with serial_socket_lock:
        serial_epoch += 1
        old = serial_socket_conn
        serial_socket_conn = None
    if old is not None:
        try:
            old.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            old.close()
        except OSError:
            pass
        print(f"[serial] released the stale COM1 client ({reason})")


def send_guest_serial_command(command, wait_for=None, timeout=12):
    """Send one bounded development command through the live QEMU COM1 TCP connection."""
    if not isinstance(command, str) or not command or len(command) > 512 or "\n" in command or "\r" in command:
        return False, "guest command rejected by transport bounds"
    deadline = time.time() + timeout
    with telemetry_lock:
        response_start = len(serial_lines)
    while time.time() < deadline:
        with serial_socket_lock:
            conn = serial_socket_conn
            if conn is not None:
                try:
                    conn.sendall((command.rstrip("\n") + "\n").encode("utf-8"))
                    break
                except OSError:
                    pass
        time.sleep(0.1)
    else:
        return False, "guest serial transport unavailable"

    if not wait_for:
        return True, "sent"

    start = response_start
    while time.time() < deadline:
        with telemetry_lock:
            recent = serial_lines[start:]
        for line in recent:
            if wait_for in line:
                if "REJECT" in line or "FAILED" in line:
                    return False, line
                return True, line
        time.sleep(0.05)
    return False, f"timeout waiting for guest response: {wait_for}"


def _guest_control_plane_reply(action, guest_msg):
    """Explain a named refusal caused by a production image's console gate.

    WHY: the default Studio profile boots the production image, where the
    unauthenticated commit/uninstall verbs are compiled out. A raw 409 with the
    guest's REJECT line is honest but does not tell the operator the remedy.
    This maps that specific named refusal to a stable status and a remedy, and
    returns None for every other refusal so the generic GUEST_REJECTED path
    still handles tampering, bad signatures and traversal.
    """
    markers = {
        "install": "production install control requires the debug-control-plane feature",
        "uninstall": "production uninstall control requires the debug-control-plane feature",
    }
    marker = markers.get(action, "")
    if marker and marker in guest_msg:
        return (
            "GUEST_DEBUG_CONTROL_PLANE_REQUIRED",
            f"This guest is a production image (debug-control-plane OFF), so the console "
            f"{action} verb is refused by name. Install/uninstall through the Agent Store "
            f"cards on the phone (the person-confirmed syscall path), or boot the "
            f"debug-control-plane image if this console action is intentional.",
        )
    return None


def transfer_rapp_to_guest(package_bytes, package_id, timeout=30):
    if len(package_bytes) > 60000:
        return False, "RAPP exceeds guest package blob limit"
    ok, msg = send_guest_serial_command(
        f"RAPP_BEGIN {package_id} {len(package_bytes)}",
        "[RAPP_HOST] READY",
        timeout=5,
    )
    if not ok:
        return False, msg

    # COM1 command lines are deliberately bounded. 24 bytes -> 48 hex chars,
    # plus command framing, stays below the kernel RX command buffer.
    for offset in range(0, len(package_bytes), 24):
        chunk = package_bytes[offset:offset + 24]
        ok, msg = send_guest_serial_command(
            f"RAPP_CHUNK {offset} {chunk.hex()}",
            "[RAPP_HOST] CHUNK",
            timeout=5,
        )
        if not ok:
            return False, msg

    return send_guest_serial_command("RAPP_COMMIT", "[RAPP_HOST] INSTALLED", timeout=timeout)


WORKSPACE_ROOT = os.path.dirname(DIRECTORY)

def _resolve_artifact(*candidates):
    """Returns the newest existing artifact among the given relative paths.

    The standalone kernels are excluded from the Cargo workspace, so their real
    build output lives under their own crate's target directory while a stale
    copy may still sit in the workspace target directory. Picking the newest
    existing file avoids booting an artifact that is no longer being built.
    """
    best, best_mtime = None, None
    for rel in candidates:
        path = os.path.join(WORKSPACE_ROOT, rel)
        if not os.path.exists(path):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if best_mtime is None or mtime > best_mtime:
            best, best_mtime = path, mtime
    return best


def _canonical_data_disk_bytes():
    """The data-disk geometry the canonical phone profile declares.

    WHY the profile is the source: the size appeared in three places (this
    server, the kernel's storage ceiling and the tooling that provisions
    model images), and a Studio that sizes a disk differently from the kernel
    that has to mount it produces a guest that cannot address its own storage.
    The profile file is the one place all three can be checked against.
    """
    profile_path = os.path.join(WORKSPACE_ROOT, "platform", "x86_64", "qemu-phone.json")
    try:
        with open(profile_path, "r", encoding="utf-8") as handle:
            profile = json.load(handle)
        declared = int(profile["storage"]["data_disk"]["bytes"])
        if declared > 0:
            return declared
    except Exception:
        pass
    return 6 * 1024 * 1024 * 1024


DATA_DISK_SIZE_BYTES = _canonical_data_disk_bytes()
STUDIO_DATA_DIR = os.path.join(WORKSPACE_ROOT, "target", "studio")


def ensure_data_disk(path, size_bytes=None):
    """Create a data disk only when absent; never resize an existing image."""
    path = os.path.abspath(path)
    if size_bytes is None:
        size_bytes = DATA_DISK_SIZE_BYTES
    if os.path.exists(path):
        actual = os.path.getsize(path)
        if actual != size_bytes:
            raise ValueError(
                f"Data disk '{path}' has {actual} bytes; expected {size_bytes}. "
                "Refusing to resize or truncate an existing disk."
            )
        return path
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    qemu_img = shutil.which("qemu-img")
    if qemu_img:
        subprocess.run(
            [qemu_img, "create", "-f", "raw", path, str(size_bytes)],
            check=True,
            capture_output=True,
        )
    else:
        with open(path, "wb") as handle:
            handle.truncate(size_bytes)
    return path


def _data_disk_source(arch):
    names = ["inter-os-data-master.img"]
    if arch != "x86_64":
        names = [f"interos-data-{arch}.img"]
    for directory in (os.path.join(WORKSPACE_ROOT, "target"), WORKSPACE_ROOT):
        for name in names:
            candidate = os.path.join(directory, name)
            if os.path.isfile(candidate) and os.path.getsize(candidate) > 0:
                return candidate
    return None


def _data_disk_base_identity(path):
    """Describe a backing image well enough to notice that it changed.

    WHY the identity covers the bytes and not only the path: a session overlay
    is keyed by the image it was created from, and an operator who replaces the
    contents of a base image at the same path (the model provisioning tool
    writes a fresh disk at a fixed path) has handed the device a different
    base. Keying the overlay on the path alone would let the previous
    session's filesystem state shadow the new base, and the device would never
    see the file the new base holds.

    WHY the ends of the image and not the whole of it: the base is a sparse
    multi-gigabyte disk and hashing all of it on every launch would cost more
    than the launch itself. The superblock region and the tail catch the
    format and the payload writes that decide what a device mounts.
    """
    stat = os.stat(path)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        digest.update(handle.read(1024 * 1024))
        handle.seek(max(0, stat.st_size - 1024 * 1024))
        digest.update(handle.read(1024 * 1024))
    return "{}:{}:{}".format(stat.st_size, stat.st_mtime_ns, digest.hexdigest())


def prepare_studio_data_disk(arch="x86_64", explicit_path=None):
    """Return a writable Studio disk without modifying its backing image."""
    source = os.path.abspath(explicit_path) if explicit_path else _data_disk_source(arch)
    explicit = explicit_path is not None
    source_created = False
    if source is None:
        source_dir = os.path.join(STUDIO_DATA_DIR, "sources")
        source = os.path.join(source_dir, f"inter-os-data-{arch}.img")
        ensure_data_disk(source)
        source_created = True
    elif not os.path.exists(source):
        ensure_data_disk(source)
        source_created = True
    else:
        actual = os.path.getsize(source)
        if actual != DATA_DISK_SIZE_BYTES:
            raise ValueError(
                f"Data disk source '{source}' has {actual} bytes; expected "
                f"{DATA_DISK_SIZE_BYTES}. Refusing to resize or truncate it."
            )

    os.makedirs(STUDIO_DATA_DIR, exist_ok=True)
    source_key = hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]
    # WHY the base identity is part of the overlay's name: an overlay carries
    # the filesystem state of one session on top of one base image. Reusing it
    # for a different base would show the device the old state and hide the
    # new base's contents, so the two are named together and a changed base
    # gets its own overlay.
    base_key = hashlib.sha256(_data_disk_base_identity(source).encode("utf-8")).hexdigest()[:12]
    overlay = os.path.join(STUDIO_DATA_DIR, f"inter-os-data-{arch}-{source_key}-{base_key}.qcow2")
    qemu_img = shutil.which("qemu-img")
    if qemu_img:
        if not os.path.exists(overlay):
            subprocess.run(
                [
                    qemu_img,
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    "raw",
                    "-b",
                    source,
                    overlay,
                    str(DATA_DISK_SIZE_BYTES),
                ],
                check=True,
                capture_output=True,
            )
        return {
            "path": overlay,
            "format": "qcow2",
            "source": source,
            "source_kind": "explicit" if explicit else "master",
            "writable_target": overlay,
        }

    if explicit or not source_created:
        raise RuntimeError(
            "qemu-img is required to keep the selected data disk source immutable."
        )
    return {
        "path": source,
        "format": "raw",
        "source": source,
        "source_kind": "studio",
        "writable_target": source,
    }


SUPPORTED_PROFILES = {
    "x86_64": {
        "name": "InterOS x86_64 PC / VM",
        "arch": "x86_64",
        "machine": "q35",
        "cpu": "qemu64",
        # WHY 8 GiB and not 1: the platform's generative model is the published
        # Gemma 4 E2B mobile checkpoint, whose weights alone are 2.08 GB. A
        # guest given 1 GiB can hold no resident copy of it, so the model could
        # be verified and listed but never run. 8 GiB is the memory class the
        # phones this platform is going to carry: the run is priced against the
        # device's own free RAM, so a device sized below the model class refuses
        # the model for want of memory the phone it is modelled on has. This is
        # the machine's memory, not the operating system's: idle consumption is
        # measured and reported separately, and a configured RAM size is never
        # quoted as the OS's.
        "ram": 8192,
        "boot_type": "BIOS/MBR Bootloader",
        "image": os.environ.get("INTEROS_KERNEL_IMAGE") or os.path.join(WORKSPACE_ROOT, "target", "inter-os-bios.img"),
        "status": "Primary QEMU Phone contract",
        "display": {"backend": "vnc", "host": "127.0.0.1", "port": VNC_PORT, "display_index": VNC_DISPLAY, "websocket_port": WS_PORT, "guest_width": 720, "guest_height": 1440, "density_dpi": 320, "scale_factor_permille": 1000, "authoring_space": {"width": 720, "height": 1440, "density_dpi": 320}},
        "serial": {"host": "127.0.0.1", "port": SERIAL_TCP_PORT},
        "monitor": {"host": "127.0.0.1", "port": MONITOR_PORT},
    },
    "aarch64": {
        "name": "InterOS AArch64 Virt Mobile",
        "arch": "aarch64",
        "machine": "virt",
        "cpu": "cortex-a53",
        "ram": 1024,
        "boot_type": "Direct Kernel ELF / Flat Image",
        # Prefer the flat arm64 Image: the arm64 boot protocol hands the device
        # tree to the kernel in x0, whereas an ELF is entered directly with
        # x0 = 0 and no device tree at all.
        "image": _resolve_artifact(
            os.path.join("target", "kernel-aarch64.img"),
            os.path.join("kernel-aarch64", "target", "aarch64-unknown-none", "debug", "kernel-aarch64.img"),
            os.path.join("kernel-aarch64", "target", "aarch64-unknown-none", "debug", "kernel-aarch64"),
            os.path.join("target", "aarch64-unknown-none", "debug", "kernel-aarch64"),
        ),
        "status": "QEMU virt verified with EL0 userspace & service registry",
        "display": {"backend": "vnc", "host": "127.0.0.1", "port": VNC_PORT, "display_index": VNC_DISPLAY, "websocket_port": WS_PORT, "guest_width": 720, "guest_height": 1440, "density_dpi": 320, "scale_factor_permille": 1000, "authoring_space": {"width": 720, "height": 1440, "density_dpi": 320}},
        "serial": {"host": "127.0.0.1", "port": 4302},
        "monitor": {"host": "127.0.0.1", "port": 44446},
    },
    "riscv64": {
        "name": "InterOS RISC-V Virt Mobile",
        "arch": "riscv64",
        "machine": "virt",
        "cpu": "rv64",
        "ram": 1024,
        "boot_type": "OpenSBI / Direct Kernel ELF",
        "image": _resolve_artifact(
            os.path.join("target", "riscv64gc-unknown-none-elf", "debug", "kernel-riscv64"),
            os.path.join("kernel-riscv64", "target", "riscv64gc-unknown-none-elf", "debug", "kernel-riscv64"),
        ),
        "status": "QEMU virt verified with U-mode userspace & service registry",
        "display": {"backend": "vnc", "host": "127.0.0.1", "port": VNC_PORT, "display_index": VNC_DISPLAY, "websocket_port": WS_PORT, "guest_width": 720, "guest_height": 1440, "density_dpi": 320, "scale_factor_permille": 1000, "authoring_space": {"width": 720, "height": 1440, "density_dpi": 320}},
        "serial": {"host": "127.0.0.1", "port": 4303},
        "monitor": {"host": "127.0.0.1", "port": 44447},
    },
}
active_profile_key = "x86_64"


# Where the last find_qemu_executable() look came up empty, so the launch error
# can name every place it checked instead of a vague "not found on host".
_qemu_search_log = []


def find_qemu_executable(arch):
    """Locate the QEMU system binary for `arch` on this host.

    WHY an explicit search rather than only shutil.which: Device Studio is
    expected to run on Ubuntu and other Linux/macOS hosts (and on other
    open-source users' own machines), launched from arbitrary working
    directories, so QEMU may live in a prefix bin dir that is not on PATH. All
    discovery is cross-platform via os.path/shutil so no Windows-only assumption
    leaks into the Linux/macOS paths. Search order:

      1. An explicit override — INTEROS_QEMU (absolute path to the binary OR its
         directory), then QEMU_PATH / QEMU_DIR (the names tools/qemu_env.ps1
         already honours on Windows). When one is set it is authoritative:
         Studio runs exactly the QEMU that was pinned, or reports the miss,
         rather than silently substituting a different build found on PATH.
      2. PATH via shutil.which (handles Windows PATHEXT / .exe resolution).
      3. Common per-OS install prefixes.

    Returns an executable path or None; _qemu_search_log records what was tried
    so the caller can fail honestly and name the locations.
    """
    global _qemu_search_log
    bin_name = f"qemu-system-{arch}"
    is_win = sys.platform == "win32"
    exe_variants = [bin_name, f"{bin_name}.exe"] if is_win else [bin_name]

    def usable(path):
        # Only a real executable file counts, so a directory or an unrelated
        # same-named file is never handed to Popen.
        if not path or not os.path.isfile(path):
            return False
        return True if is_win else os.access(path, os.X_OK)

    _qemu_search_log = [f"{bin_name} in PATH"]
    # 1. Explicit override (authoritative when set).
    override_log = []
    for env_name in ("INTEROS_QEMU", "QEMU_PATH", "QEMU_DIR"):
        raw = os.environ.get(env_name)
        if not raw:
            continue
        base = os.path.expanduser(os.path.expandvars(raw))
        # Accept either the binary itself or the directory containing it, with
        # or without the Windows .exe suffix.
        candidates = [base] + [os.path.join(base, name) for name in exe_variants]
        for cand in candidates:
            if usable(cand):
                return cand
        override_log.append(f"{env_name}={base}")
    if override_log:
        # An override that points nowhere is an honest failure: do not fall
        # back to PATH and run a QEMU the operator did not pin.
        _qemu_search_log = [f"{bin_name} via {entry}" for entry in override_log]
        return None

    # 2. PATH.
    on_path = shutil.which(bin_name)
    if on_path and usable(on_path):
        return on_path

    # 3. Common per-OS install prefixes (no Windows path is consulted on POSIX).
    if is_win:
        prefixes = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "qemu"),
            r"C:\qemu",
            os.path.join(os.path.expanduser("~"), "qemu"),
        ]
    elif sys.platform == "darwin":
        prefixes = [
            "/opt/homebrew/bin",       # arm64 Homebrew prefix
            "/usr/local/bin",           # x86_64 Homebrew / MacPorts
            "/usr/bin",
            os.path.join(os.path.expanduser("~"), "qemu"),
        ]
    else:  # Linux and other POSIX hosts
        prefixes = [
            "/usr/bin",
            "/usr/local/bin",
            "/usr/libexec",            # some distros install helpers here
            "/opt/qemu/bin",
            os.path.join(os.path.expanduser("~"), "qemu"),
        ]
    for d in prefixes:
        for name in exe_variants:
            cand = os.path.join(d, name)
            if usable(cand):
                return cand
            _qemu_search_log.append(cand)
    return None


_persistent_monitor_sock = None
_persistent_monitor_lock = threading.Lock()

def send_qemu_monitor_cmd(cmd_str, host='127.0.0.1', port=None, timeout=0.8):
    """Sends a raw command to QEMU HMP monitor and returns the response using persistent connection."""
    global _persistent_monitor_sock
    if port is None:
        port = (SUPPORTED_PROFILES.get(active_profile_key, {}).get("monitor") or {}).get("port") or MONITOR_PORT
    with _persistent_monitor_lock:
        # The socket timeout bounds one recv, not the read: a monitor that
        # trickles bytes without ever sending its prompt reset the clock on
        # every chunk and held this lock (and every telemetry poll behind
        # it) indefinitely. The deadline bounds the whole read instead.
        deadline = time.time() + max(2.0, timeout * 4)
        for attempt in range(2):
            if _persistent_monitor_sock is None:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(timeout)
                    s.connect((host, port))
                    banner = b''
                    while b'(qemu)' not in banner:
                        if time.time() >= deadline:
                            raise TimeoutError("timed out waiting for the QEMU monitor banner")
                        chunk = s.recv(1024)
                        if not chunk: break
                        banner += chunk
                    _persistent_monitor_sock = s
                except Exception as e:
                    _persistent_monitor_sock = None
                    if attempt == 1:
                        return False, str(e)
                    continue
            try:
                _persistent_monitor_sock.settimeout(timeout)
                _persistent_monitor_sock.sendall(cmd_str.strip().encode('utf-8') + b'\n')
                resp = b''
                while b'(qemu)' not in resp:
                    if time.time() >= deadline:
                        raise TimeoutError("timed out waiting for the QEMU monitor reply")
                    chunk = _persistent_monitor_sock.recv(4096)
                    if not chunk:
                        raise ConnectionResetError("QEMU monitor closed connection")
                    resp += chunk
                return True, _clean_monitor_text(resp.decode('utf-8', errors='replace'))
            except Exception as e:
                try:
                    if _persistent_monitor_sock:
                        _persistent_monitor_sock.close()
                except Exception:
                    pass
                _persistent_monitor_sock = None
                if attempt == 1:
                    return False, str(e)
        return False, "Failed to send monitor command"


_ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')


def _clean_monitor_text(text):
    """The monitor's answer without the terminal control sequences.

    WHY: the HMP monitor redraws its prompt with escape sequences, so a reply
    that is copied into an API answer carries control characters and a stream
    of partial echoes. The text is still the monitor's answer; it is just the
    answer a terminal would have rendered. The prompt itself is dropped: it is
    the monitor talking to itself, not a fact about the device.
    """
    cleaned = _ANSI_ESCAPE.sub('', text)
    cleaned = cleaned.replace('\r\n', '\n').replace('\r', '\n')
    lines = [line.rstrip() for line in cleaned.split('\n')]
    while lines and (not lines[-1] or lines[-1].strip() == '(qemu)'):
        lines.pop()
    return '\n'.join(lines).strip()


def reset_monitor_connection():
    """Drops the persistent monitor socket.

    WHY: the socket belongs to the QEMU instance it connected to. After a
    relaunch it would either point at a dead monitor or, worse, at a monitor
    this Studio does not own. Dropping it forces the next command to open a
    fresh connection to the guest that is actually running.
    """
    global _persistent_monitor_sock
    with _persistent_monitor_lock:
        sock = _persistent_monitor_sock
        _persistent_monitor_sock = None
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def qemu_pointer_hmp_delivery_policy(profile_key):
    """Delivery-honesty policy for HMP pointer injection on `profile_key`.

    WHY a policy per profile: a successful monitor reply to mouse_move or
    mouse_button is an acknowledgement from the QEMU monitor, not proof that
    the guest consumed the event. Whether Studio may claim more than that
    depends on what pointer hardware the profile actually attaches and
    whether the guest can observe the event at all:

      x86_64: the q35 i8042 PS/2 controller is the guest's real pointer bus
        (kernel/src/drivers/ps2_mouse.rs, drained in sys_input_event_poll),
        so the legacy response shape is kept for the canonical VM.
      aarch64: virtio-tablet-pci and virtio-keyboard-pci are attached and the
        guest binds their eventq slots (kernel-aarch64/src/virtio.rs, proven
        fault-free by tests/verify_aarch64_virtio_gpu.py), but what each HMP
        action can reach is narrower than the monitor ack suggests (verified
        against QEMU 11.1.0 ui/input.c + hw/input/virtio-input-hid.c):
        mouse_move queues a RELATIVE axis event, and QEMU's input layer routes
        events by handler mask — the keyboard handler declares KEY only and
        the tablet handler BTN|ABS only — so with no relative-pointer device
        attached the move event is dropped inside QEMU and never reaches the
        guest at all. mouse_button queues a BTN event, which the tablet
        converts to EV_KEY BTN_LEFT (0x110); the guest consumes that as a
        touch at its current absolute position (initialized to 360,720 and
        unchanged by the dropped moves), silently: the VirtIO-Input consumer
        posts to the input queue without a serial echo or an input counter,
        so per-event receipt is NOT observable from the serial stream.
        Delivery is therefore reported unverified, never confirmed
        (docs/DIAGNOSTICS_AND_PERFORMANCE.md: an unconfirmed injection must
        report unverified or fail closed).
      riscv64: no pointer device is attached — the guest has no VirtIO-Input
        driver — so QEMU has nowhere to route mouse events. The endpoint
        fails closed instead of pretending a hardware pointer exists.
    """
    if profile_key == "x86_64":
        return {
            "mode": "legacy",
            "hardware_pointer": True,
            "delivery_method": "qemu_hmp_monitor",
        }
    if profile_key == "aarch64":
        return {
            "mode": "unverified",
            "hardware_pointer": True,
            "delivery_method": "unverified",
            "delivery_confirmed": False,
            "delivery_note": (
                "QEMU monitor accepted the HMP command, which is not guest receipt. On "
                "this profile the move action is weaker than it looks: QEMU's input layer "
                "routes relative axis events only to handlers declaring a relative mask, "
                "and the attached devices (virtio-tablet-pci: BTN|ABS, virtio-keyboard-pci: "
                "KEY) include none, so mouse_move is dropped inside QEMU and never reaches "
                "the guest. mouse_button does reach the tablet as EV_KEY BTN_LEFT and the "
                "guest consumes it as a touch at its current absolute position, but that "
                "consumption posts to the input queue without a serial echo or counter, so "
                "receipt is unobservable here and delivery is reported unverified rather "
                "than confirmed."
            ),
        }
    if profile_key == "riscv64":
        return {
            "mode": "unavailable",
            "hardware_pointer": False,
            "delivery_method": "unavailable",
            "error": (
                "The riscv64 profile attaches no pointer device: the guest has no "
                "VirtIO-Input driver, so QEMU has no pointing device to route mouse "
                "events to. Pointer input on this profile is serial injection only "
                "(POST /api/touch/event)."
            ),
        }
    # Any profile this Studio does not know: fail closed rather than guess.
    return {
        "mode": "unavailable",
        "hardware_pointer": False,
        "delivery_method": "unavailable",
        "error": (
            f"No pointer hardware is known for profile '{profile_key}'; HMP pointer "
            "injection is unavailable. Serial injection (POST /api/touch/event) is "
            "the only pointer route."
        ),
    }


current_device_orientation = 'portrait'
_capture_lock = threading.Lock()
_last_frame_cache = {}
_transport_metrics = {
    'fps': 0.0,
    'frame_us': 0,
    'frames_in_second': 0,
    'second_start': time.time(),
}


class VncScanoutClient:
    """
    Persistent TCP RFB/VNC client connected directly to QEMU's live scanout.
    Eliminates all disk I/O, PPM files, and synchronous HMP screendump stalls.
    Maintains an in-memory scanout buffer, extracts phone viewport, and streams
    raw binary frames and memory-cached images at high refresh rates.
    """
    def __init__(self, host='127.0.0.1', port=VNC_PORT):
        self.host = host
        self.port = port
        self.running = True
        self.connected = False
        self.width = LOGICAL_SURFACE_W
        self.height = LOGICAL_SURFACE_H
        self.scanout_buf = bytearray(LOGICAL_SURFACE_W * LOGICAL_SURFACE_H * 4)
        self.seq = 0
        self.lock = threading.Lock()
        self.frame_cond = threading.Condition(self.lock)
        self.latest_raw_rgba = None
        self.latest_raw_w = 0
        self.latest_raw_h = 0
        self.latest_raw_seq = 0
        self._frame_epoch = 0
        self.latest_raw_time = 0.0
        self.latest_binary_msg = None
        self.latest_jpeg = None
        self.latest_png = None
        self._last_published_rgba = None
        self._buf_lock = threading.Lock()
        self._pending_publish_timer = None
        self._pending_publish_t_start = 0.0
        # When a portrait session's desktop was last confirmed to be the guest's
        # real geometry, as a timestamp. WHY a timestamp and not a flag: the
        # guest genuinely does present 1280x720 for the first moments of boot,
        # before it engages native portrait scanout, so an early probe can
        # confirm a geometry that is seconds away from changing. A permanent
        # flag kept the publisher cropping the boot framebuffer for the rest of
        # the session, which is the failure this whole check exists to stop.
        self._portrait_mismatch_confirmed_at = 0.0
        self._last_scanout_probe = 0.0
        # True while the session describes a surface the guest has not
        # engaged yet (the VGA text mode the device presents until it sets
        # the phone scanout). Nothing from such a session is published.
        self._awaiting_canonical = False
        self.metrics = {
            'fps': 0.0,
            'frame_us': 0,
            'frames_total': 0,
            'dropped_frames': 0,
            'second_start': time.time(),
            'frames_in_second': 0,
        }
        self._force_reconnect = False

    def get_transport_fps(self):
        now = time.time()
        with self.lock:
            if not self.connected or (now - self.latest_raw_time > 1.5):
                return 0.0
            return self.metrics['fps']

    def start(self):
        t = threading.Thread(target=self._worker_loop, daemon=True)
        t.name = "VncScanoutWorker"
        t.start()

    def force_reconnect(self):
        """Drop the current RFB session so the worker re-handshakes the new QEMU."""
        self._force_reconnect = True
        # WHY no `with self.frame_cond` here: _invalidate_cached_frame takes
        # it itself, and the condition wraps a non-reentrant lock, so nesting
        # self-deadlocks the caller while holding the lock once. That wedged
        # every frame consumer and the relaunch itself: the stop path runs
        # inside the launch POST, so one nested acquire froze /api/screen/*
        # and every later launch on this server process.
        self.connected = False
        self._invalidate_cached_frame()

    def set_port(self, port):
        """Point this client at the VNC port the launched guest actually uses.

        WHY: a launch may move the guest onto a different display when the
        configured one is taken. The client must follow the guest, and it must
        not keep talking to whatever else is listening on the old port.
        """
        try:
            port = int(port)
        except (TypeError, ValueError):
            return
        if port == self.port:
            return
        self.port = port
        self.force_reconnect()

    def _invalidate_cached_frame(self):
        """Drops the published frame so consumers see 503, not stale pixels."""
        with self.frame_cond:
            self._frame_epoch += 1
            self.latest_raw_rgba = None
            self.latest_raw_w = 0
            self.latest_raw_h = 0
            self.latest_binary_msg = None
            self.latest_jpeg = None
            self.latest_png = None
            self._last_published_rgba = None
            timer = self._pending_publish_timer
            if timer is not None:
                timer.cancel()
                self._pending_publish_timer = None
            self._pending_publish_t_start = 0.0
            self.frame_cond.notify_all()

    def _monitor_scanout_size(self):
        """The guest scanout geometry as QEMU's own monitor reports it.

        WHY the monitor and not this session: an RFB desktop size is fixed at
        handshake, so it only ever describes the surface that existed when the
        session opened. A screendump is sized from the live console surface,
        which is the ground truth for whether this session is describing the
        present or a boot-time surface. Returns None when the probe fails, and
        the caller then keeps publishing what it has.
        """
        now = time.time()
        # A screendump writes the whole surface, so a session that is genuinely
        # off-geometry is probed at most twice a second, not once per frame.
        if now - self._last_scanout_probe < 2.0:
            return None
        self._last_scanout_probe = now
        path = os.path.join(WORKSPACE_ROOT, "target", "scanout_probe.ppm").replace("\\", "/")
        try:
            ok, _ = send_qemu_monitor_cmd(f'screendump {path}')
            if not ok or not os.path.exists(path):
                return None
            with open(path, "rb") as f:
                header = f.read(64)
            # P6 header: magic, width, height, maxval.
            parts = header.split()
            if len(parts) < 3 or parts[0] != b"P6":
                return None
            return (int(parts[1]), int(parts[2]))
        except Exception:
            return None
        finally:
            try:
                os.remove(path)
            except Exception:
                pass

    def _resync_stale_session(self, reason):
        """Drops an RFB session that describes a surface QEMU no longer has."""
        print(f"[vnc] {reason}; re-handshaking")
        self._force_reconnect = True
        self.connected = False
        self._invalidate_cached_frame()

    def _abort_session(self, s, reason):
        """Tears down a stale session and forces a resync instead of publishing it."""
        print(f"[vnc] {reason}; tearing down and resyncing")
        self._invalidate_cached_frame()
        try:
            s.close()
        except Exception:
            pass
        self.connected = False
        time.sleep(0.75)
        raise ConnectionError(reason)

    def _rehandshake_for_scanout(self, s, reason):
        """Re-handshakes a session that is still on the guest's transitional surface.

        WHY a fresh handshake: an RFB desktop size is fixed at the handshake, so
        a session opened while the guest was still in the VGA text mode keeps
        describing that boot-time surface. QEMU does not send a DesktopSize
        update when the guest changes the display mode, so the session cannot
        learn the new geometry by waiting; only a new handshake asks the server
        what the surface is now. This is a resync of the transport, not an
        error: the screen is unchanged, only the session's view of it was.
        """
        print(f"[vnc] {reason}; re-handshaking")
        self._invalidate_cached_frame()
        try:
            s.close()
        except Exception:
            pass
        self.connected = False
        self._force_reconnect = True

    def _worker_loop(self):
        backoff = 0.5
        while self.running:
            try:
                self._run_session()
                backoff = 0.5
            except NoTrackedQemu as e:
                # There is no guest to attach to. That is the normal state of a
                # Studio with the device stopped, not a failure worth logging
                # on every tick.
                self.connected = False
                time.sleep(0.5)
                continue
            except Exception as e:
                print(f"[vnc] session error, retry in {backoff:.2f}s: {e}")
                self.connected = False
                time.sleep(backoff)
                backoff = min(backoff * 2, 2.0)
                continue
            finally:
                self.connected = False
            if self._force_reconnect:
                self._force_reconnect = False
                backoff = 0.25
            time.sleep(backoff)

    def _recv_exact(self, s, n):
        buf = bytearray(n)
        view = memoryview(buf)
        pos = 0
        while pos < n:
            try:
                chunk = s.recv_into(view[pos:])
            except socket.timeout:
                if pos:
                    raise ConnectionError("Timeout within RFB message")
                raise
            if chunk == 0:
                raise EOFError("Socket closed")
            pos += chunk
        return bytes(buf)

    def _run_session(self):
        global guest_framebuffer_size
        # WHY the process check comes before the connection: the VNC port can
        # be held by something that is not the guest (a stale listener, another
        # program). Attaching to it would publish another program's pixels as
        # the phone screen, so the Studio only ever opens an RFB session to
        # the QEMU process it launched.
        if not tracked_qemu_process_alive():
            raise NoTrackedQemu("no QEMU process launched by this Studio is running")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((self.host, self.port))

        ver = self._recv_exact(s, 12)
        if not ver.startswith(b'RFB'):
            s.close()
            return
        s.sendall(b'RFB 003.008\n')

        cnt = self._recv_exact(s, 1)
        if cnt[0] == 0:
            s.close()
            return
        offered = self._recv_exact(s, cnt[0])
        if 1 not in offered:
            s.close()
            return
        s.sendall(b'\x01')  # Security: None
        sec_res = self._recv_exact(s, 4)
        if sec_res != b'\x00\x00\x00\x00':
            s.close()
            return

        s.sendall(b'\x01')  # Shared session

        sinit = self._recv_exact(s, 24)
        w, h = struct.unpack('>HH', sinit[:4])
        name_len = struct.unpack('>I', sinit[20:24])[0]
        if name_len > 65536:
            self._abort_session(s, f"VNC server name too large ({name_len})")
        if name_len > 0:
            self._recv_exact(s, name_len)

        if w <= 0 or h <= 0 or w > MAX_SCANOUT_DIM or h > MAX_SCANOUT_DIM:
            # A size outside the bounds is a corrupt session, not a guest that
            # has not modeset yet: there is nothing to wait for.
            self._abort_session(s, f"invalid VNC desktop size {w}x{h}")
        self.width = w
        self.height = h
        self.scanout_buf = bytearray(w * h * 4)
        # WHY a non-canonical size is not an error: the VGA device reports the
        # text-mode surface (720x400) until the guest engages the phone
        # scanout, so every cold boot opens the session on a transitional
        # geometry. Tearing the session down there made the Studio resync in
        # a loop for the whole boot -- a reconnect every 0.5s with a growing
        # backoff, and no frame at all until the guest finally modeset. The
        # session now waits for the DesktopSize update that carries the real
        # geometry and publishes nothing until it arrives.
        self._awaiting_canonical = not is_canonical_scanout(w, h)
        if not self._awaiting_canonical:
            guest_framebuffer_size = (w, h)
        # A new handshake is the session's own answer about the live surface,
        # so any cached verdict about an off-geometry desktop starts over.
        self._portrait_mismatch_confirmed_at = 0.0
        self._last_scanout_probe = 0.0
        self.connected = True

        # Explicitly negotiate 32-bit little-endian BGRX pixels. The server's
        # default format is not necessarily the format used by the raster path.
        s.sendall(struct.pack('>BxxxBBBBHHHBBBxxx', 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))

        # Encodings: Raw (0), DesktopSize (-239)
        s.sendall(struct.pack('>BxHii', 2, 2, 0, -239))

        # Request initial full update
        s.sendall(struct.pack('>BBHHHH', 3, 0, 0, 0, self.width, self.height))
        s.settimeout(0.8)

        while self.running and not self._force_reconnect:
            update_started = False
            try:
                hdr = self._recv_exact(s, 4)
                update_started = True
                msg_type, _, num_rects = struct.unpack('>BBH', hdr)
                if msg_type != 0:
                    # This client only negotiates framebuffer updates; an
                    # unparsed variable-size message cannot be skipped safely.
                    raise ConnectionError(f"Unexpected RFB message {msg_type}")

                t_frame_start = time.time()
                for _ in range(num_rects):
                    rh = self._recv_exact(s, 12)
                    rx, ry, rw, rh_val, enc = struct.unpack('>HHHHi', rh)
                    if enc == -239:
                        if (rw <= 0 or rh_val <= 0 or rw > MAX_SCANOUT_DIM or rh_val > MAX_SCANOUT_DIM):
                            self._abort_session(s, f"invalid VNC desktop size {rw}x{rh_val}")
                        self._invalidate_cached_frame()
                        with self._buf_lock:
                            self.width, self.height = rw, rh_val
                            self.scanout_buf = bytearray(rw * rh_val * 4)
                        if is_canonical_scanout(rw, rh_val):
                            # The guest engaged the phone scanout: this session
                            # now describes the live surface.
                            self._awaiting_canonical = False
                            guest_framebuffer_size = (rw, rh_val)
                        else:
                            # Still transitional. The session stays open and
                            # keeps waiting for the geometry the device will
                            # actually present.
                            self._awaiting_canonical = True
                        continue
                    if enc != 0:
                        # Only Raw was negotiated; anything else cannot be
                        # decoded, so resync rather than desynchronise the stream.
                        self._abort_session(s, f"unsupported VNC encoding {enc}")
                    if (rw <= 0 or rh_val <= 0 or rx + rw > self.width or ry + rh_val > self.height):
                        self._abort_session(s, "VNC rect out of bounds")
                    total_bytes = rw * rh_val * 4
                    mv = memoryview(self.scanout_buf)
                    with self._buf_lock:
                        if rw == self.width and rx == 0:
                            dst_offset = ry * self.width * 4
                            pos = 0
                            while pos < total_bytes:
                                n = s.recv_into(mv[dst_offset + pos : dst_offset + total_bytes], min(131072, total_bytes - pos))
                                if n == 0:
                                    raise EOFError()
                                pos += n
                        else:
                            temp_buf = bytearray(total_bytes)
                            t_mv = memoryview(temp_buf)
                            pos = 0
                            while pos < total_bytes:
                                n = s.recv_into(t_mv[pos:], min(131072, total_bytes - pos))
                                if n == 0:
                                    raise EOFError()
                                pos += n
                            for row in range(rh_val):
                                src_off = row * rw * 4
                                dst_off = ((ry + row) * self.width + rx) * 4
                                self.scanout_buf[dst_off : dst_off + rw * 4] = temp_buf[src_off : src_off + rw * 4]

                # WHY the publish is conditional: a session that opened on the
                # guest's transitional surface describes a screen that does not
                # exist yet, so its pixels are not the phone's picture. The
                # frame is kept out of the cache until the guest's own mode set
                # arrives with a canonical geometry.
                if self._awaiting_canonical:
                    # WHY the probe: QEMU's VNC server does not send a
                    # DesktopSize update when the guest changes the display
                    # mode, so a session opened while the guest was still in
                    # the VGA text mode never learns the phone scanout's
                    # geometry on its own. The monitor's screendump is the
                    # ground truth for the live surface: when it reports the
                    # device's geometry, this session is describing a surface
                    # that is gone and a fresh handshake is what carries the
                    # real screen. Until then the session stays quiet.
                    expected_w, expected_h = device_guest_geometry()
                    live = self._monitor_scanout_size()
                    if live is not None and live == (expected_w, expected_h):
                        self._rehandshake_for_scanout(
                            s, f"the guest engaged the {expected_w}x{expected_h} scanout")
                        break
                else:
                    self._publish_frame(t_frame_start)

                # WHY re-request here: each VNC update request is one-shot, so
                # without an incremental request after every update the next
                # damage waits for the 0.8 s read timeout to re-arm the
                # stream, and every tap visibly lags ~1 s. Incremental
                # requests carry only dirty rectangles, so the steady state
                # costs almost nothing and interaction stays live.
                s.sendall(struct.pack('>BBHHHH', 3, 1, 0, 0, self.width, self.height))
            except socket.timeout:
                if self._force_reconnect or update_started:
                    break
                try:
                    s.sendall(struct.pack('>BBHHHH', 3, 1, 0, 0, self.width, self.height))
                except Exception:
                    break
            except Exception:
                break
        try:
            s.close()
        except Exception:
            pass
        # Withdraw session identity before invalidating cached pixels.
        self.connected = False
        self._invalidate_cached_frame()

    def _publish_frame(self, t_start, expected_epoch=None):
        now = time.time()
        with self.frame_cond:
            if not self.connected or self._awaiting_canonical:
                return
            epoch = self._frame_epoch
            if expected_epoch is not None and epoch != expected_epoch:
                return
        w, h = self.width, self.height
        is_landscape = (current_device_orientation == 'landscape')
        # WHY resync a session whose desktop is not the native portrait surface:
        # the phone profile starts QEMU on the fallback framebuffer and the guest
        # engages native portrait scanout once paging is live, so a session
        # opened in that window keeps reporting the old geometry. The publisher
        # then cropped that stale desktop into a 360x720 slice and served the
        # whole phone half-size and zoomed. When the monitor reports the live
        # surface IS native portrait, this session is describing a surface that
        # no longer exists, so it is dropped and re-handshaked rather than
        # published. A guest that really is landscape keeps its slice, but that
        # answer only stands for CONFIRMATION_TTL seconds: during boot the guest
        # really is 1280x720 for a moment, and a verdict that never expires
        # would keep the stale crop forever. An unknown answer is not a verdict,
        # so a failed probe leaves the existing pixels alone.
        # The mismatch gate compares the live portrait scanout against the
        # ACTIVE device profile's declared geometry (720x1440 for the reference
        # profile) — the same geometry launch_qemu_profile asked EDID for. That
        # is what makes a non-reference profile fail honestly: if the guest does
        # not produce the geometry it was asked for, the frame is withheld and
        # the route answers 503 rather than cropping to a wrong scanout.
        expected_w, expected_h = device_guest_geometry()
        if not is_landscape and (w, h) != (expected_w, expected_h):
            confirmed_for = now - self._portrait_mismatch_confirmed_at
            if self._portrait_mismatch_confirmed_at and confirmed_for >= CONFIRMATION_TTL:
                self._portrait_mismatch_confirmed_at = 0.0
            if not self._portrait_mismatch_confirmed_at:
                live = self._monitor_scanout_size()
                if live == (expected_w, expected_h):
                    self._resync_stale_session(
                        f"session desktop {w}x{h} but live scanout is "
                        f"{expected_w}x{expected_h}")
                    return
                if live is not None:
                    self._portrait_mismatch_confirmed_at = now
        box = letterbox_box(w, h)
        if not box:
            return

        elapsed_since_last = now - self.latest_raw_time
        if elapsed_since_last < 0.033:
            self._schedule_trailing_publish(t_start, max(0.001, 0.033 - elapsed_since_last), epoch)
            return

        with self.frame_cond:
            if epoch != self._frame_epoch:
                return
            timer = self._pending_publish_timer
            if timer is not None:
                timer.cancel()
                self._pending_publish_timer = None

        off_x, off_y, x2, y2 = (0, 0, w, h) if is_landscape else box
        crop_w = x2 - off_x
        crop_h = y2 - off_y

        with self._buf_lock:
            if (w, h) != (self.width, self.height):
                return
            try:
                import numpy as np
                arr = np.frombuffer(self.scanout_buf, dtype=np.uint8).reshape((h, w, 4))
                if is_landscape:
                    crop = arr
                    crop_w, crop_h = w, h
                else:
                    crop = arr[off_y:y2, off_x:x2]
                rgba_arr = crop[:, :, [2, 1, 0, 3]]
                rgba_arr[:, :, 3] = 255  # RFB padding byte is not alpha.
                rgba = rgba_arr.tobytes()
            except Exception:
                # Fallback pure-python slice & BGRA->RGBA
                out = bytearray(crop_w * crop_h * 4)
                for row in range(crop_h):
                    src_row = ((off_y + row) * w + off_x) * 4
                    dst_row = row * crop_w * 4
                    for col in range(crop_w):
                        s_idx = src_row + col * 4
                        d_idx = dst_row + col * 4
                        out[d_idx] = self.scanout_buf[s_idx + 2]      # R
                        out[d_idx + 1] = self.scanout_buf[s_idx + 1]  # G
                        out[d_idx + 2] = self.scanout_buf[s_idx]      # B
                        out[d_idx + 3] = 0xFF                         # A
                rgba = bytes(out)

        # WHY skip identical frames: an idle guest answers the long-poll
        # re-request with an empty update, and publishing it would tick the
        # sequence, push megabytes down every stream and re-render the
        # monitor for zero changed pixels. Only real damage advances the
        # stream, so transport fps means visible changes per second.
        with self.frame_cond:
            if not self.connected or self._frame_epoch != epoch or self._awaiting_canonical:
                return
            if (rgba == self._last_published_rgba and
                    (crop_w, crop_h) == (self.latest_raw_w, self.latest_raw_h)):
                return
            self._last_published_rgba = rgba
            self.seq += 1
            self.latest_raw_rgba = rgba
            self.latest_raw_w = crop_w
            self.latest_raw_h = crop_h
            self.latest_raw_seq = self.seq
            self.latest_raw_time = now
            ts_ms = int(now * 1000) & 0xFFFFFFFF
            hdr = struct.pack('>4sHHII', b'IOSF', crop_w, crop_h, self.seq, ts_ms)
            self.latest_binary_msg = hdr + rgba
            self.latest_jpeg = None
            self.latest_png = None

            elapsed_us = int((now - t_start) * 1_000_000)
            self.metrics['frame_us'] = elapsed_us
            self.metrics['frames_total'] += 1
            self.metrics['frames_in_second'] += 1
            dt = now - self.metrics['second_start']
            if dt >= 1.0:
                self.metrics['fps'] = self.metrics['frames_in_second'] / dt if dt <= 3.0 else float(self.metrics['frames_in_second'])
                self.metrics['frames_in_second'] = 0
                self.metrics['second_start'] = now
            _transport_metrics['fps'] = self.metrics['fps']
            _transport_metrics['frame_us'] = elapsed_us

            self.frame_cond.notify_all()

    def _schedule_trailing_publish(self, t_start, delay, epoch):
        with self.frame_cond:
            if epoch != self._frame_epoch or not self.connected:
                return
            self._pending_publish_t_start = t_start
            existing = self._pending_publish_timer
            if existing is not None and existing.is_alive():
                return
            timer = threading.Timer(delay, lambda: self._flush_trailing_publish(epoch, timer))
            timer.daemon = True
            self._pending_publish_timer = timer
            timer.start()

    def _flush_trailing_publish(self, epoch, timer):
        with self.frame_cond:
            if epoch != self._frame_epoch or timer is not self._pending_publish_timer:
                return
            self._pending_publish_timer = None
            started = self._pending_publish_t_start or time.time()
            if not self.running or not self.connected:
                return
        self._publish_frame(started, expected_epoch=epoch)

    def get_binary_frame(self, client_seq=0, timeout=0.040):
        with self.frame_cond:
            if self.seq <= client_seq and self.connected:
                self.frame_cond.wait(timeout)
            if not self.connected or self.seq <= client_seq or self.latest_binary_msg is None:
                return None, self.seq
            return self.latest_binary_msg, self.seq

    def get_image_frame(self, prefer_jpeg=True):
        with self.frame_cond:
            if not self.connected or not self.latest_raw_rgba:
                return None, None
            if prefer_jpeg and self.latest_jpeg:
                return self.latest_jpeg, "image/jpeg"
            if not prefer_jpeg and self.latest_png:
                return self.latest_png, "image/png"

            w, h = self.latest_raw_w, self.latest_raw_h
            rgba = self.latest_raw_rgba
            epoch, seq = self._frame_epoch, self.latest_raw_seq

        from PIL import Image
        img = Image.frombuffer("RGBA", (w, h), rgba, "raw", "RGBA", 0, 1)
        rgb_img = img.convert("RGB")
        buf = io.BytesIO()
        if prefer_jpeg:
            rgb_img.save(buf, format="JPEG", quality=90)
            data = buf.getvalue()
            with self.frame_cond:
                if not self.connected or epoch != self._frame_epoch:
                    return None, None
                if seq == self.latest_raw_seq:
                    self.latest_jpeg = data
            return data, "image/jpeg"
        else:
            rgb_img.save(buf, format="PNG", compress_level=1)
            data = buf.getvalue()
            with self.frame_cond:
                if not self.connected or epoch != self._frame_epoch:
                    return None, None
                if seq == self.latest_raw_seq:
                    self.latest_png = data
            return data, "image/png"


vnc_client = VncScanoutClient()
vnc_client.start()


def capture_qemu_screen_frame(full_scanout=False, orientation=None, prefer_jpeg=True):
    """
    Captures live QEMU scanout buffer. Prefers persistent VNC memory buffer.
    Falls back to screendump only when VNC client is not yet established.
    """
    global _last_frame_cache, current_device_orientation, _transport_metrics
    now = time.time()
    # The active device profile declares the portrait geometry Studio expects
    # the guest to present (720x1440 for the reference profile), matching the
    # EDID it requested. A live scanout that differs is reported as-is — never
    # cropped to an expected geometry — so a mis-specified profile fails closed.
    expected_w, expected_h = device_guest_geometry()

    # Fast path: in-memory VNC client (zero disk I/O, zero PPM)
    if vnc_client.connected and vnc_client.latest_raw_rgba is not None:
        if (vnc_client.latest_raw_w, vnc_client.latest_raw_h) != (expected_w, expected_h):
            return None, f"Non-canonical VNC scanout {vnc_client.latest_raw_w}x{vnc_client.latest_raw_h}; expected {expected_w}x{expected_h}"
        img_bytes, content_type = vnc_client.get_image_frame(prefer_jpeg=prefer_jpeg)
        if img_bytes:
            return img_bytes, content_type

    # Fallback path if VNC not ready: monitor screendump
    if not _capture_lock.acquire(blocking=False):
        cache_key = 'portrait_jpeg' if prefer_jpeg else 'portrait'
        if _last_frame_cache.get(cache_key):
            return _last_frame_cache[cache_key], ("image/jpeg" if prefer_jpeg else "image/png")
        return None, "Capture busy"

    t0 = time.time()
    try:
        dump_dir = os.path.join(WORKSPACE_ROOT, "target")
        os.makedirs(dump_dir, exist_ok=True)
        ppm_path = os.path.join(dump_dir, "live_scanout.ppm").replace("\\", "/")

        ok, resp = send_qemu_monitor_cmd(f'screendump {ppm_path}')
        if not ok or not os.path.exists(ppm_path):
            cache_key = 'portrait_jpeg' if prefer_jpeg else 'portrait'
            if _last_frame_cache.get(cache_key):
                return _last_frame_cache[cache_key], ("image/jpeg" if prefer_jpeg else "image/png")
            return None, f"QEMU screendump fallback failed: {resp}"

        from PIL import Image
        with Image.open(ppm_path) as img:
            width, height = img.size
            if (width, height) != (expected_w, expected_h):
                return None, f"Non-canonical guest scanout {width}x{height}; expected {expected_w}x{expected_h}"
            # Native portrait scanout: no Studio crop, scale, or phone-shell substitution.
            buf = io.BytesIO()
            if prefer_jpeg:
                img.save(buf, format="JPEG", quality=92)
                encoded_bytes = buf.getvalue()
                content_type = "image/jpeg"
            else:
                img.save(buf, format="PNG", compress_level=1)
                encoded_bytes = buf.getvalue()
                content_type = "image/png"

            cache_key = 'portrait_jpeg' if prefer_jpeg else 'portrait'
            _last_frame_cache[cache_key] = encoded_bytes
            _last_frame_cache['time'] = time.time()
            return encoded_bytes, content_type
    except Exception as e:
        cache_key = 'portrait_jpeg' if prefer_jpeg else 'portrait'
        if _last_frame_cache.get(cache_key):
            return _last_frame_cache[cache_key], ("image/jpeg" if prefer_jpeg else "image/png")
        return None, f"Capture fallback error: {e}"
    finally:
        _capture_lock.release()




def reset_serial_epoch():
    """Bumps the serial epoch so any stale worker disconnects and reconnects cleanly."""
    global serial_epoch
    with serial_socket_lock:
        serial_epoch += 1


def notify_qemu_relaunched():
    """Release reader sockets bound to the previous QEMU instance.

    QEMU's `-serial tcp:...,server,nowait` serves exactly one client, so the
    old client must be dropped for the new instance to be claimed. The serial
    worker reconnects within ~250 ms; the VNC worker re-handshakes and
    republishes metrics on its next session.
    """
    global serial_epoch, serial_socket_conn
    with serial_socket_lock:
        serial_epoch += 1
        old = serial_socket_conn
        serial_socket_conn = None
    if old is not None:
        try:
            old.close()  # forces recv() EOF in the worker
        except OSError:
            pass
    vnc_client.force_reconnect()


def stop_qemu_backend():
    """Stops any running QEMU and websockify processes managed by this instance."""
    global qemu_subproc, ws_subproc, launcher_has_booted, serial_log_is_session, ws_bridge_port
    launcher_has_booted = False
    # The UART log of a session that has ended is not the live guest's output
    # any more, so it stops being served as such.
    serial_log_is_session = False
    if ws_subproc:
        try:
            ws_subproc.terminate()
            ws_subproc.wait(timeout=1)
        except Exception:
            pass
        ws_subproc = None
        ws_bridge_port = None

    if qemu_subproc:
        try:
            qemu_subproc.terminate()
            qemu_subproc.wait(timeout=1)
        except Exception:
            pass
        qemu_subproc = None
        notify_qemu_relaunched()

    # The tracked process is gone: forget it, so no later check can mistake a
    # recycled PID for the guest this Studio launched.
    clear_qemu_process()
    reset_monitor_connection()
    reset_serial_epoch()

    # Never discover and kill arbitrary QEMU processes by executable name,
    # shared disk path, or monitor port. Only qemu_subproc, created and owned by
    # this Device Studio server process, may be terminated here.

    latest_telemetry["qemu_alive"] = False
    latest_telemetry["device_state"] = "not_running"
    latest_telemetry["device_reason"] = "No QEMU process is tracked by this Studio."
    latest_telemetry["qemu_process"] = {"tracked": False, "pid": None, "alive": False}
    latest_telemetry["status"] = "standby"
    latest_telemetry["mode"] = "standby"
    latest_telemetry["cpu"]["halted"] = True
    latest_telemetry["cpu"]["rip"] = "Offline"
    latest_telemetry["cpu"]["thread_id"] = "Offline"
    latest_telemetry["cpu"]["registers"] = {}


def qemu_x86_accel_candidates(exe):
    """Ordered accelerator chain for the x86_64 profile (fastest first).

    `qemu-system-x86_64 -accel help` lists what this host build accepts; WHPX
    (Windows Hypervisor Platform) is only requested when it is listed, and
    plain TCG is always the last candidate, so a WHPX that cannot start the
    machine falls back instead of failing the launch. Set
    INTEROS_QEMU_FORCE_TCG=1 to pin TCG (used to compare boot timings).
    """
    chain = []
    if os.environ.get("INTEROS_QEMU_FORCE_TCG") != "1":
        try:
            probe = subprocess.run(
                [exe, "-accel", "help"], capture_output=True, text=True, timeout=8)
            listed = (probe.stdout or "") + (probe.stderr or "")
            if re.search(r"(?im)^\s*whpx\s*$", listed):
                # kernel-irqchip=off is the conservative WHPX mode: the
                # hypervisor does not own IRQ chip routing, which is the
                # configuration QEMU documents as working without an
                # enlightened guest.
                chain.append("whpx,kernel-irqchip=off")
        except Exception:
            pass  # no probe result -> straight to TCG
    chain.append("tcg")
    return chain


def qemu_x86_audio_args(exe):
    """AC'97 device arguments for the x86_64 profile, or [] when unavailable.

    WHY the probe: `-device AC97` still needs a host audio backend, and QEMU
    refuses to start when the named `-audiodev` driver was not built in. Ask
    `-audiodev help` what this binary actually offers and attach the card only
    when the chosen driver is listed, so a host with no working backend still
    boots the guest (the kernel then honestly reports PCM output unavailable).

    Defaults: dsound on Windows, coreaudio on macOS, pa then alsa then sdl on
    Linux. The switch is `INTEROS_DISABLE_AUDIO=1` (also true/yes/on) to omit
    the card entirely, and `INTEROS_AUDIODEV=<driver>` to require a specific
    backend. A failed probe is treated as "backend unavailable", because a
    launch that dies on an unknown `-audiodev` is worse than a headless boot.
    """
    if os.environ.get("INTEROS_DISABLE_AUDIO", "").strip().lower() in ("1", "true", "yes", "on"):
        return []
    if sys.platform == "win32":
        candidates = ("dsound",)
    elif sys.platform == "darwin":
        candidates = ("coreaudio",)
    else:
        # pa is the usual desktop backend; alsa/sdl still give a real device
        # when that QEMU build was configured without PulseAudio.
        candidates = ("pa", "alsa", "sdl")
    explicit = (os.environ.get("INTEROS_AUDIODEV") or "").strip()
    if explicit:
        # An explicit driver is honoured or the card is omitted; falling back
        # would silently use a backend the operator did not ask for.
        candidates = (explicit,)
    supported = set()
    try:
        probe = subprocess.run(
            [exe, "-audiodev", "help"], capture_output=True, text=True, timeout=8)
        for line in ((probe.stdout or "") + (probe.stderr or "")).splitlines():
            entry = line.strip()
            if not entry or entry.endswith(":"):
                continue
            supported.add(entry.split()[0].split(",")[0])
    except Exception:
        return []  # cannot prove a backend exists -> do not attach the card
    driver = next((name for name in candidates if name in supported), None)
    if driver is None:
        return []
    return ["-audiodev", f"{driver},id=aud0", "-device", "AC97,audiodev=aud0"]


def qemu_process_survives_startup(proc, grace=0.5):
    """True while the process is still alive after `grace` seconds.

    Used for two things: to validate a hardware accelerator (a rejected
    `-accel whpx` aborts during machine init, well inside this window, while a
    guest that got this far keeps running) and to prove that a launch did not
    die on a port conflict. A launch that exits during this window never
    becomes a device, and the Studio must say so instead of reporting a
    running guest it does not have.
    """
    deadline = time.time() + grace
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        time.sleep(0.05)
    return True


def launch_qemu_profile(profile_key="x86_64", ram_mb=None, smp=1):
    """Launches a real QEMU instance for the specified target device profile.

    Returns (ok, message, info). `info` carries the launch facts the caller
    reports: the PID, the VNC display and port actually used, and the device
    state the Studio can prove once the guest is up.
    """
    global qemu_subproc, active_profile_key, current_serial_log_path, launcher_has_booted, last_reboot_cursor
    global serial_log_is_session, serial_offset, active_vnc_display, active_vnc_port
    global serial_log_session_start, serial_log_line_count
    launcher_has_booted = False
    with telemetry_lock:
        # WHY an absolute index and not a buffer index: the console buffer is
        # truncated when it grows, and a truncation renumbers every index in
        # it. The cursor has to keep meaning the same moment in the guest's
        # life, so it is the absolute index of the next line.
        last_reboot_cursor = serial_offset + len(serial_lines)
    # The guest this Studio launched (or adopted from an earlier Studio
    # instance) is the only QEMU that may be stopped here.
    stop_tracked_qemu()

    launch_info = {
        "pid": None,
        "vnc_display": active_vnc_display,
        "vnc_port": active_vnc_port,
        "device_state": "not_running",
    }

    if profile_key not in SUPPORTED_PROFILES:
        return False, f"Unknown profile: {profile_key}", launch_info

    prof = SUPPORTED_PROFILES[profile_key]
    arch = prof["arch"]
    exe = find_qemu_executable(arch)
    if not exe:
        # Name every place it looked so a host operator can fix it in one step
        # (add it to PATH or pin INTEROS_QEMU / QEMU_PATH / QEMU_DIR). Honest
        # failure: no fallback binary, no guess about which QEMU to run.
        searched = _qemu_search_log or [f"qemu-system-{arch} in PATH"]
        return False, (f"QEMU binary 'qemu-system-{arch}' not found on host. "
                       f"Searched: {'; '.join(searched)}."), launch_info

    img_path = prof["image"]
    if not os.path.exists(img_path):
        return False, f"Boot image not found at '{img_path}'. Build target first with 'interos build {arch}'.", launch_info
    explicit_data_disk = os.environ.get("DATA_DISK_PATH")
    if explicit_data_disk and not os.path.isabs(explicit_data_disk) and ".." in explicit_data_disk:
        return False, "Security violation: Invalid data disk path traversal detected.", launch_info
    try:
        data_disk = prepare_studio_data_disk(arch, explicit_data_disk)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"Data disk preparation failed: {exc}", launch_info
    launch_info["data_disk"] = data_disk

    ram = ram_mb or prof["ram"]
    serial_log = os.path.join(WORKSPACE_ROOT, "target", f"{arch}_boot.log")
    os.makedirs(os.path.dirname(serial_log), exist_ok=True)
    current_serial_log_path = serial_log
    try:
        with open(current_serial_log_path, "w", encoding="utf-8") as f:
            f.write(f"=== QEMU {arch} Boot Session ===\n")
        # The log above was just rewritten for this boot, so it may feed
        # /api/serial and the launcher-readiness gate until the next launch.
        serial_log_is_session = True
    except Exception:
        pass

    # The VNC display is chosen here, not assumed. A display whose port is
    # already served would make QEMU exit at launch, so a taken display is
    # replaced by a free one and the substitution is reported.
    vnc_display, vnc_port, vnc_substituted = select_vnc_display()
    if vnc_display is None:
        message = (f"No free VNC display available near :{active_vnc_display} "
                   f"(ports {5900 + active_vnc_display}-{5999} are all in use).")
        serial_lines.append(f"[STUDIO] {message}")
        return False, message, launch_info
    active_vnc_display = vnc_display
    active_vnc_port = vnc_port
    launch_info["vnc_display"] = vnc_display
    launch_info["vnc_port"] = vnc_port
    if vnc_substituted:
        note = (f"VNC display :{vnc_display} (port {vnc_port}) was selected because the "
                f"configured display :{VNC_DISPLAY} (port {5900 + VNC_DISPLAY}) is already in use.")
        print(f"[*] {note}")
        display_note_lines = [f"[STUDIO] {note}"]
    else:
        display_note_lines = []

    # The monitor and serial ports are QEMU's own listeners: if another
    # process holds them, QEMU exits at startup. Say so before spawning
    # rather than reporting a launch that cannot have succeeded.
    target_serial_port = (prof.get("serial") or {}).get("port") or SERIAL_TCP_PORT
    target_monitor_port = (prof.get("monitor") or {}).get("port") or MONITOR_PORT

    for port, what in ((target_monitor_port, "QEMU monitor"), (target_serial_port, "guest serial")):
        if _port_occupied(port):
            message = (f"The {what} port {port} is already in use by another process, so QEMU cannot "
                       f"start. Stop that process (a QEMU this Studio did not launch, for instance) "
                       f"and try again.")
            serial_lines.append(f"[STUDIO] {message}")
            return False, message, launch_info

    # WHY headless by default: the Studio is the device's window. Every User
    # still got a QEMU SDL window per launch -- one per boot cycle -- to look
    # at a canvas this daemon already serves better over VNC. The display is
    # still fully alive (the VGA device scans out to the VNC endpoint above),
    # touch travels on COM1 and the monitor on TCP, so nothing needs the
    # desktop window. INTEROS_DISPLAY=sdl|gtk brings a window back when it
    # really is wanted.
    display_backend = os.environ.get("INTEROS_DISPLAY", "none")
    cmd = [
        exe,
        "-m", f"{ram}M",
        "-smp", str(smp),
        "-name", "InterOS Core — Native 720×1440 (1:1)",
        "-monitor", f"tcp:127.0.0.1:{target_monitor_port},server,nowait",
        "-serial", f"tcp:127.0.0.1:{target_serial_port},server,nowait",
        "-display", display_backend,
        "-vnc", f"127.0.0.1:{vnc_display}"
    ]
    if arch == "x86_64":
        cmd.extend(["-machine", "q35", "-cpu", "qemu64,+rdrand"])
        # Real virtual display and pointer hardware for the canonical phone VM.
        # The x86_64 profile launches at the canonical scanout declared in
        # SUPPORTED_PROFILES ("guest_width": 720, "guest_height": 1440) and in
        # the reference device profile, whose geometry is wired into the EDID
        # below so the guest KMS modesets exactly 720x1440.
        # WHY no -device pointer flag: q35 already exposes the i8042 PS/2
        # controller that the guest's ps2_mouse driver talks to, and this
        # QEMU build rejects a PS/2 mouse device flag ("expects a pluggable
        # device type"), which killed the VM instantly. An absolute USB
        # pointer was tried, but the guest has no USB HID stack, so it
        # booted yet moved nothing. Studio pointer input travels as
        # absolute COM1 touch injection.
        # WHY not `-device ramfb`: tried as the QEMU-level native-portrait
        # console; with any position/order it aborts the prebuilt bootloader's
        # VBE enumeration after mode 0x144 (falls back to mode 0x143) and
        # stage-4 then #GPs at its protected-mode entry -> double fault ->
        # triple fault (5/5 runs, `-d int,cpu_reset` forensics: #GP err=8 at
        # pc=0x96ff with IDT still the real-mode IVT). Same image with only
        # virtio-vga boots to PID1. The bootloader stages ship as binary
        # blobs in crates.io `bootloader` 0.11.17, so this is not patchable
        # here; the standard VGA device exposes the same Bochs DISPI registers
        # and keeps the guest KMS at the requested scanout.
        #
        # WHY the standard VGA device and not virtio-vga: virtio-vga's
        # framebuffer is capped at 8MB of VRAM and cannot present the 720x1440
        # scanout this device profile asks for -- the guest logs the DISPI mode
        # as unavailable, falls back, and the result is horizontal banding
        # because the display mode and the compositor's scanout disagree. The
        # standard VGA device is the same Bochs DISPI path with tunable VRAM
        # (`vgamem_mb`), so raising the guest's scanout is a matter of asking
        # for it here rather than hitting a device limit.
        #
        # 32MB covers a 720x1440 ARGB8888 front and back buffer (4,147,200
        # bytes each, ~7.9MB total) with headroom, which is the size the
        # profile's geometry implies.
        edid_w, edid_h = device_guest_geometry()
        cmd.extend([
            "-vga", "none",
            "-device",
            f"VGA,edid=on,xres={edid_w},yres={edid_h},vgamem_mb=32",
        ])
        # A dedicated data disk is mandatory. The kernel uses the Primary Master
        # as the read-only boot image and the Primary Slave as persistent storage;
        # with only one disk attached it falls back to formatting the boot image
        # itself, which overwrites the bootloader stages the kernel is embedded in
        # and leaves the next boot running a corrupted kernel.
        #
        # WHY the piix3-ide controller and explicit units: q35 boots with the
        # ich9-ahci controller by default, and a bare `index=1` drive lands on an
        # AHCI port rather than on the primary slave. The guest's ATA driver is a
        # legacy PIO driver on ports 0x1F0/0x3F6, so it found no drive at all and
        # every persistent write (settings, the music library, downloaded files)
        # was refused while the OS ran entirely from RAM. Attaching a PIIX IDE
        # controller and putting the two images on bus ide.0 units 0 and 1 is the
        # wiring the persistence and boot verification suites already use.
        cmd.extend(["-device", "piix3-ide,id=ide"])
        cmd.extend([
            "-drive", f"format=raw,file={img_path},if=none,id=bootd",
            "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        ])
        cmd.extend([
            "-drive", f"format={data_disk['format']},file={data_disk['path']},if=none,id=datad",
            "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        ])
        # A real E1000 NIC on user-mode networking. Without one the guest has no
        # network hardware at all and every packet stays on the kernel loopback
        # path, which is not the same thing as having a network.
        cmd.extend([
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        ])
        # A real AC'97 controller so the guest's PCM driver has a bus-master
        # device to program. The helper omits both flags when the host has no
        # usable audio backend (or INTEROS_DISABLE_AUDIO is set); the guest
        # then reports "unavailable" rather than pretending to play.
        cmd.extend(qemu_x86_audio_args(exe))
    elif arch == "aarch64":
        cmd.extend(["-machine", "virt", "-cpu", "cortex-a53", "-kernel", img_path])
        # WHY the virtio-blk data disk: the aarch64 guest binds virtio-mmio/PCI
        # block for its journal and persistent VFS (kernel-aarch64 journal:
        # "kernel-core journal: virtio-blk bound"; the exact wiring below is
        # what tests/verify_aarch64_boot.py, tests/verify_aarch64_virtio_gpu.py
        # and tests/test_cross_arch_persistence.py already prove). Without it
        # the profile ran RAM-only: the journal fell back and every persistent
        # write was refused while the OS ran. The image comes from the same
        # canonical preparation the x86 branch uses (prepare_studio_data_disk,
        # per-arch "interos-data-{arch}.img" sized from the canonical profile)
        # — no new creation path — and the overlay keeps the pristine base
        # immutable exactly as on x86.
        cmd.extend([
            "-drive", f"format={data_disk['format']},file={data_disk['path']},if=none,id=datad",
            "-device", "virtio-blk-device,drive=datad",
        ])
    elif arch == "riscv64":
        cmd.extend(["-machine", "virt", "-cpu", "rv64", "-bios", "default", "-kernel", img_path])
        # WHY the virtio-blk data disk: same parity argument as aarch64. The
        # riscv64 guest binds VirtioMmioBlockDevice from kernel-core for its
        # journal ("[STORAGE] virtio-blk bound at MMIO"; proven by
        # tests/verify_riscv_boot.py and tests/test_cross_arch_persistence.py
        # over the exact device string below). The image is prepared by the
        # same canonical prepare_studio_data_disk path as every other profile.
        cmd.extend([
            "-drive", f"format={data_disk['format']},file={data_disk['path']},if=none,id=datad",
            "-device", "virtio-blk-device,drive=datad",
        ])

    # Display and input devices per non-x86 profile. The `virt` machine has no
    # framebuffer by default, so Device Studio's phone viewport had nothing to
    # show and no VNC pixels to stream.
    #
    # WHY aarch64 gets virtio-gpu-pci + the virtio-input PCI pair: these are
    # the devices the guest actually binds — VirtIO-GPU 2D scanout plus
    # VirtIO-Input PCI (0x1AF4:0x1052) on eventq slots 0 and 1
    # (kernel-aarch64/src/virtio.rs) — and the exact set
    # tests/verify_aarch64_virtio_gpu.py and
    # tests/verify_aarch64_interactive.py --display virtio-gpu prove boots and
    # accepts monitor-injected pointer/keyboard events without guest faults.
    # The usb-ehci this profile used to attach was dead weight: the guest has
    # no EHCI/USB HID driver, so an attached-but-unused controller invited a
    # hardware claim the guest could never answer. It is removed; the
    # virtio-input pair is the QEMU-reachable equivalent the guest really
    # binds. Pointer delivery over this route is still reported unverified
    # until the guest exposes an observable input reaction — see
    # qemu_pointer_hmp_delivery_policy and the canonical-route note at
    # /api/touch/event.
    # WHY riscv64 keeps bochs-display and gets no pointer device: the riscv64
    # guest has no VirtIO-GPU driver and no VirtIO-Input driver, so bochs is
    # the display it can scan out (VNC streams the Bochs DISPI framebuffer)
    # and pointer input on this profile is serial injection only. Attaching a
    # pointer device the guest cannot bind would be the same invite-to-fake
    # the removed usb-ehci was.
    if arch == "aarch64":
        cmd.extend(["-device", "virtio-gpu-pci"])
        cmd.extend(["-device", "virtio-keyboard-pci"])
        cmd.extend(["-device", "virtio-tablet-pci"])
    elif arch == "riscv64":
        cmd.extend(["-device", "bochs-display"])

    # The x86_64 profile tries the host's hardware accelerator first and always
    # keeps plain TCG as the last candidate, so a WHPX that cannot start this
    # machine falls back instead of failing the launch. Other profiles keep
    # QEMU's default accelerator exactly as before.
    accel_candidates = qemu_x86_accel_candidates(exe) if arch == "x86_64" else [None]
    try:
        with telemetry_lock:
            # The buffer is emptied for the new session, so the lines that are
            # dropped from its front move the offset with them: a cursor taken
            # before the launch still points at "before this boot".
            serial_offset += len(serial_lines)
            serial_lines.clear()
            # The session's log file was rewritten for this boot, so its first
            # guest line is the first line after the Studio's own notes. That
            # is the absolute index the file's lines are numbered from.
            serial_log_session_start = serial_offset + len(display_note_lines)
            serial_log_line_count = 0
        # The display substitution is part of this launch's story, so it is
        # written after the log buffer is reset for the new session.
        serial_lines.extend(display_note_lines)
        last_error = None
        for accel in accel_candidates:
            attempt = list(cmd)
            if accel:
                attempt.extend(["-accel", accel])
            try:
                creation_flags = subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
                proc = subprocess.Popen(attempt, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creation_flags)
            except Exception as e:
                last_error = e
                continue
            if not qemu_process_survives_startup(proc, grace=0.6):
                # The process died during startup. QEMU exits immediately when a
                # port it must bind is taken, so this is the port-conflict case
                # the Studio used to report as a running device.
                exit_code = proc.poll()
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    pass
                if accel:
                    serial_lines.append(
                        f"[STUDIO] Accelerator '{accel}' did not start this machine; retrying with TCG.")
                    continue
                message = (f"QEMU exited during startup (exit code {exit_code}). It could not bind one of "
                           f"its own ports (monitor {MONITOR_PORT}, serial {SERIAL_TCP_PORT}, "
                           f"VNC {vnc_port}); the device did not start.")
                serial_lines.append(f"[STUDIO] {message}")
                print(f"[*] {message}")
                return False, message, launch_info
            # The monitor connection belongs to the previous instance; drop it
            # so the next command reaches the guest that was just launched.
            reset_monitor_connection()
            # A QEMU that cannot bind one of its ports can die a moment after
            # the process exists, so the monitor is given time to answer and
            # the process is checked again. A guest that is not there must
            # never be reported as a device that is.
            wait_for_monitor(timeout=3.0)
            if proc.poll() is not None:
                exit_code = proc.poll()
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    pass
                if accel:
                    serial_lines.append(
                        f"[STUDIO] Accelerator '{accel}' did not start this machine; retrying with TCG.")
                    continue
                message = (f"QEMU exited during startup (exit code {exit_code}). It could not bind one of "
                           f"its own ports (monitor {MONITOR_PORT}, serial {SERIAL_TCP_PORT}, "
                           f"VNC {vnc_port}); the device did not start.")
                serial_lines.append(f"[STUDIO] {message}")
                print(f"[*] {message}")
                return False, message, launch_info
            qemu_subproc = proc
            # Track the process this Studio launched: its PID plus the start
            # time that makes the pair a fingerprint no recycled PID can
            # impersonate.
            track_qemu_process(proc, vnc_display=vnc_display, vnc_port=vnc_port)
            launch_info["pid"] = proc.pid
            if active_profile_key != profile_key:
                reset_monitor_connection()
                reset_serial_epoch()
            active_profile_key = profile_key
            # The guest may be on a different display than the configured one;
            # the Studio's own RFB client follows it.
            vnc_client.set_port(active_vnc_port)
            # QEMU owns the VNC listener; bridge startup must happen after the VM exists.
            start_websockify_if_needed()
            accel_note = f" accel={accel}" if accel else ""
            display_note = f"VNC display :{vnc_display} (port {vnc_port})"
            serial_lines.append(
                f"[STUDIO] Launched QEMU {arch} microkernel instance (PID {proc.pid}, {display_note}){accel_note}.")
            print(f"[*] QEMU {arch} started (PID {proc.pid}, {display_note})")
            state = qemu_device_state()
            launch_info["device_state"] = state["state"]
            message = (f"QEMU {arch} started (PID {proc.pid}, accelerator {accel or 'default'}, "
                       f"{display_note})")
            if not state["running"]:
                message += f"; the device is not yet provably up ({state['reason']})"
            return True, message, launch_info
        message = f"Failed to spawn QEMU: {last_error}"
        serial_lines.append(f"[STUDIO] {message}")
        return False, message, launch_info
    except Exception as e:
        message = f"Failed to spawn QEMU: {e}"
        serial_lines.append(f"[STUDIO] {message}")
        return False, message, launch_info


def start_qemu_backend():
    """Ensures QEMU backend is active and reachable; launches primary instance if needed."""
    global qemu_subproc, ws_subproc

    # A device is running only when the process this Studio launched is alive
    # AND the monitor answers. A monitor that answers without a tracked process
    # belongs to a QEMU this Studio did not launch, so it is not the device.
    state = qemu_device_state()
    if state["running"]:
        return True, "Connected to the microkernel instance this Studio launched"

    ok, message, _info = launch_qemu_profile("x86_64")
    return ok, message


last_telemetry_query = 0.0
telemetry_lock = threading.Lock()

def query_qemu_monitor(host='127.0.0.1', port=None, timeout=0.35, force=False):
    """
    Queries real-time microkernel registers, CPU execution status, and block
    device telemetry from the QEMU HMP monitor at 127.0.0.1:44445 (or profile port).

    Every read goes through send_qemu_monitor_cmd(): QEMU's HMP accepts a
    single client, and that helper owns the server's one persistent monitor
    connection with read-until-'(qemu)' framing. This function used to open
    its own private socket; with the persistent connection already holding
    the port, the private connect() sat unaccepted in QEMU's listen backlog,
    recv() timed out, and the VNC fallback silently returned the last cached
    snapshot as live state - an early-boot real-mode RIP was displayed while
    the kernel was already running in long mode.

    WHY the answer is not taken from the VNC port any more: a port that
    answers proves that SOMETHING holds it, not that the guest this Studio
    launched is behind it. The device is reported as running only when the
    tracked QEMU process is alive AND the monitor answers; the port probe is
    kept as a secondary signal that can never override the process check.
    """
    global last_telemetry_query, latest_telemetry
    if port is None:
        prof = SUPPORTED_PROFILES.get(active_profile_key) or {}
        port = (prof.get("monitor") or {}).get("port") or MONITOR_PORT
    global last_telemetry_query, latest_telemetry
    now = time.time()
    if not force and now - last_telemetry_query < 0.8:
        return latest_telemetry

    with telemetry_lock:
        if not force and now - last_telemetry_query < 0.8:
            return latest_telemetry

        last_telemetry_query = now
        monitor_answers = False
        vnc_port_busy = False
        vm_status = "unknown"
        try:
            def monitor(cmd):
                ok, resp = send_qemu_monitor_cmd(
                    cmd, host=host, port=port, timeout=max(float(timeout), 0.8))
                if not ok:
                    raise OSError(f"monitor command failed: {resp}")
                return resp

            # 1. info status
            status_lower = monitor('info status').lower()
            if "shutdown" in status_lower:
                vm_status = "shutdown"
            elif "internal error" in status_lower:
                vm_status = "error"
            elif "paused" in status_lower:
                vm_status = "paused"
            elif "running" in status_lower:
                vm_status = "running"
            else:
                vm_status = "unknown"

            # 2. info cpus
            cpus_raw = monitor('info cpus')
            thread_match = re.search(r'thread_id=(\d+)', cpus_raw)
            thread_id = f"PID-{thread_match.group(1)}" if thread_match else "Core0"
            is_halted = "halted" in cpus_raw

            # 3. info registers
            regs_raw = monitor('info registers')

            # 4. info block
            block_raw = monitor('info block')

            # Parse registers into a map. The dict is REPLACED, never merged:
            # update() used to leave keys from older parses (previous boots,
            # earlier CPU modes) visible as if they were current state.
            reg_dict = {}
            for match in re.finditer(r'\b([A-Z0-9]+)\s*=\s*([0-9a-fA-F]{4,16})\b', regs_raw):
                reg_name = match.group(1).upper()
                reg_val = "0x" + match.group(2).upper()
                reg_dict[reg_name] = reg_val

            rip_val = reg_dict.get("RIP") or reg_dict.get("EIP") or reg_dict.get("PC") or "Unavailable"
            if "HLT=1" in regs_raw:
                is_halted = True
            elif "HLT=0" in regs_raw:
                is_halted = False

            block_device = "ide0-hd0"
            block_file = "inter-os-bios.img"
            block_match = re.search(r'([\w\-]+)\s*\([^)]*\):\s*(.+?)(?:\s*\(|\r|\n)', block_raw)
            if block_match:
                block_device = block_match.group(1)
                full_path = block_match.group(2).strip()
                block_file = full_path.split('\\')[-1].split('/')[-1]

            monitor_answers = True
            latest_telemetry["status"] = vm_status
            latest_telemetry["mode"] = "qemu_live"
            latest_telemetry["cpu"]["thread_id"] = thread_id
            latest_telemetry["cpu"]["halted"] = is_halted
            latest_telemetry["cpu"]["rip"] = rip_val
            latest_telemetry["cpu"]["pc"] = rip_val
            latest_telemetry["cpu"]["registers"] = reg_dict
            latest_telemetry["block"]["device"] = block_device
            latest_telemetry["block"]["file"] = block_file

            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_ws:
                    s_ws.settimeout(0.08)
                    latest_telemetry["websockify_alive"] = (s_ws.connect_ex(('127.0.0.1', WS_PORT)) == 0)
            except Exception:
                latest_telemetry["websockify_alive"] = False
        except Exception:
            # The monitor did not answer. The VNC port is probed as a
            # SECONDARY signal only: it says who holds the port, never that
            # the device is up.
            vnc_port_busy = _port_occupied(active_vnc_port)
            # The monitor could not answer: report the CPU state as
            # unavailable instead of replaying the last cached parse
            # as live telemetry.
            latest_telemetry["cpu"]["rip"] = "Unavailable"
            latest_telemetry["cpu"]["thread_id"] = "Unavailable"
            latest_telemetry["cpu"]["halted"] = None
            latest_telemetry["cpu"]["registers"] = {}

        # The device state is resolved from the process and the monitor
        # together; the port probe is reported but never decides it.
        process_alive = tracked_qemu_process_alive()
        record = tracked_qemu_process()
        running = bool(process_alive and monitor_answers)
        if running:
            device_state = "running"
            device_reason = "The QEMU process this Studio launched is alive and its monitor answers."
        elif process_alive:
            device_state = "unknown"
            device_reason = "The QEMU process this Studio launched is alive, but its monitor did not answer."
        elif monitor_answers:
            device_state = "unknown"
            device_reason = (f"A QEMU monitor answers on port {MONITOR_PORT}, but this Studio did not "
                             "launch it and cannot identify it as the device.")
        elif vnc_port_busy:
            device_state = "not_running"
            device_reason = (f"No QEMU process is tracked by this Studio; port {active_vnc_port} is held "
                             "by another process, which is not the device.")
        else:
            device_state = "not_running"
            device_reason = "No QEMU process is tracked by this Studio."

        latest_telemetry["qemu_alive"] = running
        latest_telemetry["device_state"] = device_state
        latest_telemetry["device_reason"] = device_reason
        latest_telemetry["monitor_answers"] = monitor_answers
        latest_telemetry["vnc_port_busy"] = vnc_port_busy
        latest_telemetry["qemu_process"] = {
            "tracked": bool(record.get("pid")),
            "pid": record.get("pid"),
            "alive": process_alive,
        }
        if not running:
            latest_telemetry["status"] = "standby"
            latest_telemetry["mode"] = "standby"
            latest_telemetry["cpu"]["halted"] = True
            latest_telemetry["cpu"]["rip"] = "Offline"
            latest_telemetry["cpu"]["thread_id"] = "Offline"
            latest_telemetry["cpu"]["registers"] = {}
        return latest_telemetry


# Media a browser cannot render as a document is delivered to the guest as its
# origin bytes, with the type and a usable file name in the headers. The guest
# writes those bytes to storage, so the file it keeps is the file the server
# sent rather than a text decode of it.
_BINARY_EXTENSIONS = {
    'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif',
    'image/webp': '.webp', 'image/bmp': '.bmp', 'image/x-ms-bmp': '.bmp',
    'image/avif': '.avif', 'image/svg+xml': '.svg',
    'audio/mpeg': '.mp3', 'audio/mp3': '.mp3', 'audio/ogg': '.ogg',
    'audio/wav': '.wav', 'audio/x-wav': '.wav', 'audio/flac': '.flac',
    'audio/mp4': '.m4a', 'audio/aac': '.aac', 'audio/webm': '.weba',
    'video/mp4': '.mp4', 'video/webm': '.webm', 'video/quicktime': '.mov',
    'video/x-msvideo': '.avi', 'application/pdf': '.pdf',
    'application/zip': '.zip', 'application/octet-stream': '.bin',
}


def _is_textual_content_type(content_type):
    """True when the payload can be carried in the JSON envelope as text.

    Everything else is delivered as raw bytes: decoding an image or an audio
    file as UTF-8 replaces every non-ASCII byte, so the envelope would carry a
    file that is no longer the one the origin sent.
    """
    ct = (content_type or '').split(';', 1)[0].strip().lower()
    if not ct:
        return True
    if ct.startswith('text/'):
        return True
    if ct in ('application/json', 'application/xhtml+xml', 'application/xml',
              'application/javascript', 'application/ecmascript',
              'application/x-javascript'):
        return True
    return ct.endswith('+json') or ct.endswith('+xml')


def _safe_download_name(url, content_type, disposition=None):
    """Builds a storage-safe file name from the response's own naming hints."""
    name = ''
    if disposition:
        match = re.search(r"filename\*?=(?:UTF-8''|\")?([^\";]+)", disposition, re.I)
        if match:
            name = urllib.parse.unquote(match.group(1).strip().strip('"'))
    if not name:
        path = urllib.parse.urlparse(url).path
        name = urllib.parse.unquote(path.rsplit('/', 1)[-1]) if path else ''
    name = re.sub(r'[^A-Za-z0-9._-]+', '_', name).strip('._')[:80] or 'download'
    expected = _BINARY_EXTENSIONS.get((content_type or '').split(';', 1)[0].strip().lower())
    stem, extension = os.path.splitext(name)
    if expected:
        if extension.lower() != expected:
            name = (stem or 'download') + expected
    elif not extension:
        name += '.bin'
    return name


# Uploads from the guest are kept outside the repository. They are a test
# sink: the Studio proves the device sent the bytes, it does not pretend to be
# the destination a real website would provide.
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), 'interos_uploads')
MAX_UPLOAD_BYTES = 4 * 1024 * 1024
SPEEDTEST_MIN_BYTES = 1024
SPEEDTEST_MAX_BYTES = 1024 * 1024

# One 1x1 baseline JPEG. It is a real JPEG stream, not a placeholder, so the
# browser can download it and a decoder test can parse its markers.
_JPEG_1X1 = base64.b64decode(
    '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a'
    'HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAA'
    'AAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q=='
)


def _png_fixture():
    """Builds a small valid RGB PNG with no third-party encoder."""
    width = height = 8
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type None
        for x in range(width):
            raw.extend(((x * 32) & 0xFF, (y * 32) & 0xFF, 128))

    def chunk(kind, data):
        return (struct.pack('>I', len(data)) + kind + data
                + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    return (b'\x89PNG\r\n\x1a\n'
            + chunk(b'IHDR', ihdr)
            + chunk(b'IDAT', zlib.compress(bytes(raw), 9))
            + chunk(b'IEND', b''))


def _bmp_fixture():
    """Builds a 4x4 24-bit BMP with rows padded to four bytes."""
    width = height = 4
    pixels = bytearray()
    for y in range(height):
        row = bytearray()
        for x in range(width):
            row.extend((255 - x * 40, y * 40, 128))
        while len(row) % 4:
            row.append(0)
        pixels.extend(row)
    size = 14 + 40 + len(pixels)
    header = (b'BM' + struct.pack('<IHHI', size, 0, 0, 54))
    dib = struct.pack('<IiiHHIIiiII', 40, width, height, 1, 24, 0,
                      len(pixels), 2835, 2835, 0, 0)
    return header + dib + bytes(pixels)


def _ppm_fixture():
    width = height = 4
    body = bytearray()
    for y in range(height):
        for x in range(width):
            body.extend(((x * 60) & 0xFF, (y * 60) & 0xFF, 90))
    return b'P6\n4 4\n255\n' + bytes(body)


def _qoi_fixture():
    width = height = 4
    body = bytearray()
    for y in range(height):
        for x in range(width):
            body.append(0xFE)  # QOI_OP_RGB
            body.extend(((x * 60) & 0xFF, (y * 60) & 0xFF, 90))
    return (b'qoif' + struct.pack('>IIBB', width, height, 3, 0)
            + bytes(body) + b'\x00' * 7 + b'\x01')


def _wav_fixture():
    """Builds 0.25 s of a 440 Hz 16-bit mono tone at 8 kHz."""
    buf = io.BytesIO()
    rate = 8000
    frames = rate // 4
    with wave.open(buf, 'wb') as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        samples = bytearray()
        for i in range(frames):
            value = int(12000 * math.sin(2 * math.pi * 440 * i / rate))
            samples.extend(struct.pack('<h', value))
        out.writeframes(bytes(samples))
    return buf.getvalue()


def _raw_fixture():
    """36x72 RGB24 frames, the shape the video player's RAW decoder expects."""
    width, height = 36, 72
    body = bytearray()
    for y in range(height):
        for x in range(width):
            body.extend(((x * 7) & 0xFF, (y * 3) & 0xFF, 64))
    return bytes(body)


def _mp3_fixture():
    """Eight silent MPEG-1 Layer III frames at 44.1 kHz, 128 kbps.

    WHY real frames: an MP3 decoder reads frame headers, so a silent stream
    still has to be a frame stream. Zeroed main data decodes as silence,
    and the file claims no audio content it does not carry.
    """
    header = bytes.fromhex('fffb9000')  # MPEG-1 Layer III, 128 kbps, 44.1 kHz
    frame_size = 144 * 128000 // 44100  # 417 bytes, padding clear
    return (header + bytes(frame_size - 4)) * 8


def _mp4_box(box_type, payload):
    return struct.pack('>I', 8 + len(payload)) + box_type + payload


def _mp4_fixture():
    """A structurally valid ISO BMFF container with no tracks.

    WHY no tracks: a download exercises the container, and the device has
    no H.264 decoder. A sample claiming a video track the device cannot
    decode would be a false test.
    """
    ftyp = _mp4_box(b'ftyp', b'isom' + struct.pack('>I', 512) + b'isomiso2mp41')
    mvhd = (
        b'\x00\x00\x00\x00'                    # version 0, flags clear
        + struct.pack('>II', 0, 0)             # creation, modification
        + struct.pack('>I', 1000)              # timescale
        + struct.pack('>I', 0)                 # duration
        + struct.pack('>I', 0x00010000)        # rate 1.0
        + struct.pack('>H', 0x0100)            # volume 1.0
        + bytes(2)                             # reserved
        + bytes(8)                             # reserved
        + struct.pack('>9I', 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
        + bytes(24)                            # predefined
        + struct.pack('>I', 2)                 # next track id
    )
    return ftyp + _mp4_box(b'moov', _mp4_box(b'mvhd', mvhd))


# The only fixture names the gateway will serve. A name not in this table is
# a 404; the route never reads a path from the request.
_MEDIA_FIXTURES = {
    'sample.png': ('image/png', _png_fixture),
    'sample.jpg': ('image/jpeg', lambda: _JPEG_1X1),
    'sample.gif': ('image/gif', lambda: bytes.fromhex(
        '47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b')),
    'sample.bmp': ('image/bmp', _bmp_fixture),
    'sample.ppm': ('image/x-portable-pixmap', _ppm_fixture),
    'sample.qoi': ('image/qoi', _qoi_fixture),
    'sample.wav': ('audio/wav', _wav_fixture),
    'sample.mp3': ('audio/mpeg', _mp3_fixture),
    'sample.mjpeg': ('video/x-motion-jpeg', lambda: _JPEG_1X1 * 2),
    'sample.mp4': ('video/mp4', _mp4_fixture),
    'sample.raw': ('video/x-raw', _raw_fixture),
}
_MEDIA_FIXTURE_CACHE = {}


def media_fixture(name):
    """Returns (bytes, content_type) for an allowlisted fixture, or None."""
    entry = _MEDIA_FIXTURES.get(name)
    if entry is None:
        return None
    cache_key = name
    if cache_key not in _MEDIA_FIXTURE_CACHE:
        content_type, builder = entry
        _MEDIA_FIXTURE_CACHE[cache_key] = (builder(), content_type)
    return _MEDIA_FIXTURE_CACHE[cache_key]


def local_fixture_target(url_str):
    """Names the fixture when `url_str` is the gateway's own fixture route.

    WHY the proxy recognises this one URL: the guest browses through the
    proxy, and the proxy's SSRF boundary refuses loopback by design. The
    fixture table is the gateway's own data, so serving it here is a local
    read of an allowlisted name, not an outbound request. Every other
    loopback URL stays refused.
    """
    try:
        parsed = urllib.parse.urlparse(url_str)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost'):
        return None
    if port != 4300 or parsed.query or parsed.fragment:
        return None
    prefix = '/api/media/fixture/'
    if not parsed.path.startswith(prefix):
        return None
    name = parsed.path[len(prefix):]
    return name if name in _MEDIA_FIXTURES else None


def speedtest_payload(size):
    """Returns a deterministic payload of exactly `size` bytes.

    A repeated block is fine here: this measures the transport, and the
    response is never decompressed or rendered as a document.
    """
    block = bytes(range(256))
    return (block * ((size + len(block) - 1) // len(block)))[:size]


def is_safe_proxy_url(url_str):
    """Apply the same public-unicast policy used by the pinned transport."""
    safe, reason, _ = resolve_pinned_proxy_ip(url_str)
    return safe, reason


import http.client as _http_client

# SSRF deny set shared by the pinning resolver (mirrors tools/port_web.py): an
# address is forbidden unless it is public unicast.
_PROXY_BLOCKED_HOSTNAMES = frozenset({
    'localhost', 'localhost.localdomain', 'metadata.google.internal',
    'instance-data', 'instance-data.ec2.internal', '169.254.169.254',
})
_PROXY_EXTRA_DENY_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in (
        '0.0.0.0/8', '100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
        '240.0.0.0/4', '255.255.255.255/32', '::/128', '64:ff9b::/96',
        '64:ff9b:1::/48', '2001:db8::/32', '3ffe::/16', '5f00::/16',
    )
)


def _proxy_address_is_forbidden(ip):
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped
    if (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified or not ip.is_global):
        return True
    return any(ip.version == net.version and ip in net for net in _PROXY_EXTRA_DENY_NETWORKS)


def resolve_pinned_proxy_ip(url_str):
    """Validate an outbound URL and pin the one address it may connect to.

    Returns (safe, reason, pinned_ip). Every resolved address is checked (a
    hostile server can answer public + private), and the pinned address is what
    the socket connects to, so a second (rebinding) resolution between this check
    and the connection cannot move the fetch onto loopback/link-local metadata.
    """
    try:
        if not isinstance(url_str, str) or any(ord(c) < 32 or ord(c) == 127 or c == '\\' for c in url_str):
            return False, "Invalid URL characters.", None
        parsed = urllib.parse.urlparse(url_str)
        if parsed.scheme not in ('http', 'https'):
            return False, f"Scheme '{parsed.scheme}' not allowed. Only HTTP and HTTPS protocols are permitted.", None
        if parsed.username is not None or parsed.password is not None:
            return False, "User information is not permitted in proxy URLs.", None
        hostname = parsed.hostname
        if not hostname:
            return False, "Missing hostname in URL.", None
        lowered = hostname.lower().rstrip('.')
        if lowered in _PROXY_BLOCKED_HOSTNAMES or lowered.endswith('.local') or lowered.endswith('.internal'):
            return False, f"SSRF Boundary Violation: Target '{hostname}' is an internal reserved hostname.", None
        try:
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme == 'https' else 80
            if port == 0:
                return False, "Invalid port in URL.", None
        except ValueError as e:
            return False, f"Invalid port in URL: {e}", None
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except Exception as e:
            return False, f"Could not resolve host '{hostname}': {e}", None
        if not infos:
            return False, f"Could not resolve host '{hostname}': no addresses", None
        pinned = None
        for info in infos:
            ip_str = info[4][0]
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                return False, f"SSRF Boundary Violation: unparseable address '{ip_str}'.", None
            if _proxy_address_is_forbidden(ip):
                return False, f"SSRF Boundary Violation: Access to private/internal IP '{ip_str}' is forbidden.", None
            if pinned is None:
                pinned = ip_str
        return True, "OK", pinned
    except Exception as e:
        return False, f"Invalid URL: {e}", None


def _pinned_proxy_connection_class(base, pinned_ip):
    """A connection class that reaches pinned_ip while keeping the hostname, so
    the Host header, TLS SNI and certificate verification still name the origin."""
    class _PinnedConnection(base):
        def __init__(self, host, **kwargs):
            super().__init__(host, **kwargs)

            def _connect(address, timeout=None, source_address=None):
                return socket.create_connection((pinned_ip, address[1]), timeout, source_address)

            self._create_connection = _connect
    return _PinnedConnection


class _PinnedProxyHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ip):
        self._pinned_ip = pinned_ip
        super().__init__()

    def http_open(self, req):
        return self.do_open(_pinned_proxy_connection_class(_http_client.HTTPConnection, self._pinned_ip), req)


class _PinnedProxyHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ip, context):
        self._pinned_ip = pinned_ip
        self._context = context
        super().__init__(context=context)

    def https_open(self, req):
        return self.do_open(
            _pinned_proxy_connection_class(_http_client.HTTPSConnection, self._pinned_ip),
            req,
            context=self._context,
        )


def _browser_proxy_opener(pinned_ip):
    """An opener that can only reach the validated, pinned public origin.
    Built from an explicit handler list (no File/FTP/Data/Proxy handlers)."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(_PinnedProxyHTTPHandler(pinned_ip))
    opener.add_handler(_PinnedProxyHTTPSHandler(pinned_ip, _PROXY_SSL_CONTEXT))
    opener.add_handler(_ProxyRedirectPassthrough())
    return opener


class _SsrfGuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates every redirect hop with the same SSRF boundary.

    urllib follows redirects implicitly *after* the original URL was checked,
    so a public host could answer 302 "Location: http://127.0.0.1:44445/" and
    bounce the proxy onto the QEMU monitor or link-local metadata. Each hop
    must pass is_safe_proxy_url before it is followed.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe, reason = is_safe_proxy_url(newurl)
        if not safe:
            raise urllib.error.HTTPError(
                req.full_url, 502, f"SSRF Blocked on redirect: {reason}", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _proxy_ssl_context():
    """Returns the CA set the browser proxy verifies origins against.

    WHY certifi is preferred over the default context: on Windows the default
    context loads the system trust store, which on this host rejects the
    cross-signed Let's Encrypt chain Wikimedia serves as expired, while the
    current certifi bundle verifies the same chain. Verification stays on in
    both paths; only the CA set changes.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


_PROXY_SSL_CONTEXT = _proxy_ssl_context()


class _ProxyTLSHandler(urllib.request.HTTPSHandler):
    """The TLS handler the proxy verifies origins with.

    WHY a subclass: urllib installs an HTTPS handler of its own, and the
    handler with the lower order is the one that answers an https request.
    This one carries the CA set the proxy trusts, so the default handler
    never gets the chance to verify with a different store.
    """

    handler_order = 400


class _ProxyRedirectPassthrough(_SsrfGuardedRedirectHandler):
    """Validates a redirect target, then returns it instead of following it.

    WHY: redirects are part of the browser's protocol layer. The guest must
    see the status code, `Location`, `Set-Cookie` and the per-status method
    rule, and it must apply its own hop limit and loop detection. The SSRF
    boundary is not weakened by this: the target is checked here, and each
    hop is a new proxy request that passes `is_safe_proxy_url` again before
    any connection is opened.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe, reason = is_safe_proxy_url(newurl)
        if not safe:
            raise urllib.error.HTTPError(
                req.full_url, 502, f"SSRF Blocked on redirect: {reason}", headers, fp
            )
        return None


BROWSER_FIXTURE_PREFIX = '/api/browser/fixture/'
_BROWSER_FIXTURES = frozenset({
    'landing', 'redirect-relative', 'redirect-absolute', 'redirect-303',
    'redirect-307', 'loop-a', 'loop-b', 'cookie', 'form', 'gzip', 'cache',
    'no-store',
})


def local_browser_fixture_target(url_str):
    """Names a browser-protocol fixture served by the gateway itself.

    WHY these are local: the proxy's SSRF boundary refuses loopback by
    design, so a test of redirects, cookies, POST bodies or gzip cannot
    point at another loopback server. These fixtures are the gateway's own
    deterministic responses, served through the same envelope the browser
    uses for a real origin.
    """
    try:
        parsed = urllib.parse.urlparse(url_str)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost'):
        return None
    if port != 4300 or parsed.fragment:
        return None
    if not parsed.path.startswith(BROWSER_FIXTURE_PREFIX):
        return None
    name = parsed.path[len(BROWSER_FIXTURE_PREFIX):]
    return name if name in _BROWSER_FIXTURES else None


def _browser_fixture_response(name, method, query, request_headers, body):
    """Returns (status, [(header, value)], body_bytes) for one fixture."""
    encoding = (request_headers.get('Accept-Encoding') or '').lower()
    cookie_header = request_headers.get('Cookie') or ''
    if name == 'landing':
        return 200, [('Content-Type', 'text/html; charset=utf-8')], (
            b'<html><body><h1>Landing</h1><p>The redirected request arrived.</p></body></html>'
        )
    if name == 'redirect-relative':
        return 302, [
            ('Location', '/api/browser/fixture/landing'),
            ('Set-Cookie', 'redirected=1; Path=/; HttpOnly'),
            ('Content-Type', 'text/html; charset=utf-8'),
        ], b'<html><body>moved</body></html>'
    if name == 'redirect-absolute':
        return 301, [
            ('Location', 'http://127.0.0.1:4300/api/browser/fixture/landing'),
            ('Set-Cookie', 'absolute=1; Path=/'),
            ('Content-Type', 'text/html; charset=utf-8'),
        ], b'<html><body>moved</body></html>'
    if name == 'redirect-303':
        return 303, [
            ('Location', '/api/browser/fixture/landing'),
            ('Content-Type', 'text/html; charset=utf-8'),
        ], b'<html><body>see other</body></html>'
    if name == 'redirect-307':
        return 307, [
            ('Location', '/api/browser/fixture/form'),
            ('Content-Type', 'text/html; charset=utf-8'),
        ], b'<html><body>temporary</body></html>'
    if name == 'loop-a':
        return 302, [('Location', '/api/browser/fixture/loop-b')], b'loop'
    if name == 'loop-b':
        return 302, [('Location', '/api/browser/fixture/loop-a')], b'loop'
    if name == 'cookie':
        return 200, [
            ('Content-Type', 'text/html; charset=utf-8'),
            ('Set-Cookie', 'sid=live123; Path=/; HttpOnly'),
            ('Set-Cookie', 'theme=dark; Path=/; Max-Age=3600'),
        ], b'<html><body><h1>Cookie</h1><p>The jar was given two cookies.</p></body></html>'
    if name == 'form':
        digest = hashlib.sha256(body).hexdigest()
        text = (
            '<html><body><h1>Form received</h1>'
            f'<p>method={method}</p><p>query={query}</p>'
            f'<p>content_type={request_headers.get("Content-Type", "")}</p>'
            f'<p>cookie={cookie_header}</p>'
            f'<p>length={len(body)}</p><p>sha256={digest}</p>'
            f'<p>body={body[:512].decode("utf-8", errors="replace")}</p>'
            '</body></html>'
        ).encode('utf-8')
        return 200, [('Content-Type', 'text/html; charset=utf-8')], text
    if name == 'gzip':
        plain = (
            b'<html><body><h1>Compressed</h1>'
            b'<p>This body arrived as one gzip member over the proxy.</p>'
            b'</body></html>'
        )
        if 'gzip' in encoding:
            compressed = gzip_compress(plain)
            return 200, [
                ('Content-Type', 'text/html; charset=utf-8'),
                ('Content-Encoding', 'gzip'),
            ], compressed
        return 200, [('Content-Type', 'text/html; charset=utf-8')], plain
    if name == 'cache':
        etag = '"v1"'
        if request_headers.get('If-None-Match') == etag:
            return 304, [('ETag', etag), ('Cache-Control', 'max-age=60')], b''
        return 200, [
            ('Content-Type', 'text/html; charset=utf-8'),
            ('ETag', etag),
            ('Last-Modified', 'Wed, 21 Oct 2015 07:28:00 GMT'),
            ('Cache-Control', 'max-age=60'),
        ], b'<html><body><h1>Cached</h1><p>ETag v1.</p></body></html>'
    if name == 'no-store':
        return 200, [
            ('Content-Type', 'text/html; charset=utf-8'),
            ('Cache-Control', 'no-store'),
            ('ETag', '"never"'),
        ], b'<html><body><h1>No store</h1></body></html>'
    return 404, [('Content-Type', 'text/plain')], b'unknown fixture'


def gzip_compress(payload):
    """Compresses one gzip member with the standard library's zlib."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    return compressor.compress(payload) + compressor.flush()


def verify_and_install_rapp(body, pkg_name):
    """Validate and install the canonical binary RAPP v2 format.

    Device Studio performs structural, digest, and Ed25519 signature checks.
    Publisher trust/revocation remains a guest/kernel decision; Studio never
    upgrades a package to trusted merely because its embedded signature verifies.
    The original binary package is stored unchanged.
    """
    import binascii
    from cryptography.hazmat.primitives.asymmetric import ed25519

    HEADER_SIZE = 0xB4
    SIGNATURE_OFFSET = 0x70
    SIGNATURE_SIZE = 64
    MAX_CAPABILITIES = 1024

    if len(body) < HEADER_SIZE:
        return False, "RAPP v2 package is shorter than the canonical header.", None
    arch_id = int.from_bytes(body[6:8], "little")
    if arch_id not in (0, 3):
        return False, "The current guest transport accepts x86_64 RAPP packages only.", None
    if body[:4] != b"RAPP":
        return False, "Invalid RAPP magic.", None
    if int.from_bytes(body[4:6], "little") != 2:
        return False, "Unsupported RAPP format version; expected v2.", None

    arch_names = {0: "x86_64", 1: "aarch64", 2: "riscv64", 3: "web"}
    if arch_id not in arch_names:
        return False, "Unsupported RAPP architecture.", None

    raw_id = body[8:40].split(b"\0", 1)[0]
    try:
        app_id = raw_id.decode("utf-8")
    except UnicodeDecodeError:
        return False, "RAPP package ID is not valid UTF-8.", None
    if not app_id or len(app_id) > 32:
        return False, "Invalid RAPP package ID.", None

    publisher_key = body[40:72]
    if publisher_key == b"\0" * 32:
        return False, "RAPP publisher key is empty.", None

    version = tuple(int.from_bytes(body[o:o + 2], "little") for o in (72, 74, 76))
    cap_count = int.from_bytes(body[78:80], "little")
    if cap_count > MAX_CAPABILITIES:
        return False, "RAPP capability count exceeds the canonical limit.", None

    payload_digest = body[0x50:0x70]
    signature = body[SIGNATURE_OFFSET:SIGNATURE_OFFSET + SIGNATURE_SIZE]
    payload_len = int.from_bytes(body[0xB0:0xB4], "little")
    caps_end = HEADER_SIZE + cap_count * 2
    payload_end = caps_end + payload_len
    if caps_end > len(body) or payload_end != len(body):
        return False, "RAPP v2 payload bounds are invalid.", None

    capabilities = []
    for i in range(cap_count):
        cap = int.from_bytes(body[HEADER_SIZE + i * 2:HEADER_SIZE + i * 2 + 2], "little")
        if cap < 1 or cap > 33:
            return False, f"Unknown RAPP capability ID {cap}.", None
        capabilities.append(cap)

    payload = body[caps_end:payload_end]
    if hashlib.sha256(payload).digest() != payload_digest:
        return False, "RAPP payload SHA-256 digest mismatch.", None

    signed_message = (
        body[:SIGNATURE_OFFSET]
        + b"\0" * SIGNATURE_SIZE
        + body[SIGNATURE_OFFSET + SIGNATURE_SIZE:caps_end]
        + payload
    )
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(publisher_key).verify(signature, signed_message)
    except Exception:
        return False, "RAPP Ed25519 signature verification failed.", None

    safe_name = os.path.basename(pkg_name or f"{app_id}.rapp")
    if not safe_name.endswith(".rapp"):
        safe_name = f"{safe_name}.rapp"
    filename = safe_name

    sha256 = hashlib.sha256(body).hexdigest()
    version_text = ".".join(str(v) for v in version)
    app_entry = {
        "id": app_id,
        "name": app_id,
        "filename": filename,
        "format": "Rust App Package (RAPP v2 web/wasm)" if arch_id == 3 else "Rust App Package (RAPP v2 binary)",
        "type": "Web / WASM Sandbox (Ring 3)" if arch_id == 3 else "Sovereign Ring 3",
        "size": len(body),
        "sha256": sha256[:16] + "...",
        "status": "Signature verified; guest trust required",
        "capabilities": capabilities,
        "permissions": capabilities,
        "version": version_text,
        "signature_verified": True,
        "publisher_trusted": False,
        "public_key": binascii.hexlify(publisher_key).decode("ascii")[:16] + "...",
        "arch": arch_names[arch_id],
        "payload_size": payload_len,
    }
    # Record what this host actually wrote, so a later Packages-table read can
    # report the real file and the real digest instead of "SHA-256 unavailable"
    # for a package the Studio itself just ingested.
    SIDELOAD_LEDGER[app_id] = {
        "filename": filename,
        "sha256": sha256[:16] + "...",
        "format": "Rust App Package (RAPP v2 web/wasm)" if arch_id == 3 else "Rust App Package (RAPP v2 binary)",
    }
    return True, "RAPP v2 signature and integrity verified; guest trust remains authoritative", app_entry


def guest_command_lines(command, end_marker, timeout=8):
    """Run a development command in the guest and return only its response lines."""
    with telemetry_lock:
        start = len(serial_lines)
    ok, msg = send_guest_serial_command(command, None, timeout=timeout)
    if not ok:
        return False, [msg]
    deadline = time.time() + timeout
    while time.time() < deadline:
        with telemetry_lock:
            lines = list(serial_lines[start:])
        if any(end_marker in line for line in lines):
            return True, lines
        time.sleep(0.05)
    return False, lines

# The last frame-timing answer and when it was taken.
#
# WHY it is cached: every question about the frame timing makes the guest
# print a diagnostics dump, and the studio asks once a second. The console
# carries the guest's commands as well as the guest's log, so the dumps were
# filling it while the touch and navigation commands were written into it --
# and a command written into a full console is lost, with neither side
# noticing. The answer changes once per frame, so a second and a half of it
# is a second and a half of a frame.
_FRAME_TIMING_CACHE = {"at": 0.0, "value": None}


def extract_frame_timing():
    """Ask the guest for its most recent flip and report what it actually cost.

    WHY this exists rather than a displayed constant: the DRM/KMS tab used to
    read "60 Hz VSYNC" from a literal in index.html. Nothing in this Studio ever
    measured a refresh rate, and nothing in it can -- the guest publishes a flip
    count and the cycle cost of each flip through `[DIAG_STATE]`, and a refresh
    rate is a property of hardware the emulated scanout does not have. Printing
    60 next to a panel whose own table says "no live compositor-plane telemetry
    is currently exposed by the guest" put a specific number on the one claim
    the panel had already admitted it could not support.

    The two cycle counts are real. They are the cost of compositing one flip and
    of presenting it, in TSC cycles, as measured by the display path. Converting
    them to a refresh rate needs a wall-clock interval the guest does not
    currently export, so this reports cycles and says so, rather than dividing
    by a made-up frame budget to manufacture a frequency.

    The flip number is returned alongside the cost for the reason
    `performance::last_frame` gives: two reads showing the same flip number mean
    the second sampled the same frame again, not a cheaper one.

    WHY the answer is cached: the console carries the guest's commands as well
    as the guest's log, and every one of these questions makes the guest print
    a diagnostics dump. The studio asks for the status once a second, and a
    dump is hundreds of bytes, so the console was busy with the dump while the
    touch and navigation commands were written -- and a command written into a
    full console is lost, with neither side noticing. The answer changes once
    per frame, so a second and a half of it is a second and a half of a
    frame, and the console is left for the input.
    """
    now = time.time()
    cached = _FRAME_TIMING_CACHE.get("value")
    if cached is not None and now - _FRAME_TIMING_CACHE.get("at", 0.0) < 1.5:
        return cached
    ok, lines = guest_command_lines("DIAG_STATE", "[DIAG_STATE]", timeout=8)
    latest = None
    for line in lines:
        if "[DIAG_STATE]" not in line:
            continue
        values = parse_key_values(line.split("]", 1)[1].strip())
        if "last_flip" in values:
            latest = values
    if latest is None:
        return {
            "status": "UNAVAILABLE",
            "source": "GUEST_TELEMETRY",
            "detail": "The guest reported no flip telemetry. Older guests do not "
                      "publish it; this is 'unknown', not a zero-cost frame.",
        }
    try:
        flip = int(latest.get("last_flip", 0))
        compose = int(latest.get("last_flip_compose_cycles", 0))
        present = int(latest.get("last_flip_present_cycles", 0))
    except (TypeError, ValueError):
        _FRAME_TIMING_CACHE["at"] = now
        _FRAME_TIMING_CACHE["value"] = {
            "status": "UNAVAILABLE",
            "source": "GUEST_TELEMETRY",
            "detail": "The guest published a flip record this build could not parse.",
        }
        return _FRAME_TIMING_CACHE["value"]
    _FRAME_TIMING_CACHE["at"] = now
    _FRAME_TIMING_CACHE["value"] = {
        "status": "AVAILABLE",
        "source": "GUEST_TELEMETRY",
        "last_flip": flip,
        "compose_cycles": compose,
        "present_cycles": present,
        "total_cycles": compose + present,
        "refresh_rate_hz": None,
        "detail": "Cycle counts for the most recent scanout flip. The guest "
                  "exports no wall-clock interval per frame, so these cannot be "
                  "converted to a refresh rate without inventing one.",
    }
    return _FRAME_TIMING_CACHE["value"]


def is_safe_guest_path(path, writable=False):
    if not isinstance(path, str) or len(path) == 0 or len(path) > 192:
        return False
    if not path.startswith("/") or "\\" in path or ".." in path or "//" in path:
        return False
    if any(ord(ch) < 0x20 or ch in "|;&$'\\\"" for ch in path):
        return False
    # WHY /storage media directories are writable too: a Studio screenshot or
    # a host-delivered download is a document the guest's Gallery and File
    # Manager are supposed to list. Confining host writes to /data/ would put
    # those files where no media app looks.
    #
    # WHY /storage/models is in the list: an offline model import lands there,
    # and the File Manager lists it beside the photos it took. The guest makes
    # the same decision on its side; this list is the host's convenience, not
    # its authority.
    writable_roots = ("/data/", "/storage/photos/", "/storage/pictures/", "/storage/videos/", "/storage/models/")
    if writable and not path.startswith(writable_roots):
        return False
    return all(part and part not in (".", "..") for part in path.split("/") if part)

def is_safe_package_id(value):
    return isinstance(value, str) and 1 <= len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value) is not None

def is_safe_publisher(value):
    return isinstance(value, str) and 1 <= len(value) <= 32 and re.fullmatch(r"[A-Za-z0-9._-]+", value) is not None

# -----------------------------------------------------------------------------
# WebApp Porting Engine & Live HMR State
# -----------------------------------------------------------------------------
web_hmr_events = []
web_hmr_cond = threading.Condition()
runtime_permission_grants = {}  # key: (app_id, permission) -> bool

def guest_fs_list(path):
    if not is_safe_guest_path(path):
        return False, "invalid guest path", []
    ok, lines = guest_command_lines(f"STUDIO_FS_LIST {path}", f"LIST_OK path={path}")
    entries = []
    for line in lines:
        if line.startswith("[STUDIO_FS_ENTRY] path="):
            payload = line.split(" ", 2)[-1]
            parts = payload.split("|")
            if len(parts) == 3:
                entries.append({
                    "name": parts[0],
                    "isDir": parts[1] == "dir",
                    "size": int(parts[2]) if parts[2].isdigit() else 0,
                })
    return ok, None if ok else (lines[-1] if lines else "guest filesystem unavailable"), entries

def guest_fs_read(path):
    if not is_safe_guest_path(path):
        return False, 'invalid guest path', ''
    chunks = []
    offset = 0
    while offset < 8192:
        ok, lines = guest_command_lines(f"STUDIO_FS_READ {path} {offset} 192", "[STUDIO_FS_READ]", timeout=5)
        if not ok:
            return False, lines[-1] if lines else "guest filesystem unavailable", ''
        match = next((line for line in lines if line.startswith("[STUDIO_FS_READ]")), None)
        if not match:
            return False, "guest read returned no data", ''
        fields = dict(part.split("=", 1) for part in match.split() if "=" in part)
        raw = bytes.fromhex(fields.get("hex", ""))
        chunks.append(raw)
        if len(raw) < 192:
            break
        offset += len(raw)
    data = b"".join(chunks)
    return True, None, data.decode("utf-8", errors="replace")

MAX_GUEST_STUDIO_FILE_BYTES = 8192

def guest_fs_write_bytes(path, raw):
    """Streams opaque bytes into the guest over the COM1 filesystem channel.

    WHY a bytes variant: the text writer decodes UTF-8, and a screenshot is
    RGB bytes. The console already carries hex chunks, so the transport stays
    the same; only the caller's buffer changes.
    """
    if not is_safe_guest_path(path, writable=True):
        return False, 'guest writes are restricted to /data and media storage'
    if len(raw) == 0 or len(raw) > MAX_GUEST_STUDIO_FILE_BYTES:
        return False, f'guest file exceeds {MAX_GUEST_STUDIO_FILE_BYTES}-byte limit'
    ok, lines = guest_command_lines(f"STUDIO_FS_BEGIN {path} {len(raw)}", f"WRITE_READY path={path}", timeout=5)
    if not ok:
        return False, lines[-1] if lines else "guest filesystem unavailable"
    for offset in range(0, len(raw), 192):
        chunk = raw[offset:offset + 192].hex()
        ok, lines = guest_command_lines(f"STUDIO_FS_CHUNK {offset} {chunk}", f"CHUNK_OK offset={offset}", timeout=5)
        if not ok:
            return False, lines[-1] if lines else "guest filesystem chunk failed"
    ok, lines = guest_command_lines("STUDIO_FS_COMMIT", "WRITE_OK", timeout=8)
    return ok, None if ok else (lines[-1] if lines else "guest filesystem commit failed")

def guest_fs_write(path, content):
    return guest_fs_write_bytes(path, content.encode("utf-8"))

# What this Studio actually put on the host disk, keyed by package id.
#
# WHY this exists: the guest's package registry line carries id, version, state,
# process, name and icon. It does not carry the file the package was loaded from
# and it does not carry a digest. The Packages tab nonetheless had a PACKAGE FILE
# column and a digest cell, so every row rendered an empty cell and the literal
# text "SHA-256 unavailable" -- for all 16 packages, including ones the Studio
# had itself just written to /data/apps/ and hashed.
#
# For a package in this ledger the digest below is the real SHA-256 of the file
# this host wrote. It is not the guest's trust decision, and it is not offered as
# one -- `verify_and_load_sideloaded_package` returns "guest trust remains
# authoritative" for exactly that reason. For every other package there is no
# host file to describe, and the row says so rather than showing a blank.
SIDELOAD_LEDGER = {}


FIRST_PARTY_APP_IDS = frozenset({
    "org.interos.launcher", "org.interos.compositor", "org.interos.init",
    "org.interos.settings", "org.interos.calculator", "org.interos.dialer",
    "org.interos.vault", "org.interos.camera", "org.interos.browser",
    "org.interos.messages", "org.interos.calendar", "org.interos.music",
    "org.interos.file_manager", "org.interos.gallery",
    "org.interos.notes"
})

def guest_package_catalog():
    ok, lines = guest_command_lines("STUDIO_PKG_LIST", "[STUDIO_PKG] END", timeout=8)
    if not ok:
        return False, lines[-1] if lines else "guest package registry unavailable", []
    packages = []
    for line in lines:
        if not line.startswith("[STUDIO_PKG] id="):
            continue
        fields = dict(part.split("=", 1) for part in line[len("[STUDIO_PKG] "):].split() if "=" in part)
        pkg_id = fields.get("id", "")
        entry = {
            "id": pkg_id,
            "version": fields.get("version", ""),
            "status": fields.get("state", "unknown"),
            "process": fields.get("process", ""),
            "name": fields.get("name", fields.get("id", "")).replace("_", " "),
            "icon": fields.get("icon", "APP"),
            "source": "GUEST_REGISTRY",
        }
        # First-party apps embedded in kernel image are always KERNEL_EMBEDDED.
        # Studio never misclassifies first-party native apps (such as Notes) as sideloaded/web.
        known = SIDELOAD_LEDGER.get(pkg_id) if pkg_id not in FIRST_PARTY_APP_IDS else None
        if known:
            entry["filename"] = known.get("filename")
            entry["sha256"] = known.get("sha256")
            entry["format"] = known.get("format")
            entry["origin"] = "SIDELOADED_VIA_STUDIO"
        else:
            entry["filename"] = None
            entry["sha256"] = None
            entry["format"] = None
            entry["origin"] = "KERNEL_EMBEDDED"
        packages.append(entry)
    return True, None, packages


ALLOWED_LOCAL_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})

def is_permitted_local_host(hostname):
    """Validate that hostname is strictly an explicitly permitted local loopback identifier.

    Accepts:
      - 'localhost'
      - IPv4 loopback ('127.0.0.1' and any address in 127.0.0.0/8)
      - IPv6 loopback ('::1' and '::ffff:127.0.0.1')
    Rejects:
      - Any external domain (e.g. attacker.com, localhost.attacker.com)
      - Non-loopback IPs (0.0.0.0, 192.168.x.x, 10.x.x.x, 169.254.x.x, etc.)
      - Malformed or empty strings
    """
    if not hostname or not isinstance(hostname, str):
        return False
    h = hostname.strip().lower()
    if h == 'localhost':
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def _parse_authority(authority):
    """Parses a host[:port] authority string, supporting IPv6 bracket notation.

    Returns (hostname, port) or (None, None) if malformed.
    """
    if not authority or not isinstance(authority, str):
        return None, None
    s = authority
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c in '/?#@\\\\' for c in s):
        return None, None
    try:
        parsed = urllib.parse.urlsplit(f'//{s}')
        if not parsed.hostname or parsed.path or parsed.query or parsed.fragment or s.endswith(':'):
            return None, None
        port = parsed.port
        if port == 0:
            return None, None
        return parsed.hostname, port
    except (ValueError, IndexError):
        return None, None


POST_ONLY_ROUTES = frozenset({
    '/api/qemu/launch',
    '/api/qemu/stop',
    '/api/qemu/reboot',
    '/api/qemu/reset',
    '/api/qemu/cmd',
    '/api/serial/write',
    '/api/rapp/trust',
    '/api/rapp/install',
    '/api/rapp/uninstall',
    '/api/apps/uninstall',
    '/api/apps/launch',
    '/api/rapp/launch',
    '/api/rapp/ipc',
    '/api/hardware/orientation',
    '/api/orientation',
    '/api/hardware/sensor_inject',
    '/api/sensors/inject',
    '/api/battery/set',
    '/api/biometrics/fingerprint',
    '/api/killswitch/toggle',
    '/api/touch/event',
    '/api/pointer/hmp_event',
    '/api/input/key',
    '/api/power/state',
    '/api/themes/apply',
    '/api/themes/save',
    '/api/themes/bootloader',
    '/api/fs/read',
    '/api/fs/write',
    '/api/screenshot/save',
    '/api/telephony/dial',
    '/api/telephony/hangup',
    '/api/telephony/data/toggle',
    '/api/telephony/sms/send',
    '/api/telephony/at_cmd',
    '/api/web/import',
    '/api/web/hmr/notify',
    '/api/permission/request',
    '/api/speedtest/upload',
    '/api/browser/upload',
})

GET_ONLY_ROUTES = frozenset({
    '/api/status',
    '/api/qemu/status',
    '/api/qemu/telemetry',
    '/api/screen/raw',
    '/api/screen/binary_stream',
    '/api/screen/metrics',
    '/api/screen/frame',
    '/api/themes',
    '/api/apps/list',
    '/api/kernel/frame-timing',
    '/api/rapp/list',
    '/api/telephony/status',
    '/api/telephony/sms/list',
    '/api/pmic/status',
    '/api/kernel/processes',
    '/api/kernel/ipc',
    '/api/device/profiles',
    '/api/web/hmr',
    '/api/speedtest/download',
})


class StudioAPIHandler(http.server.SimpleHTTPRequestHandler):
    """Extended handler with API endpoints for QEMU control, serial logs, and live telemetry."""

    extensions_map = {
        '': 'application/octet-stream',
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.mjs': 'application/javascript; charset=utf-8',
        '.json': 'application/json',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.svg': 'image/svg+xml',
        '.wasm': 'application/wasm',
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def end_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Expires', '0')
        super().end_headers()

    # Largest request body the API will buffer. Content-Length is entirely
    # client-controlled, so an unbounded read lets any local page advertise a
    # multi-gigabyte payload and exhaust memory before a single payload byte
    # is inspected.
    MAX_POST_BYTES = 64 * 1024 * 1024
    MAX_DRAIN_BYTES = 64 * 1024

    def _send_json(self, status, payload, headers=None):
        """Writes a JSON response so rejections match regular replies."""
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        if getattr(self, 'close_connection', False):
            self.send_header('Connection', 'close')
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _drain_incoming_body_if_any(self):
        """Reads and discards incoming body up to MAX_DRAIN_BYTES so early rejections don't RST.

        If Content-Length exceeds MAX_DRAIN_BYTES or is missing/malformed, the body cannot
        be safely consumed without unbounded overhead. In that case, drains up to
        MAX_DRAIN_BYTES and closes the connection to prevent smuggling or desynchronization.
        """
        raw = self.headers.get('Content-Length')
        if not raw:
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                self.close_connection = True
            return
        try:
            cl = int(raw)
            if cl < 0:
                self.close_connection = True
                return
            if cl <= self.MAX_DRAIN_BYTES:
                self._drain_body(cl)
            else:
                self._drain_body(self.MAX_DRAIN_BYTES)
                self.close_connection = True
        except (TypeError, ValueError):
            self.close_connection = True

    def _send_method_not_allowed(self, allowed='GET, POST, OPTIONS'):
        self._drain_incoming_body_if_any()
        self._send_json(405, {
            'success': False,
            'error': f'Method {self.command} not allowed'
        }, headers={'Allow': allowed})

    def _validate_body_framing(self):
        """Accept only one decimal Content-Length and no Transfer-Encoding."""
        values = self.headers.get_all('Content-Length', [])
        if (self.headers.get_all('Transfer-Encoding', []) or len(values) > 1
                or (values and not re.fullmatch(r'[0-9]{1,10}', values[0]))):
            self.close_connection = True
            self._send_json(400, {'success': False, 'error': 'Invalid request body framing'})
            return False
        return True

    def _bounded_content_length(self):
        """Validates Content-Length before any body is buffered.

        Returns the byte count when the header is sane and within
        MAX_POST_BYTES; otherwise answers 400/413 itself and returns None so
        the caller can stop. Oversized bodies are drained (up to 1 MiB) and the
        connection is closed, mirroring the /api/qemu/cmd payload guard, so
        unread bytes cannot desynchronise a keep-alive stream.
        """
        raw = self.headers.get('Content-Length', '0')
        try:
            length = int(raw)
        except (TypeError, ValueError):
            length = -1
        if length < 0:
            self.close_connection = True
            self._send_json(400, {'success': False, 'error': 'Invalid Content-Length'})
            return None
        if length > self.MAX_POST_BYTES:
            self.close_connection = True
            self.send_response(413)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Connection', 'close')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return None
        return length

    def _browser_proxy_reply(self, target_url, status, headers, data, truncated=False):
        """Sends one upstream result to the browser in the proxy envelope.

        Header fields the browser needs are copied by name. Multiple
        `Set-Cookie` fields are joined with a newline because that is the one
        header that legitimately repeats, and JSON escapes the newline so the
        byte stream stays valid. A compressed or non-UTF-8 body travels as
        base64: the browser owns decompression and charset conversion, and a
        text field would have re-encoded the origin's bytes.
        """
        header_map = {}
        set_cookies = []
        content_type = 'text/html'
        content_encoding = ''
        for name, value in headers:
            lower = name.lower()
            if lower == 'set-cookie':
                set_cookies.append(value)
            elif lower == 'content-type':
                content_type = value
            elif lower == 'content-encoding':
                content_encoding = value
            elif lower in ('location', 'etag', 'last-modified', 'cache-control'):
                header_map[lower] = value

        payload = {
            'success': True,
            'url': target_url,
            'status': status,
            'content_type': content_type,
        }
        if header_map:
            payload.update(header_map)
        if set_cookies:
            payload['set_cookie'] = '\n'.join(set_cookies)
        if truncated:
            payload['truncated'] = True
        if content_encoding:
            payload['content_encoding'] = content_encoding
            payload['body_b64'] = base64.b64encode(data).decode('ascii')
        else:
            charset = ''
            match = re.search(r'charset\s*=\s*"?([^";\s]+)', content_type, re.I)
            if match:
                charset = match.group(1).lower()
            if charset and charset not in ('utf-8', 'utf8', 'us-ascii', 'ascii'):
                payload['body_b64'] = base64.b64encode(data).decode('ascii')
            else:
                payload['html'] = data.decode('utf-8', errors='replace')
        self._send_json(200, payload, headers={'Connection': 'close'})

    def _handle_browser_proxy(self, parsed_path, method, body):
        """Fetches one target for the browser, preserving the HTTP protocol.

        The method and body are forwarded, the caller's Cookie, conditional
        and content headers are forwarded, redirects are returned rather than
        followed, and `Location` / `Set-Cookie` / validators come back in the
        envelope. The SSRF check is unchanged and still runs before any
        outbound connection.
        """
        query = urllib.parse.parse_qs(parsed_path.query)
        target_url = query.get('url', [''])[0]
        if not target_url:
            self._send_json(400, {'success': False, 'error': 'Missing url parameter'})
            return

        fixture_name = local_fixture_target(target_url)
        if fixture_name is not None:
            data, content_type = media_fixture(fixture_name)
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Interos-Filename', fixture_name)
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)
            return

        browser_fixture = local_browser_fixture_target(target_url)
        if browser_fixture is not None:
            parsed_target = urllib.parse.urlparse(target_url)
            incoming = {
                'Accept-Encoding': self.headers.get('Accept-Encoding') or '',
                'Cookie': self.headers.get('Cookie') or '',
                'Content-Type': self.headers.get('Content-Type') or '',
                'If-None-Match': self.headers.get('If-None-Match') or '',
                'If-Modified-Since': self.headers.get('If-Modified-Since') or '',
            }
            status, fixture_headers, fixture_body = _browser_fixture_response(
                browser_fixture, method, parsed_target.query, incoming, body)
            self._browser_proxy_reply(target_url, status, fixture_headers, fixture_body)
            return

        # Validation and connection use one resolution result. A failed pin
        # must never fall back to urllib's unrestricted DNS or proxy handlers.
        safe, reason, pinned_ip = resolve_pinned_proxy_ip(target_url)
        if not safe or pinned_ip is None:
            self._send_json(403, {'success': False, 'error': f"SSRF Blocked: {reason}"})
            return

        request_headers = {
            'User-Agent': 'InterOS-DeviceStudio/1.0',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
        }
        for name in ('Cookie', 'Accept-Encoding', 'Content-Type', 'If-None-Match', 'If-Modified-Since'):
            value = self.headers.get(name)
            if value:
                request_headers[name] = value

        data = body if method not in ('GET', 'HEAD', 'OPTIONS') else None
        request = urllib.request.Request(
            target_url, data=data, headers=request_headers, method=method)
        # Pin the connection to the address the SSRF guard validated: the socket
        # reaches pinned_ip regardless of any second DNS answer, so a rebind
        # between the check above and this connect cannot reach loopback/metadata.
        opener = _browser_proxy_opener(pinned_ip)
        try:
            response = opener.open(request, timeout=6)
        except urllib.error.HTTPError as error:
            # A 3xx (and any 4xx/5xx) is the origin's answer, not a proxy
            # failure. It is forwarded with its status and headers.
            response = error
        except Exception as error:
            self._send_json(200, {
                'success': False,
                'url': target_url,
                'error': str(error),
            })
            return

        try:
            raw_data = response.read(1048577)
            status = getattr(response, 'status', None) or response.code
            headers = list(response.headers.items())
            content_type = response.headers.get('Content-Type', 'text/html')
            disposition = response.headers.get('Content-Disposition')
            content_encoding = response.headers.get('Content-Encoding', '')
        except Exception as error:
            self._send_json(200, {'success': False, 'url': target_url, 'error': str(error)})
            return
        finally:
            try:
                response.close()
            except Exception:
                pass

        truncated = len(raw_data) > 1048576
        if truncated:
            raw_data = raw_data[:1048576]

        if status in (301, 302, 303, 307, 308) or 300 <= status < 400:
            self._browser_proxy_reply(
                target_url, status, headers, raw_data, truncated)
            return

        if not _is_textual_content_type(content_type):
            # Binary bytes are handed over unchanged, including a
            # Content-Encoding the browser can decode for itself.
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(raw_data)))
            self.send_header('X-Interos-Filename', _safe_download_name(target_url, content_type, disposition))
            if content_encoding:
                self.send_header('Content-Encoding', content_encoding)
            if truncated:
                self.send_header('X-Interos-Truncated', '1')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(raw_data)
            return

        if content_encoding or status < 200 or status == 304:
            self._browser_proxy_reply(
                target_url, status, headers, raw_data, truncated)
            return

        text_content = raw_data.decode('utf-8', errors='replace')

        # Inject base tag and viewport so modern websites render CSS, images, and fonts correctly
        if 'html' in content_type.lower():
            base_tag = f'<base href="{html.escape(target_url, quote=True)}"><meta name="viewport" content="width=device-width, initial-scale=1.0">'
            if '<head>' in text_content:
                text_content = text_content.replace('<head>', f'<head>{base_tag}', 1)
            elif '<head ' in text_content:
                idx = text_content.find('>', text_content.find('<head '))
                if idx != -1:
                    text_content = text_content[:idx+1] + base_tag + text_content[idx+1:]
            elif '<HEAD>' in text_content:
                text_content = text_content.replace('<HEAD>', f'<HEAD>{base_tag}', 1)
            else:
                text_content = base_tag + text_content

        payload = {
            'success': True,
            'url': target_url,
            'status': status,
            'content_type': content_type,
            'html': text_content,
        }
        header_map = {}
        set_cookies = []
        for name, value in headers:
            lower = name.lower()
            if lower == 'set-cookie':
                set_cookies.append(value)
            elif lower in ('location', 'etag', 'last-modified', 'cache-control'):
                header_map[lower] = value
        payload.update(header_map)
        if set_cookies:
            payload['set_cookie'] = '\n'.join(set_cookies)
        if truncated:
            payload['truncated'] = True
        self._send_json(200, payload, headers={'Connection': 'close'})

    def _get_server_port(self):
        try:
            return int(self.server.server_address[1])
        except (AttributeError, IndexError, TypeError, ValueError):
            return PORT

    def _origin_allowed(self):
        """Strict local-only enforcement for Device Studio API and control routes.

        Defends against DNS rebinding, cross-origin drive-by attacks, and
        forged requests:
        1. Host authority: must have a valid Host header whose hostname resolves
           to a permitted local loopback host ('localhost', '127.0.0.1', '::1').
           If a port is specified, it must match the server's listening port.
        2. Client address: connection must originate from a loopback address.
        3. Origin header (if present): scheme must be http/https, hostname must be
           a permitted local loopback host, and port (if present) must match the server.
        4. Referer header (if present): scheme must be http/https, hostname must be
           a permitted local loopback host.
        5. Sec-Fetch-Site (if present): requests declaring 'cross-site' are rejected.
        6. Missing Origin policy: requests without Origin are only authorized if
           Host, client address, and Referer all pass local verification, and the
           request does not indicate cross-site browser navigation/document submission.
        """
        # 1. Host authority verification
        host_values = self.headers.get_all('Host', [])
        if len(host_values) != 1:
            return False
        host_hdr = host_values[0]
        host_name, host_port = _parse_authority(host_hdr)
        if not host_name or not is_permitted_local_host(host_name):
            return False
        server_port = self._get_server_port()
        if (host_port if host_port is not None else 80) != server_port:
            return False

        # 2. Client address verification (must be loopback)
        client_ip = self.client_address[0] if hasattr(self, 'client_address') and self.client_address else None
        if not client_ip or not is_permitted_local_host(client_ip):
            return False

        def matching_origin(value, allow_path=False):
            if not value or any(ord(c) < 32 or ord(c) == 127 or c == '\\' for c in value):
                return False
            try:
                parsed = urllib.parse.urlsplit(value)
                if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                    return False
                if parsed.username is not None or parsed.password is not None:
                    return False
                if not allow_path and (parsed.path or parsed.query or parsed.fragment):
                    return False
                port = parsed.port
                if port is None:
                    port = 443 if parsed.scheme == 'https' else 80
                return (parsed.hostname == host_name and is_permitted_local_host(parsed.hostname)
                        and port == server_port)
            except (ValueError, IndexError):
                return False

        # A different local port is a different origin, not a trusted caller.
        origins = self.headers.get_all('Origin', [])
        if len(origins) > 1 or (origins and not matching_origin(origins[0])):
            return False
        origin = origins[0] if origins else None
        referers = self.headers.get_all('Referer', [])
        if len(referers) > 1 or (referers and not matching_origin(referers[0], allow_path=True)):
            return False
        sec_fetch_site = self.headers.get('Sec-Fetch-Site', '').strip().lower()
        if sec_fetch_site in ('cross-site', 'same-site'):
            return False

        # 6. Deliberate missing-origin policy
        if origin is None:
            sec_fetch_mode = self.headers.get('Sec-Fetch-Mode', '').strip().lower()
            sec_fetch_dest = self.headers.get('Sec-Fetch-Dest', '').strip().lower()
            if (sec_fetch_mode == 'navigate' or sec_fetch_dest in ('document', 'iframe')) and self.command in ('POST', 'PUT', 'DELETE', 'PATCH'):
                return False

        return True

    def do_GET(self):
        if not self._origin_allowed():
            # WHY the body is drained before the refusal is written: this
            # handler reads no body on a refused request, so the bytes the
            # client sent are still in the connection's receive queue when
            # the response is written. A connection closed with unread bytes
            # is reset rather than closed, and the reset can discard the
            # refusal the caller is waiting for.
            self._drain_incoming_body_if_any()
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        parsed_path = urllib.parse.urlparse(self.path)

        if parsed_path.path in POST_ONLY_ROUTES or parsed_path.path.startswith('/api/apps/upload'):
            self._send_method_not_allowed(allowed='POST')
            return

        # Device profiles (AVD-Manager equivalent). Pure data from DEVICE_PROFILES;
        # it lists the declarative profiles and the active one. It reports the
        # geometry a profile ASKS for — Studio never claims a scanout the guest
        # has not actually presented.
        if parsed_path.path == '/api/device/profiles':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'active': active_device_profile_key,
                'profiles': [device_profile_public(pid) for pid in DEVICE_PROFILES],
            }).encode())
            return

        if parsed_path.path == '/api/device/profile':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'active': active_device_profile_key,
                'profile': device_profile_public(),
            }).encode())
            return

        if parsed_path.path == '/api/extended-controls/state':
            dev_state = qemu_device_state()
            is_running = dev_state.get("running", False)
            with extended_controls_lock:
                state_copy = json.loads(json.dumps(extended_controls_state))
            state_copy['device_online'] = is_running
            if not is_running:
                state_copy['battery']['charging_status'] = 'Disconnected'
                state_copy['battery']['level'] = None
                state_copy['battery']['health'] = 'UNAVAILABLE'
                state_copy['telemetry_status'] = 'UNAVAILABLE'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'state': state_copy
            }).encode())
            return

        if self.path.startswith('/api/serial'):
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            # WHY `after` is the index of the FIRST line to serve and not the
            # index of the last line read: the response publishes
            # `next_index` as the index of the next line the reader has not
            # seen, so a reader that passes that cursor back gets exactly the
            # lines it has not read -- no line twice, and none missed.
            after = 0
            if '?after=' in self.path:
                try:
                    after_str = self.path.split('?after=')[1].split('&')[0]
                    after = int(after_str)
                except (ValueError, IndexError):
                    after = 0
            if after < 0:
                after = 0
            limit = None
            if 'limit=' in self.path:
                try:
                    limit_str = self.path.split('limit=')[1].split('&')[0]
                    limit = max(0, int(limit_str))
                except (ValueError, IndexError):
                    limit = None

            # The console is read under the lock and served from the snapshot:
            # the reader thread appends to the ring while this request is being
            # answered, and a half-read ring would give the client a cursor
            # that points past lines it never received.
            with telemetry_lock:
                buffer_start = serial_offset
                buffer_end = serial_offset + len(serial_lines)
                buffered = list(serial_lines)
                file_start = serial_log_session_start
                file_count = serial_log_line_count
                boot_cursor = last_reboot_cursor
                session_log = current_serial_log_path if serial_log_is_session else None

            # WHY the session log is read here and not merged into the ring:
            # the ring holds only the recent tail of the console, and a merge
            # that appended the file's older lines back into the ring put
            # lines the client had already read in front of lines it had not.
            # A client that fell behind the ring reads the lines it missed
            # from the file, in the order they were printed.
            ring_from, file_from, file_to, truncated = serial_slice_bounds(
                buffer_start, buffer_end, after, file_start, file_start + file_count
            )
            lines = []
            file_lines = []
            ring_lines = []
            if file_to > file_from:
                file_lines = session_log_range(
                    session_log, file_from - file_start, file_to - file_start
                )
            if ring_from < buffer_end:
                ring_lines = buffered[ring_from - buffer_start:]
            lines = file_lines + ring_lines
            # WHY the cursor is computed from the absolute index of the last
            # line served and not from the number of lines served: a client
            # that fell behind the ring is given lines that do not start at
            # `after + 1`, so a cursor of `after + len(lines)` would point
            # into the gap the client has already been told about.
            def _cursor_after(served):
                if served <= 0:
                    return after
                if served <= len(file_lines):
                    return file_from + served
                return ring_from + (served - len(file_lines))

            next_index = _cursor_after(len(lines))
            # WHY a limit is honoured here and not by dropping lines: a client
            # that asks for fewer lines gets the FIRST ones it has not seen and
            # a cursor that points after them, so it can ask for the rest. A
            # client that asks for the cursor alone (`limit=0`) gets no lines
            # and no work done for them.
            if limit is not None and len(lines) > limit:
                lines = lines[:limit]
                next_index = _cursor_after(len(lines))

            # The Studio says whether these lines are the live guest's output
            # or the tail of a session that has ended. The lines themselves are
            # real guest output either way, but calling them "live" for a
            # device that is not running would be a claim the Studio cannot
            # back.
            session_active = bool(serial_log_is_session and tracked_qemu_process_alive())
            if session_active:
                source = 'LIVE_GUEST_UART'
            elif buffered:
                source = 'LAST_SESSION_UART'
            else:
                source = 'UNAVAILABLE'
            response = json.dumps({
                'lines': lines,
                # WHY these are absolute indices and not buffer positions: the
                # ring drops its oldest lines when it grows, and a cursor kept
                # as a buffer position then points at a different line. An
                # absolute index keeps meaning the same moment in the guest's
                # life, so a client that was reading the console keeps
                # receiving the lines it has not seen.
                'total': buffer_end,
                'cursor': buffer_end,
                'next_index': next_index,
                # WHY the boot cursor is published: a client that wants to
                # know whether the lines it is reading belong to the boot that
                # is running now needs the moment that boot started.
                'boot_cursor': boot_cursor,
                # WHY the truncation flag: when the ring and the session log
                # together cannot cover the lines a client asked for, that
                # client missed lines, and it has to be told rather than left
                # to believe it saw everything.
                'truncated': truncated,
                'source': source,
                'session_active': session_active,
                'qemu_running': tracked_qemu_process_alive(),
            })
            self.wfile.write(response.encode())
            return

        if self.path in ('/api/status', '/api/qemu/status'):
            t = query_qemu_monitor()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            launcher_ready = check_launcher_ready()
            # A ready flag latched from a previous session's disk log must not
            # describe a dead VM: readiness is only meaningful while QEMU runs.
            response = json.dumps({
                'qemu': t["qemu_alive"],
                'status': t["status"],
                'mode': t.get("mode", "standby"),
                # What the Studio can prove about the device, and why. "unknown"
                # is an answer, not a gap: it means the Studio cannot tell
                # whether the device is there.
                'device_state': t.get("device_state", "unknown"),
                'device_reason': t.get("device_reason"),
                'launcher_ready': bool(launcher_ready and t["qemu_alive"]),
                'active_profile': active_profile_key,
                # The selected device profile (AVD-Manager equivalent). It is the
                # geometry Studio will ASK the guest to modeset on the next cold
                # boot, not the scanout the guest has already produced; the live
                # size is only reported once the guest actually presents a frame.
                'device_profile': active_device_profile_key,
                # Report the geometry this machine was actually launched with, so
                # the studio describes the running target rather than a generic
                # specification.
                'ram_mb': (SUPPORTED_PROFILES.get(active_profile_key) or {}).get('ram'),
                'guest_width': ((SUPPORTED_PROFILES.get(active_profile_key) or {}).get('display') or {}).get('guest_width'),
                'guest_height': ((SUPPORTED_PROFILES.get(active_profile_key) or {}).get('display') or {}).get('guest_height'),
                'orientation': current_device_orientation,
                'pid': qemu_subproc.pid if qemu_subproc else None,
                # The VNC display the guest was actually given, and the port it
                # listens on. These are the configured values until a launch
                # moves the guest onto a free display.
                'vnc_display': active_vnc_display,
                'vnc_port': active_vnc_port,
            })
            self.wfile.write(response.encode())
            return

        if self.path == '/api/qemu/telemetry':
            t = query_qemu_monitor().copy()
            dev_state = qemu_device_state()
            t["launcher_ready"] = bool(check_launcher_ready() and t.get("qemu_alive") and dev_state.get("running"))
            if dev_state.get("state") == "paused":
                t["transport_fps"] = 0.0
            else:
                t["transport_fps"] = round(vnc_client.get_transport_fps(), 1) if vnc_client.connected else round(_transport_metrics["fps"], 1)
            t["transport_frame_us"] = int(vnc_client.metrics["frame_us"]) if vnc_client.connected else int(_transport_metrics["frame_us"])
            t["vnc_connected"] = vnc_client.connected
            # Guest FPS from real KMS flips or reported as Unknown
            t["guest_fps"] = "Unknown"
            with telemetry_lock:
                for line in reversed(serial_lines[-200:]):
                    if "[KMS]" in line and "vsync=" in line:
                        t["guest_fps"] = None  # platform truth: do not fabricate guest fps unless guest reports actual measurement
                        break
            t["memory"] = extract_real_memory()
            # WHY the machine's RAM and not the guest's: the guest does not
            # expose the size of the memory it was given, and the phone profile's
            # RAM is the modelled device's. This is the memory the Studio
            # actually launched the machine with, so the panel can state a fact
            # instead of a constant.
            t["ram_mb"] = (SUPPORTED_PROFILES.get(active_profile_key) or {}).get("ram")
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(t).encode())
            return

        if parsed_path.path == '/api/screen/raw':
            query = urllib.parse.parse_qs(parsed_path.query)
            try:
                client_seq = int(query.get('seq', ['0'])[0])
            except ValueError:
                client_seq = 0
            bin_msg, seq = vnc_client.get_binary_frame(client_seq=client_seq, timeout=0.040)
            if bin_msg:
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
                self.send_header('X-Frame-Seq', str(seq))
                self.end_headers()
                self.wfile.write(bin_msg)
            else:
                self.send_response(304 if client_seq > 0 else 503)
                self.end_headers()
            return

        if parsed_path.path == '/api/screen/binary_stream':
            if not vnc_client.connected:
                self.send_response(503)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(b'VNC scanout client not connected')
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
            self.send_header('Connection', 'close')
            self.end_headers()
            last_seq = 0
            try:
                while True:
                    with vnc_client.frame_cond:
                        while vnc_client.seq <= last_seq and vnc_client.connected:
                            vnc_client.frame_cond.wait(timeout=0.1)
                        if not vnc_client.connected:
                            break
                        if vnc_client.seq > last_seq:
                            msg = vnc_client.latest_binary_msg
                            last_seq = vnc_client.seq
                        else:
                            msg = None
                    if msg:
                        self.wfile.write(msg)
                        self.wfile.flush()
            except (ConnectionResetError, BrokenPipeError, socket.error):
                pass
            return

        if parsed_path.path == '/api/screen/metrics':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'transport_fps': round(vnc_client.metrics['fps'], 2),
                'frame_time_us': vnc_client.metrics['frame_us'],
                'frames_total': vnc_client.metrics['frames_total'],
                'seq': vnc_client.seq,
                'vnc_connected': vnc_client.connected,
                'width': vnc_client.latest_raw_w,
                'height': vnc_client.latest_raw_h,
            }).encode())
            return

        if parsed_path.path == '/api/screen/frame':
            # Single-shot canonical guest frame for the screenshot control and
            # the canvas polling fallback. Serves only live guest-derived frames
            # (native portrait 720x1440, portrait phone slice 360x720, or full
            # landscape 1440x720 / legacy 1280x720); anything else is an honest
            # 503 so the phone never shows a broken image.
            #
            # WHY the device state gates this route: a frame served from a
            # stale session (or from whatever else holds the VNC port) is not
            # the guest's screen, and presenting it as one is the same class
            # of claim the liveness fix removed. No provable device, no frame.
            #
            # WHY the query is parsed here: this route used `query` without
            # ever assigning it in this scope, so every request raised
            # UnboundLocalError and the client got no response at all.
            query = urllib.parse.parse_qs(parsed_path.query)
            prefer_jpeg = query.get('format', ['png'])[0].lower() == 'jpeg'
            img_bytes, mime_or_reason = None, 'No guest frame available'
            device = qemu_device_state()
            if not device["running"]:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'error': f"No guest frame available: {device['reason']}",
                    'device_state': device['state'],
                }).encode())
                return
            with vnc_client.frame_cond:
                live_canonical = (
                    vnc_client.connected
                    and vnc_client.latest_raw_rgba is not None
                    and (vnc_client.latest_raw_w, vnc_client.latest_raw_h) in PHONE_FRAME_SIZES
                )
            if live_canonical:
                img_bytes, mime_or_reason = vnc_client.get_image_frame(prefer_jpeg=prefer_jpeg)
            if img_bytes is None:
                # VNC session not established but the guest is alive: fall back
                # to the existing capture pipeline (live screendump, canonical
                # portrait only) rather than inventing pixels.
                img_bytes, mime_or_reason = capture_qemu_screen_frame(prefer_jpeg=prefer_jpeg)
            if img_bytes is not None:
                self.send_response(200)
                self.send_header('Content-Type', mime_or_reason)
                self.send_header('Content-Length', str(len(img_bytes)))
                self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
                self.end_headers()
                self.wfile.write(img_bytes)
            else:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
                self.end_headers()
                reason = mime_or_reason if (img_bytes is None and mime_or_reason) else 'No guest frame available'
                self.wfile.write(json.dumps({'success': False, 'error': reason}).encode())
            return

        if parsed_path.path == '/api/audio/volume':
            query = urllib.parse.parse_qs(parsed_path.query)
            if 'action' in query or 'value' in query:
                self._send_method_not_allowed(allowed='POST')
                return
            cur_vol = None
            with telemetry_lock:
                for line in reversed(serial_lines):
                    if "[AUDIO]" in line and "volume_percent=" in line:
                        m = re.search(r'volume_percent=(\d+)', line)
                        if m:
                            cur_vol = int(m.group(1))
                            break
            success = cur_vol is not None
            self.send_response(200 if success else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': success,
                'volume_percent': cur_vol,
                'status': 'REPORTED' if success else 'UNBOUND'
            }).encode())
            return

        if parsed_path.path == '/api/speedtest/download':
            query = urllib.parse.parse_qs(parsed_path.query)
            raw_size = query.get('bytes', ['65536'])[0]
            try:
                size = int(raw_size)
            except (TypeError, ValueError):
                self._send_json(400, {'success': False, 'error': 'bytes must be an integer'})
                return
            if size < SPEEDTEST_MIN_BYTES or size > SPEEDTEST_MAX_BYTES:
                self._send_json(400, {
                    'success': False,
                    'error': f'bytes must be between {SPEEDTEST_MIN_BYTES} and {SPEEDTEST_MAX_BYTES}',
                })
                return
            payload = speedtest_payload(size)
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('X-Interos-Speedtest-Bytes', str(len(payload)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(payload)
            return

        if parsed_path.path.startswith('/api/media/fixture/'):
            name = parsed_path.path.rsplit('/', 1)[-1]
            fixture = media_fixture(name)
            if fixture is None:
                self._send_json(404, {
                    'success': False,
                    'error': f'Unknown fixture {name!r}',
                    'available': sorted(_MEDIA_FIXTURES),
                })
                return
            data, content_type = fixture
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Interos-Filename', name)
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed_path.path == '/api/browser/proxy':
            # The handler keeps the local media-fixture read first, so a
            # guest can fetch the gateway's own allowlisted files without
            # weakening the outbound boundary:
            #     fixture_name = local_fixture_target(target_url)
            #     ... 'X-Interos-Filename' travels with the bytes ...
            # Only after that local branch does the outbound check run:
            #     safe, reason, pinned_ip = resolve_pinned_proxy_ip(target_url)
            self._handle_browser_proxy(parsed_path, 'GET', b'')
            return

        if parsed_path.path == '/api/themes':
            active = get_active_theme()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'themes': [active],
                'active_id': active['theme_id']
            }).encode())
            return

        if self.path == '/api/kernel/frame-timing':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(extract_frame_timing()).encode())
            return

        if self.path == '/api/apps/list':
            # The guest package registry is the only authority for what is
            # installed. When the Studio cannot prove a device is running, it
            # says so instead of waiting on a guest that is not there.
            device = qemu_device_state()
            if not device["running"]:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'source': 'UNAVAILABLE',
                    'status': 'NOT_RUNNING',
                    'apps': [],
                    'total': 0,
                    'error': f"The guest package registry is unavailable: {device['reason']}",
                }).encode())
                return
            ok, error, catalog = guest_package_catalog()
            self.send_response(200 if ok else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'source': 'GUEST_REGISTRY',
                'apps': catalog,
                'total': len(catalog),
                **({'error': error} if error else {})
            }).encode())
            return

        if self.path == '/api/rapp/list':
            device = qemu_device_state()
            if not device["running"]:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'source': 'UNAVAILABLE',
                    'status': 'NOT_RUNNING',
                    'apps': [],
                    'total': 0,
                    'error': f"The guest package registry is unavailable: {device['reason']}",
                }).encode())
                return
            ok, error, catalog = guest_package_catalog()
            rapp_apps = [a for a in catalog if a.get('id')]
            self.send_response(200 if ok else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'source': 'GUEST_REGISTRY',
                'apps': rapp_apps,
                'total': len(rapp_apps),
                **({'error': error} if error else {})
            }).encode())

            return

        if self.path == '/api/telephony/status':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'telephony': extract_guest_subsystem("telephony", "[TELEPHONY]")
            }).encode())
            return

        if self.path == '/api/telephony/sms/list':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            messages = extract_guest_subsystem("telephony", "[TELEPHONY]").get("sms_messages", [])
            self.wfile.write(json.dumps({'success': True, 'messages': messages, 'source': 'KERNEL_TELEMETRY' if messages else 'UNAVAILABLE'}).encode())
            return

        if self.path == '/api/pmic/status':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            pmic_info = extract_guest_subsystem("pmic", "[PMIC]")
            self.wfile.write(json.dumps({'success': True, 'pmic': pmic_info}).encode())
            return

        if self.path == '/api/kernel/processes':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            procs = extract_real_processes()
            alive = query_qemu_monitor()["qemu_alive"]
            self.wfile.write(json.dumps({
                'success': True,
                'qemu_alive': alive,
                'status': 'RUNNING' if alive else 'STANDBY',
                'processes': procs,
                'total': len(procs)
            }).encode())
            return

        if self.path == '/api/kernel/ipc':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            ipc_events = extract_real_ipc()
            self.wfile.write(json.dumps({'success': True, 'events': ipc_events, 'total': len(ipc_events)}).encode())
            return

        if parsed_path.path == '/api/web/hmr':
            query = urllib.parse.parse_qs(parsed_path.query)
            app_id = query.get('app_id', [''])[0]
            try:
                since = int(query.get('since', ['0'])[0])
            except (ValueError, TypeError):
                since = 0
            try:
                timeout = min(max(float(query.get('timeout', ['10'])[0]), 0.0), 30.0)
            except (ValueError, TypeError):
                timeout = 10.0

            with web_hmr_cond:
                matching = [e for e in web_hmr_events if e['id'] > since and (not app_id or e['app_id'] == app_id)]
                if not matching and timeout > 0:
                    web_hmr_cond.wait(timeout=timeout)
                    matching = [e for e in web_hmr_events if e['id'] > since and (not app_id or e['app_id'] == app_id)]

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
            self.end_headers()
            latest_id = web_hmr_events[-1]['id'] if web_hmr_events else 0
            self.wfile.write(json.dumps({'success': True, 'events': matching, 'latest_id': latest_id}).encode())
            return

        super().do_GET()

    def _drain_body(self, content_length):
        """Reads and discards a request body.

        A handler that rejects a request without consuming its body leaves those
        bytes in the socket, so the next request on the same keep-alive
        connection is parsed against a desynchronised stream and the client sees
        a reset instead of a response.
        """
        if content_length <= 0:
            return
        try:
            remaining = int(content_length)
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        except (OSError, ValueError):
            pass

    def do_POST(self):
        if not self._origin_allowed():
            # WHY the body is drained before the refusal is written: this
            # handler reads no body on a refused request, so the bytes the
            # client sent are still in the connection's receive queue when
            # the response is written. A connection closed with unread bytes
            # is reset rather than closed, and the reset can discard the
            # refusal the caller is waiting for, so the caller sees a
            # connection error instead of the refusal. Draining first makes
            # the refusal the last thing on the wire, which is what the
            # caller has to be told.
            self._drain_incoming_body_if_any()
            self.close_connection = True
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        if not self._validate_body_framing():
            return
        parsed_path = urllib.parse.urlparse(self.path)
        if parsed_path.path in GET_ONLY_ROUTES or parsed_path.path == '/api/serial':
            self._send_method_not_allowed(allowed='GET')
            return
        # Orientation state is module-level; without this declaration the
        # assignment below would make the name function-local and every touch
        # payload that consults the orientation would raise UnboundLocalError.
        global serial_lines, current_device_orientation

        if parsed_path.path == '/api/browser/proxy':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            if content_length > MAX_UPLOAD_BYTES:
                self._drain_body(min(content_length, 1024 * 1024))
                self.close_connection = True
                self.send_response(413)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Connection', 'close')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            body = self.rfile.read(content_length) if content_length > 0 else b''
            if len(body) != content_length:
                self._send_json(400, {
                    'success': False,
                    'error': 'The request body ended before Content-Length',
                    'received_bytes': len(body),
                    'expected_bytes': content_length,
                })
                return
            self._handle_browser_proxy(parsed_path, 'POST', body)
            return

        if parsed_path.path == '/api/speedtest/upload':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            if content_length > MAX_UPLOAD_BYTES:
                self._drain_body(min(content_length, 1024 * 1024))
                self.close_connection = True
                self.send_response(413)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Connection', 'close')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            body = self.rfile.read(content_length) if content_length > 0 else b''
            if len(body) != content_length:
                self._send_json(400, {
                    'success': False,
                    'error': 'The request body ended before Content-Length',
                    'received_bytes': len(body),
                    'expected_bytes': content_length,
                })
                return
            self._send_json(200, {
                'success': True,
                'received_bytes': len(body),
                'sha256': hashlib.sha256(body).hexdigest(),
            })
            return

        if parsed_path.path == '/api/browser/upload':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            if content_length > MAX_UPLOAD_BYTES:
                self._drain_body(min(content_length, 1024 * 1024))
                self.close_connection = True
                self.send_response(413)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Connection', 'close')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            body = self.rfile.read(content_length) if content_length > 0 else b''
            if len(body) != content_length:
                self._send_json(400, {
                    'success': False,
                    'error': 'The request body ended before Content-Length',
                    'received_bytes': len(body),
                    'expected_bytes': content_length,
                })
                return
            declared_name = (self.headers.get('X-Interos-Filename') or 'upload.bin')[:120]
            content_type = (self.headers.get('Content-Type') or 'application/octet-stream')[:120]
            safe_name = _safe_download_name(
                f'https://device.local/{declared_name}', content_type, None)
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            stored_name = f'{time.time_ns()}_{safe_name}'
            stored_path = os.path.join(UPLOAD_DIR, stored_name)
            with open(stored_path, 'wb') as out:
                out.write(body)
            self._send_json(200, {
                'success': True,
                'received_bytes': len(body),
                'sha256': hashlib.sha256(body).hexdigest(),
                'stored_name': stored_name,
                'stored_path': stored_path,
                'content_type': content_type,
            })
            return

        if parsed_path.path == '/api/audio/volume':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            action = str(data.get('action', '')).strip().upper()
            val = str(data.get('value', '')).strip()
            if not action and not val:
                self._send_json(400, {'success': False, 'error': 'Missing action or value parameter'})
                return
            if action and action not in ('UP', 'DOWN', 'MUTE', 'GET'):
                self._send_json(400, {'success': False, 'error': f'Invalid action {action}'})
                return
            if val:
                try:
                    ival = int(val)
                    if ival < 0 or ival > 100:
                        raise ValueError()
                except ValueError:
                    self._send_json(400, {'success': False, 'error': 'Volume value must be an integer between 0 and 100'})
                    return
                cmd = f"VOLUME {val}"
            else:
                cmd = f"VOLUME {action}"
            with serial_socket_lock:
                has_conn = serial_socket_conn is not None
            if not has_conn:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'UNAVAILABLE',
                    'volume_percent': None,
                    'error': 'QEMU COM1 serial input socket is offline or not connected'
                }).encode())
                return

            ok, msg = send_guest_serial_command(cmd, '[AUDIO]', timeout=3)
            cur_vol = None
            with telemetry_lock:
                for line in reversed(serial_lines):
                    if "[AUDIO]" in line and "volume_percent=" in line:
                        m = re.search(r'volume_percent=(\d+)', line)
                        if m:
                            cur_vol = int(m.group(1))
                            break
            success = bool(ok and cur_vol is not None)
            self.send_response(200 if success else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': success,
                'volume_percent': cur_vol,
                'status': 'REQUESTED_NOT_APPLIED' if success else 'UNBOUND',
                'message': msg
            }).encode())
            return

        if self.path == '/api/device/profile':
            # Select the device profile applied on the next cold boot. Selection
            # only records a request; it never re-modesets a running guest, so
            # the answer says plainly that it applies on the next relaunch.
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            try:
                body = self.rfile.read(content_length) if content_length > 0 else b'{}'
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            requested = str(data.get('profile') or data.get('id') or data.get('key') or '').strip()
            ok, err = select_device_profile(requested)
            if not ok:
                self._send_json(400, {
                    'success': False,
                    'error': err,
                    'available': sorted(DEVICE_PROFILES)
                })
                return
            self._send_json(200, {
                'success': True,
                'active': active_device_profile_key,
                'applies_on': 'next cold boot / relaunch',
                'profile': device_profile_public()
            })
            return

        if self.path == '/api/rapp/trust':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode('utf-8'))
                public_key = str(data.get("public_key", "")).strip().lower()
                publisher = str(data.get("publisher", "developer")).strip()
                if len(public_key) != 64 or not is_safe_publisher(publisher):
                    raise ValueError("public_key must be 32-byte hex and publisher must be 1-32 safe identifier characters")
                if any(ch not in "0123456789abcdef" for ch in public_key):
                    raise ValueError("public_key is not hexadecimal")
                ok, msg = send_guest_serial_command(
                    f"RAPP_TRUST {public_key} {publisher}",
                    "[RAPP_HOST] TRUSTED",
                    timeout=10,
                )
                self.send_response(200 if ok else 409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"success": ok, "message": msg, "source": "QEMU_COM1"}).encode())
            except Exception as e:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"success": False, "error": str(e)}).encode())
            return

        if self.path == '/api/rapp/install':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            raw_pkg_name = self.headers.get('X-Package-Name', 'unnamed.rapp')
            if '..' in raw_pkg_name or '/' in raw_pkg_name or '\\' in raw_pkg_name:
                # Drain the request body before responding. Leaving it unread
                # desyncs the next request on this keep-alive connection, which
                # surfaces to the client as a connection reset instead of the
                # intended rejection.
                self._drain_body(content_length)
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Path traversal in package name is strictly forbidden'}).encode())
                return
            pkg_name = os.path.basename(raw_pkg_name)
            body = self.rfile.read(content_length)

            ok, msg, app_entry = verify_and_install_rapp(body, pkg_name)
            if not ok:
                serial_lines.append(f"[RAPP_REJECT] Package '{pkg_name}' rejected: {msg}")
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': msg}).encode())
                return

            app_id = app_entry["id"]
            app_name = app_entry["name"]
            version = app_entry["version"]

            guest_ok, guest_msg = transfer_rapp_to_guest(body, app_id)
            if not guest_ok:
                serial_lines.append(f"[RAPP_REJECT] Guest install failed for '{pkg_name}': {guest_msg}")
                guarded = _guest_control_plane_reply("install", guest_msg)
                if guarded is not None:
                    status, remedy = guarded
                    self.send_response(409)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        'success': False,
                        'status': status,
                        'error': guest_msg,
                        'remedy': remedy,
                        'package': app_entry,
                    }).encode())
                    return
                self.send_response(409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'GUEST_REJECTED',
                    'error': guest_msg,
                    'package': app_entry,
                }).encode())
                return

            # Guest registry is the sole installed-package authority.
            serial_lines.append(f"[RAPP_INSTALL] Guest accepted package '{app_name}' ({app_id} v{version}).")
            serial_lines.append(f"[RAPP_SECURITY] Guest registry remains authoritative; publisher trust is enforced by the kernel.")

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': True, 'package': app_entry}).encode())
            return

        if self.path in ('/api/rapp/uninstall', '/api/apps/uninstall'):
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            post_body = self.rfile.read(content_length)
            try:
                data = json.loads(post_body.decode('utf-8'))
                target_id = str(data.get("app_id") or data.get("filename") or data.get("name") or "").strip()
                if not is_safe_package_id(target_id):
                    raise ValueError('invalid target package id')
                guest_ok, guest_msg = send_guest_serial_command(
                    f"RAPP_UNINSTALL {target_id}",
                    f"[RAPP_HOST] UNINSTALLED id={target_id}",
                    timeout=12,
                )
                if not guest_ok:
                    guarded = _guest_control_plane_reply("uninstall", guest_msg)
                    if guarded is not None:
                        status, remedy = guarded
                        self.send_response(409)
                        self.send_header('Content-Type', 'application/json')
                        self.end_headers()
                        self.wfile.write(json.dumps({
                            'success': False,
                            'status': status,
                            'error': guest_msg,
                            'remedy': remedy,
                            'uninstalled': target_id,
                        }).encode())
                        return
                self.send_response(200 if guest_ok else 409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': guest_ok,
                    'source': 'GUEST_PACKAGE_MANAGER',
                    'uninstalled': target_id,
                    **({} if guest_ok else {'error': guest_msg})
                }).encode())
            except Exception as e:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(e)}).encode())
            return

        if self.path in ('/api/apps/launch', '/api/rapp/launch'):
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode('utf-8'))
                app_id = str(data.get("app_id", "")).strip()
                if not is_safe_package_id(app_id):
                    raise ValueError("invalid app_id")
                ok, msg = send_guest_serial_command(f"RAPP_LAUNCH {app_id}", "[RAPP_HOST] LAUNCHED", timeout=12)
                self.send_response(200 if ok else 409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"success": ok, "message": msg, "app_id": app_id, "source": "QEMU_COM1"}).encode())
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"success": False, "error": str(e)}).encode())
            return
        if self.path == '/api/rapp/ipc':
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'UNAVAILABLE',
                'source': 'UNAVAILABLE',
                'error': 'IPC relay requires a live guest IPC endpoint; Device Studio does not synthesize acknowledgements'
            }).encode())
            return
        if self.path.startswith('/api/apps/upload'):
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length)

            query = urllib.parse.urlparse(self.path).query
            params = urllib.parse.parse_qs(query)
            raw_query_fname = params.get('filename', [''])[0]
            if '..' in raw_query_fname or '/' in raw_query_fname or '\\' in raw_query_fname:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Path traversal in filename is strictly forbidden'}).encode())
                return
            query_fname = os.path.basename(raw_query_fname)
            query_name = params.get('name', [''])[0]

            sha256 = hashlib.sha256(body).hexdigest()
            fmt_str = "Raw Binary (.bin)"
            ext = ".app"
            app_type = "Generic"
            capabilities = ["DisplayScanout", "AudioPlayback", "SandboxedVFS"]
            is_apk = False
            apk_meta = None
            filename = query_fname or (f"app_{sha256[:8]}{ext}")
            app_name = query_name or filename.split('.')[0].replace('_', ' ').replace('-', ' ').title()
            app_id = f"sideloaded.{sha256[:8]}"
            version = "1.0.0"
            dex_classes = 0
            dex_size = 0
            signature = "None"
            entrypoint = ""

            if body.startswith(b"\x7fELF"):
                fmt_str = "Native Rust App (.app / .rap)"
                ext = ".app"
                app_type = "Native Ring 3"
                if not query_fname:
                    filename = f"app_{sha256[:8]}{ext}"
            elif body.startswith(b"\x00asm"):
                fmt_str = "WebAssembly (.wasm)"
                ext = ".wasm"
                app_type = "WASM Sandboxed"
                if not query_fname:
                    filename = f"app_{sha256[:8]}{ext}"
            elif query_fname.endswith(".rapp"):
                # RAPP v2 has a dedicated signed-binary installation endpoint.
                # Do not silently reinterpret a ZIP/JSON package as executable.
                self.send_response(409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'UNAVAILABLE',
                    'error': 'Use /api/rapp/install for canonical RAPP v2 binary packages'
                }).encode())
                return
            elif query_fname.endswith(".apk") or (body.startswith(b"PK\x03\x04") and (b"AndroidManifest.xml" in body or b"classes.dex" in body)):
                fmt_str = "Android Package (.apk)"
                ext = ".apk"
                app_type = "Android ACR Sandbox"
                is_apk = True
                apk_meta = inspect_apk(body)
                if not query_fname:
                    filename = f"app_{sha256[:8]}{ext}"
            elif body.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(io.BytesIO(body), "r") as zf:
                        names = zf.namelist()
                        if "AndroidManifest.xml" in names:
                            fmt_str = "Android Package (.apk)"
                            ext = ".apk"
                            app_type = "Android ACR Sandbox"
                            is_apk = True
                            apk_meta = inspect_apk(body)
                            if not query_fname:
                                filename = f"app_{sha256[:8]}{ext}"
                        else:
                            fmt_str = "Rust App Package (.rapp)"
                            ext = ".rapp"
                            app_type = "Sovereign RAPP"
                            if not query_fname:
                                filename = f"app_{sha256[:8]}{ext}"
                            if "manifest.json" in names:
                                m_data = json.loads(zf.read("manifest.json").decode('utf-8'))
                                app_id = m_data.get("id", f"org.interos.{filename.split('.')[0]}")
                                app_name = m_data.get("name", query_name or filename.split('.')[0].title())
                                version = m_data.get("version", version)
                                capabilities = m_data.get("requested_capabilities", capabilities)
                except Exception:
                    pass

            if is_apk and apk_meta and apk_meta.get("is_valid_apk"):
                app_id = apk_meta.get("package_id", app_id)
                app_name = apk_meta.get("app_name", app_name)
                version = apk_meta.get("version_name", version)
                capabilities = apk_meta.get("permissions", ["android.permission.INTERNET", "CAP_ACR_CONTAINER"])
                dex_classes = apk_meta.get("dex_classes", 0)
                dex_size = apk_meta.get("dex_size", 0)
                signature = apk_meta.get("signature_scheme", "No signature metadata detected")
                entrypoint = apk_meta.get("main_activity", "")

            # Uploaded artifacts are analyzed/transferred only; installation is guest-owned.

            app_entry = {
                "id": app_id,
                "name": app_name,
                "filename": filename,
                "format": fmt_str,
                "type": app_type,
                "size": len(body),
                "sha256": sha256[:16] + "...",
                "status": "Analyzed; guest installation required",
                "version": version,
                "dex_classes": dex_classes,
                "dex_size": dex_size,
                "capabilities": capabilities,
                "signature": signature,
                "entrypoint": entrypoint,
                "acr": is_apk
            }

            # Guest package registry remains the only installed-app authority.
            # Log studio inspection telemetry
            serial_lines.append(f"[STUDIO_SIDELOAD] Ingested package '{filename}' (Format: {fmt_str}, Size: {len(body)} bytes).")
            serial_lines.append(f"[STUDIO_AUDIT] SHA-256 digest computed: [{sha256[:16]}...]; guest trust verification remains authoritative.")
            if is_apk:
                serial_lines.append(f"[STUDIO_ACR_AUDIT] DEX header parsed: {dex_classes} classes, {dex_size} bytes; execution has not been started.")
                serial_lines.append(f"[STUDIO_ACR_AUDIT] APK signature metadata: {signature}. Cryptographic signature verification is not performed by this inspection endpoint.")
                serial_lines.append(f"[STUDIO_ACR] Declared Android permissions recorded for '{app_id}'; enforcement occurs only in the guest ACR runtime.")
            else:
                serial_lines.append(f"[STUDIO_AUDIT] Uploaded artifact '{app_name}' analyzed; guest installation remains authoritative.")

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': True, 'package': app_entry}).encode())
            return

        if self.path == '/api/qemu/launch':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            profile = str(data.get('profile') or active_profile_key or 'x86_64').strip()
            # A live guest already satisfies "Power On"; launching a second
            # QEMU next to the running one would be reported as success while
            # nothing changed. Liveness is the tracked PROCESS plus the
            # monitor, never a port: a stale listener used to make this route
            # answer "QEMU is already running" for a device that did not exist,
            # and that same stale state blocked a real launch.
            state = qemu_device_state()
            if state["running"]:
                self._send_json(200, {
                    'success': True,
                    'message': 'QEMU is already running',
                    'already_running': True,
                    'profile': profile,
                    'pid': state.get('pid'),
                    'device_state': state['state'],
                    'vnc_display': active_vnc_display,
                    'vnc_port': active_vnc_port,
                })
                return
            ok, resp, info = launch_qemu_profile(profile)
            self._send_json(200 if ok else 500, {
                'success': ok,
                'message': str(resp),
                'profile': profile,
                'pid': (info or {}).get('pid'),
                'device_state': (info or {}).get('device_state'),
                # The display the guest was actually given. When the configured
                # one was taken, a free display was chosen and named here.
                'vnc_display': (info or {}).get('vnc_display', active_vnc_display),
                'vnc_port': (info or {}).get('vnc_port', active_vnc_port),
            })
            return

        if self.path == '/api/qemu/stop':
            # End-to-end guest stop for the Studio's Start/Restart control.
            # stop_qemu_backend() only ever terminates the QEMU process this
            # server launched (never an arbitrary qemu-system-x86_64), and a
            # guest that is not running is a successful no-op rather than an
            # error, so the client can call this route unconditionally. A guest
            # that outlived this Studio (owned=False) is reported as NOT
            # stopped, because this route did not stop it.
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            if content_length > 0:
                self.rfile.read(content_length)
            proc = qemu_subproc
            # What this Studio can prove: the process it launched is alive.
            # A port that answers without a tracked process is somebody
            # else's listener, not the device.
            was_running = tracked_qemu_process_alive()
            unowned_monitor = False
            if was_running:
                still_running = not stop_tracked_qemu()
            else:
                # Nothing of ours is running. Clear the stale device state
                # instead of leaving the Studio believing a device is up, and
                # do NOT terminate a QEMU this Studio did not launch: it
                # cannot prove ownership of it.
                stop_qemu_backend()
                still_running = False
                unowned_monitor = _monitor_answers()
            if still_running:
                message = "QEMU did not exit after the stop request"
            elif was_running:
                message = f"QEMU stopped (PID {proc.pid})" if proc is not None else "QEMU stopped"
            elif unowned_monitor:
                message = (f"No QEMU launched by this Studio is running, but a QEMU instance this Studio "
                           f"does not own still holds the monitor port {MONITOR_PORT}; it was left alone.")
            else:
                message = "QEMU is not running"
            # A guest this Studio does not own was NOT stopped, so the stop did
            # not succeed. Reporting success would claim a device action that
            # did not happen; owned=False tells the client that the guest
            # outlived this Studio and has to be handled through its monitor.
            stopped_ok = not still_running and not unowned_monitor
            self._send_json(500 if still_running else (409 if unowned_monitor else 200), {
                'success': stopped_ok,
                'was_running': was_running,
                'stopped': bool(was_running and not still_running),
                # owned=False means the guest outlived this Studio process, so
                # nothing in it may be killed by this route.
                'owned': not unowned_monitor,
                'message': message,
                'device_state': qemu_device_state()['state'],
            })
            return

        if self.path in (
            '/api/telephony/dial', '/api/telephony/hangup',
            '/api/telephony/data/toggle', '/api/telephony/sms/send',
            '/api/telephony/at_cmd',
        ):
            # The guest registers no baseband backend at all
            # (kernel/src/telephony/mod.rs: "No physical baseband/SIM backend
            # registered; runtime state remains offline") and exposes no
            # serial command that could place a call. Answer with the real
            # capability state and the live guest telemetry so the UI reports
            # the truth instead of inventing a successful call. When a baseband
            # backend and its command surface ever exist, this dispatch is the
            # single place that must learn about them.
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            if content_length > 0:
                self.rfile.read(content_length)
            self._send_json(409, {
                'success': False,
                'error': 'Baseband offline: the guest registers no physical baseband/SIM backend, so this action cannot be performed.',
                'telephony': extract_guest_subsystem("telephony", "[TELEPHONY]"),
            })
            return

        if self.path in ('/api/qemu/reboot', '/api/qemu/reset'):
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            action = str(data.get('action', 'reboot')).strip().lower()
            if action in ('reboot', 'restart', 'reset', 'cold_reboot', 'relaunch') or self.path in ('/api/qemu/reboot', '/api/qemu/reset'):
                global launcher_has_booted, last_reboot_cursor
                launcher_has_booted = False
                with telemetry_lock:
                    # The reboot is measured from THIS moment: everything the
                    # guest says after it belongs to the new boot, and the
                    # lines before it are the boot that is being replaced.
                    last_reboot_cursor = serial_offset + len(serial_lines)
                _last_frame_cache['time'] = 0
                # capture_qemu_screen_frame only ever writes the portrait
                # keys; popping retired landscape/full keys left the stale
                # JPEG frame alive across reboots.
                _last_frame_cache.pop('portrait_jpeg', None)
                _last_frame_cache.pop('portrait', None)
                info = None
                if data.get('cold') or action in ('cold_reboot', 'relaunch'):
                    # A QEMU this Studio did not launch is never terminated
                    # here: only the process this Studio owns is stopped. A
                    # guest adopted from an earlier Studio instance is still
                    # this Studio's guest, so it is stopped too.
                    stop_tracked_qemu()
                    ok, resp, info = launch_qemu_profile(active_profile_key)
                    restart_method = 'backend_relaunch'
                    if ok:
                        # WHY the wait: a started process is not a booted guest.
                        # The cold restart is only done when the new instance
                        # prints its own boot marker and presents its launcher,
                        # so the answer describes a guest that came back rather
                        # than a QEMU that was spawned.
                        booted, boot_detail = await_guest_reboot(timeout=120.0)
                        if not booted:
                            ok = False
                            resp = f"{resp}; {boot_detail}"
                    else:
                        resp = str(resp)
                else:
                    # WHY the guest-level reboot first: QEMU's monitor
                    # `system_reset` resets the machine's devices even when the
                    # accelerator does not restart the guest. Under WHPX the
                    # CPU keeps running while the COM1 UART is reset, so the
                    # Studio's console dies without anything rebooting -- the
                    # route would report a reboot that never happened and the
                    # guest would be left unreachable. The guest's own REBOOT
                    # command is a reset request from the kernel, so it behaves
                    # the same way under every accelerator, and the Studio can
                    # watch the new boot arrive.
                    ok, resp, restart_method = perform_warm_reboot()
                self.send_response(200 if ok else 500)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': ok,
                    'action': 'reboot',
                    # WHY these two names: the reboot is reported from what the
                    # guest's own serial log showed, and the mechanism that
                    # produced it is named separately. A flag that was true
                    # only for the monitor path would read as "the guest did
                    # not reboot" for a guest-level reboot that really did.
                    'guest_rebooted': bool(ok),
                    'restart_method': restart_method if ok else 'failed',
                    'message': str(resp),
                    **({'vnc_display': (info or {}).get('vnc_display'),
                        'vnc_port': (info or {}).get('vnc_port')} if info else {})
                }).encode())
                return
            elif action in ('sleep', 'power', 'wake', 'toggle'):
                # A real guest ACPI power-off can terminate QEMU. A subsequent
                # physical power-button action starts a new guest; it must not be
                # reported as a successful serial command to a dead VM.
                monitor_state = query_qemu_monitor(force=True)
                # The device is running only when the tracked process is alive
                # and the monitor answers.
                vm_alive = bool(monitor_state.get('qemu_alive', False))
                guest_status = str(monitor_state.get('status', '')).strip().lower()
                if not vm_alive and action in ('power', 'wake', 'toggle'):
                    ok, msg, info = launch_qemu_profile(active_profile_key)
                    result = {'success': ok, 'action': 'power_on', 'qemu_started': ok, 'message': str(msg)}
                    if info:
                        result['vnc_display'] = info.get('vnc_display')
                        result['vnc_port'] = info.get('vnc_port')
                elif vm_alive and guest_status == 'shutdown' and action in ('power', 'wake', 'toggle'):
                    # The QEMU process/monitor can remain alive after guest ACPI shutdown.
                    # Serial input cannot wake a halted guest; reset it through QEMU's monitor.
                    ok, msg = send_qemu_monitor_cmd('system_reset')
                    restart_method = 'monitor_system_reset'
                    if not ok:
                        stop_tracked_qemu()
                        ok, msg, info = launch_qemu_profile(active_profile_key)
                        restart_method = 'backend_relaunch'
                    result = {'success': ok, 'action': 'power_on', 'restart_method': restart_method if ok else 'failed', 'message': str(msg)}
                elif vm_alive and action in ('power', 'wake', 'toggle'):
                    ok, msg = send_guest_serial_command('POWER_KEY', '[POWER]', timeout=3)
                    result = {'success': ok, 'action': action, 'message': msg}
                else:
                    ok, msg = send_guest_serial_command('POWER_KEY', '[POWER]', timeout=3)
                    result = {'success': ok, 'action': action, 'message': msg}
                self.send_response(200 if result['success'] else 503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps(result).encode())
                return
            else:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': f"Unknown power action '{action}'"}).encode())
                return

        if self.path in ('/api/hardware/orientation', '/api/orientation'):
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            target_orient = str(data.get('orientation', '')).strip().lower()
            choices = {
                'landscape': ('ORIENTATION LANDSCAPE', '[DISPLAY_HAL] Orientation changed to LandscapeRight.'),
                'landscape_right': ('ORIENTATION LANDSCAPE_RIGHT', '[DISPLAY_HAL] Orientation changed to LandscapeRight.'),
                'landscaperight': ('ORIENTATION LANDSCAPERIGHT', '[DISPLAY_HAL] Orientation changed to LandscapeRight.'),
                'horizontal': ('ORIENTATION LANDSCAPE', '[DISPLAY_HAL] Orientation changed to LandscapeRight.'),
                'landscape_left': ('ORIENTATION LANDSCAPE_LEFT', '[DISPLAY_HAL] Orientation changed to LandscapeLeft.'),
                'landscapeleft': ('ORIENTATION LANDSCAPELEFT', '[DISPLAY_HAL] Orientation changed to LandscapeLeft.'),
                'portrait': ('ORIENTATION PORTRAIT', '[DISPLAY_HAL] Orientation changed to Portrait.'),
                'vertical': ('ORIENTATION PORTRAIT', '[DISPLAY_HAL] Orientation changed to Portrait.'),
            }
            command = choices.get(target_orient)
            if command is None:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Unsupported orientation'}).encode())
                return

            ok, guest_message = send_guest_serial_command(command[0], command[1], timeout=3)
            if not ok:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'UNCONFIRMED',
                    'error': 'Guest did not confirm orientation change',
                    'detail': guest_message,
                }).encode())
                return

            current_device_orientation = 'landscape' if target_orient.startswith('landscape') or target_orient in ('horizontal', 'landscaperight') else 'portrait'
            _last_frame_cache['time'] = 0
            # capture_qemu_screen_frame only ever writes the portrait keys;
            # popping retired landscape/full keys left the stale JPEG frame
            # alive across orientation changes.
            _last_frame_cache.pop('portrait_jpeg', None)
            _last_frame_cache.pop('portrait', None)

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'status': 'APPLIED',
                'orientation': current_device_orientation,
                'guest_confirmation': guest_message,
                'scanout': f'{guest_framebuffer_size[0]}x{guest_framebuffer_size[1]}'
            }).encode())
            return

        if self.path == '/api/hardware/sensor_inject':
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'UNAVAILABLE',
                'source': 'UNAVAILABLE',
                'error': 'Hardware sensor injection is disabled; Device Studio only displays guest-reported telemetry'
            }).encode())
            return

        if self.path == '/api/sensors/inject':
            content_length = self._bounded_content_length()
            body = self.rfile.read(content_length) if (content_length and content_length > 0) else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            x = int(data.get('x', 0))
            y = int(data.get('y', 980))
            z = int(data.get('z', 0))
            gx = int(data.get('gx', 0))
            gy = int(data.get('gy', 0))
            gz = int(data.get('gz', 0))
            with extended_controls_lock:
                extended_controls_state['sensors']['accel'] = {'x': x, 'y': y, 'z': z}
                extended_controls_state['sensors']['gyro'] = {'x': gx, 'y': gy, 'z': gz}
                extended_controls_state['sensors']['tilt'] = {
                    'pitch': int(data.get('pitch', 0)),
                    'roll': int(data.get('roll', 0))
                }
            cmd = f"SENSOR_INJECT {x} {y} {z} {gx} {gy} {gz}"
            ok, msg = send_guest_serial_command(cmd, "[SENSOR_INJECT]", timeout=3)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'status': 'INJECTED' if ok else 'FAILED',
                'detail': msg
            }).encode())
            return

        if self.path == '/api/battery/set':
            content_length = self._bounded_content_length()
            body = self.rfile.read(content_length) if (content_length and content_length > 0) else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            pct = max(0, min(100, int(data.get('percentage', data.get('soc_percent', 80)))))
            status = str(data.get('status', data.get('charging_status', 'Discharging'))).strip()
            with extended_controls_lock:
                extended_controls_state['battery']['percentage'] = pct
                extended_controls_state['battery']['charging_status'] = status
                extended_controls_state['battery']['voltage_mv'] = 3500 + int(700 * pct / 100)
            cmd = f"BATTERY_SET {pct} {status}"
            ok, msg = send_guest_serial_command(cmd, "[BATTERY_SET]", timeout=3)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'status': 'APPLIED' if ok else 'FAILED',
                'percentage': pct,
                'charging_status': status,
                'detail': msg
            }).encode())
            return

        if self.path == '/api/biometrics/fingerprint':
            content_length = self._bounded_content_length()
            body = self.rfile.read(content_length) if (content_length and content_length > 0) else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            result = 'PASS' if str(data.get('result', 'PASS')).strip().upper() == 'PASS' else 'FAIL'
            with extended_controls_lock:
                extended_controls_state['biometrics']['last_result'] = result
            cmd = f"FINGERPRINT_INJECT {result}"
            ok, msg = send_guest_serial_command(cmd, "[FINGERPRINT_INJECT]", timeout=3)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'result': result,
                'detail': msg
            }).encode())
            return

        if self.path == '/api/killswitch/toggle':
            content_length = self._bounded_content_length()
            body = self.rfile.read(content_length) if (content_length and content_length > 0) else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            subsystem = str(data.get('subsystem', 'camera')).strip().lower()
            state = bool(data.get('state', True))
            with extended_controls_lock:
                if subsystem in extended_controls_state['killswitches']:
                    extended_controls_state['killswitches'][subsystem] = state
            state_str = "ON" if state else "OFF"
            cmd = f"KILLSWITCH_TOGGLE {subsystem} {state_str}"
            ok, msg = send_guest_serial_command(cmd, "[KILLSWITCH]", timeout=3)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'subsystem': subsystem,
                'state': state,
                'detail': msg
            }).encode())
            return

        if self.path == '/api/power/state':
            content_length = self._bounded_content_length()
            body = self.rfile.read(content_length) if (content_length and content_length > 0) else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            action = str(data.get('action', 'lock')).strip().lower()
            cmd = "LOCK_KEY" if action in ('lock', 'power', 'toggle') else "POWER_KEY"
            ok, msg = send_guest_serial_command(cmd, timeout=2)
            if ok:
                with telemetry_lock:
                    serial_lines.append(f"[STUDIO_POWER] {cmd} toggle dispatched")
            else:
                # The command never reached a guest. Reporting it as dispatched
                # would claim a device action that did not happen.
                with telemetry_lock:
                    serial_lines.append(f"[STUDIO_POWER] {cmd} not dispatched: {msg}")
            self.send_response(200 if ok else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': ok,
                'status': 'DISPATCHED' if ok else 'NOT_DISPATCHED',
                'action': action,
                'detail': msg
            }).encode())
            return
        # THE CANONICAL POINTER ROUTE, PER PROFILE (parity increment #2):
        #   x86_64  -- serial COM1 absolute injection (this endpoint) is the
        #              canonical route for the Studio UI. The HMP mouse_* path
        #              (/api/pointer/hmp_event) drives the guest's real i8042
        #              PS/2 controller and is kept as the hardware test route
        #              with its legacy response shape.
        #   aarch64 -- serial COM1 injection remains canonical: it is the only
        #              route with a guest-observable acknowledgement (the guest
        #              echoes "[UART INPUT] Hardware touch tap received" for
        #              TAP and swipes for SWIPE, kernel-aarch64
        #              src/input_queue.rs). The virtio-tablet/keyboard HMP
        #              route is real hardware — the devices are attached and
        #              the guest binds their eventq slots — but per-event
        #              receipt has no observable reaction, so that route
        #              reports delivery_method=unverified
        #              (qemu_pointer_hmp_delivery_policy) and is not canonical.
        #   riscv64 -- serial COM1 injection is the only pointer route: the
        #              guest has no VirtIO-Input driver, no pointer device is
        #              attached, and the HMP endpoint fails closed here.
        # VNC pointer events are not a delivery route for the Studio UI on any
        # profile: the Studio's RFB client is a scanout viewer, and the
        # websockify bridge only carries events from external VNC clients into
        # QEMU's UI input layer, where a profile with a pointer device (x86
        # PS/2, aarch64 virtio-tablet) may receive them with the same
        # unobservable-receipt caveat. Serial injection is what the device's
        # own window uses, on every profile.
        #
        # THE WEB UI'S COORDINATE MAPPING FEEDS ONLY THE SERIAL ROUTE. The
        # Studio page letterboxes the guest frame in its canvas and maps
        # pointer positions through the letterbox into the guest's logical
        # 720x1440 portrait space (emulator/app.js getGuestPointerRect /
        # mapPoint), then posts them here with coords='portrait'. That
        # mapping is correct for the route it feeds: the guest bounds-checks
        # every serial tap against x<720, y<1440 (kernel-aarch64
        # src/input_queue.rs) and echoes an observable reaction. There is no
        # web-to-virtio-tablet mapping to audit: no Studio web code calls
        # /api/pointer/hmp_event, the HMP endpoint forwards caller-supplied
        # dx/dy deltas verbatim, and the tablet's absolute axis space
        # (0..32767 per axis, scaled by the guest driver to the framebuffer,
        # kernel-aarch64 src/virtio.rs poll_virtio_input) is only ever
        # written by QEMU-internal input-layer conversions. On aarch64 those
        # conversions cannot carry a caller-chosen position anyway: relative
        # moves are dropped (no relative-pointer handler attached) and button
        # events land at the tablet's current absolute position, so the UI
        # makes no coordinate-accurate hardware-pointer claim on any
        # profile.
        if self.path == '/api/touch/event':
            dev_state = qemu_device_state()
            if not dev_state.get("running", False):
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': f"QEMU guest is not running (state={dev_state.get('state', 'offline')}); touch input rejected"}).encode())
                return
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                if not isinstance(data, dict):
                    raise ValueError('touch request must be an object')
                action = str(data.get('action', '')).strip().lower()
                space = str(data.get('coords', 'portrait')).strip().lower()
                # The guest accepts logical portrait coordinates, the same space
                # the compositor and apps use. Framebuffer coordinates are
                # converted here, in the one place that knows the studio's
                # letterbox geometry, rather than being round-tripped through the
                # kernel with a second copy of the constants.
                LOGICAL_W, LOGICAL_H = LOGICAL_SURFACE_W, LOGICAL_SURFACE_H
                if space in ('landscape', 'logical_landscape') or (space in ('guest', 'guest_framebuffer', 'qemu', 'qemu_framebuffer') and current_device_orientation == 'landscape'):
                    x = int(data.get('x', 0)); y = int(data.get('y', 0))
                    fb_w, fb_h = current_framebuffer_size()
                    if not (0 <= x < fb_w and 0 <= y < fb_h): raise ValueError('landscape coordinates out of bounds')
                    # KMS LandscapeRight maps (x, y) in scanout to mobile surface:
                    # src_x = (y * 719) / (fb_h - 1)
                    # src_y = 1439 - (x * 1439) / (fb_w - 1)
                    denom_h = max(1, fb_h - 1)
                    denom_w = max(1, fb_w - 1)
                    gx = max(0, min(LOGICAL_SURFACE_W - 1, (y * (LOGICAL_SURFACE_W - 1) + denom_h // 2) // denom_h))
                    gy = max(0, min(LOGICAL_SURFACE_H - 1, (LOGICAL_SURFACE_H - 1) - (x * (LOGICAL_SURFACE_H - 1) + denom_w // 2) // denom_w))
                    x2 = int(data.get('x2', x)); y2 = int(data.get('y2', y))
                    if not (0 <= x2 < fb_w and 0 <= y2 < fb_h): raise ValueError('landscape end coordinates out of bounds')
                    gx2 = max(0, min(LOGICAL_SURFACE_W - 1, (y2 * (LOGICAL_SURFACE_W - 1) + denom_h // 2) // denom_h))
                    gy2 = max(0, min(LOGICAL_SURFACE_H - 1, (LOGICAL_SURFACE_H - 1) - (x2 * (LOGICAL_SURFACE_H - 1) + denom_w // 2) // denom_w))
                elif space in ('portrait', 'logical_portrait', 'studio_display'):
                    x = int(data.get('x', 0)); y = int(data.get('y', 0))
                    if not (0 <= x < LOGICAL_W and 0 <= y < LOGICAL_H): raise ValueError('portrait coordinates out of bounds')
                    gx, gy = x, y
                    x2 = int(data.get('x2', x)); y2 = int(data.get('y2', y))
                    if not (0 <= x2 < LOGICAL_W and 0 <= y2 < LOGICAL_H): raise ValueError('portrait end coordinates out of bounds')
                    gx2, gy2 = x2, y2
                elif space in ('guest', 'guest_framebuffer', 'qemu', 'qemu_framebuffer'):
                    x = int(data.get('x', 0)); y = int(data.get('y', 0))
                    fb_w, fb_h = current_framebuffer_size()
                    if not (0 <= x < fb_w and 0 <= y < fb_h): raise ValueError('guest framebuffer coordinates out of bounds')
                    p = portrait_from_framebuffer(x, y)
                    if p is None: raise ValueError('coordinates outside letterboxed phone canvas')
                    gx, gy = p
                    x2 = int(data.get('x2', x)); y2 = int(data.get('y2', y))
                    if not (0 <= x2 < fb_w and 0 <= y2 < fb_h): raise ValueError('guest framebuffer coordinates out of bounds')
                    p2 = portrait_from_framebuffer(x2, y2)
                    if p2 is None: raise ValueError('coordinates outside letterboxed phone canvas')
                    gx2, gy2 = p2
                else:
                    raise ValueError('unknown coordinate space')

                slot = data.get('slot', 0)
                if type(slot) is not int or not 0 <= slot < 10:
                    raise ValueError('touch slot out of bounds')

                def _deliver(command: str) -> None:
                    """Sends one input command through the guest's live COM1 transport."""
                    ok, msg = send_guest_serial_command(command, timeout=2)
                    if not ok:
                        raise RuntimeError(f"could not deliver input to guest: {msg}")
                if action == 'down':
                    _deliver(f'INPUT_TOUCH DOWN {gx} {gy} {slot}')
                elif action == 'move':
                    _deliver(f'INPUT_TOUCH MOVE {gx} {gy} {slot}')
                elif action == 'up':
                    _deliver(f'INPUT_TOUCH UP {gx} {gy} {slot}')
                elif action == 'tap':
                    _deliver(f'TAP {gx} {gy}')
                elif action == 'cancel':
                    _deliver(f'INPUT_TOUCH CANCEL {gx} {gy} {slot}')
                elif action in ('swipe', 'drag'):
                    steps = max(2, min(20, int(data.get('steps', 5))))
                    _deliver(f'SWIPE {gx} {gy} {gx2} {gy2} {steps}')
                elif action in ('home', 'back', 'recents', 'settings', 'system', 'controls', 'quick_controls', 'quick'):
                    if action in ('settings', 'system'):
                        _deliver('RAPP_LAUNCH settings')
                    elif action in ('controls', 'quick_controls', 'quick'):
                        _deliver('TAP 360 25')
                    else:
                        _deliver(f'NAV {action.upper()}')
                elif action in ('power', 'lock'):
                    ok, msg = send_guest_serial_command('POWER_KEY', timeout=2)
                    if not ok: raise RuntimeError(msg)
                elif action == 'nav':
                    target = str(data.get('target', 'HOME')).upper()
                    if target not in ('HOME', 'BACK', 'RECENTS', 'OVERVIEW'):
                        raise ValueError('unsupported navigation target')
                    _deliver(f'NAV {target}')
                else:
                    raise ValueError('unsupported touch action')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': True, 'status': 'DISPATCHED', 'source': 'UART_COM1', 'delivery_method': 'serial_injection', 'hardware_touch': False, 'action': action, 'coordinate_space': space, 'guest': {'x': gx, 'y': gy}}).encode())
            except (ValueError, TypeError, json.JSONDecodeError, RuntimeError) as exc:
                self.send_response(400 if isinstance(exc, (ValueError, TypeError, json.JSONDecodeError)) else 503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(exc)}).encode())
            return

        if self.path == '/api/pointer/hmp_event':
            # WHY a policy gate before anything else: a successful monitor ack
            # says the QEMU monitor accepted the event, not that the guest
            # consumed it. Whether this endpoint may claim more than that per
            # profile is decided by qemu_pointer_hmp_delivery_policy (see its
            # docstring and the canonical-route note at /api/touch/event).
            # Profiles with no pointer device fail closed here rather than
            # reporting a delivery that cannot have happened.
            policy = qemu_pointer_hmp_delivery_policy(active_profile_key)
            if policy['mode'] == 'unavailable':
                self.send_response(409)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'UNAVAILABLE',
                    'hardware_pointer': policy['hardware_pointer'],
                    'delivery_method': policy['delivery_method'],
                    'error': policy['error']
                }).encode())
                return
            dev_state = qemu_device_state()
            if not dev_state.get("running", False):
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': f"QEMU guest is not running (state={dev_state.get('state', 'offline')}); pointer input rejected"}).encode())
                return
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                action = str(data.get('action', 'move')).strip().lower()
                if action == 'move':
                    dx = int(data.get('dx', 0))
                    dy = int(data.get('dy', 0))
                    cmd = f"mouse_move {dx} {dy}"
                    ok, resp = send_qemu_monitor_cmd(cmd)
                elif action == 'button':
                    button = int(data.get('button', 0))
                    cmd = f"mouse_button {button}"
                    ok, resp = send_qemu_monitor_cmd(cmd)
                elif action == 'click':
                    button = int(data.get('button', 1))
                    ok1, resp1 = send_qemu_monitor_cmd(f"mouse_button {button}")
                    time.sleep(0.02)
                    ok2, resp2 = send_qemu_monitor_cmd("mouse_button 0")
                    ok = ok1 and ok2
                    resp = f"{resp1}; {resp2}"
                else:
                    raise ValueError(f"unsupported pointer action '{action}'")
                self.send_response(200 if ok else 500)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                if policy['mode'] == 'legacy':
                    self.wfile.write(json.dumps({
                        'success': ok,
                        'status': 'DISPATCHED' if ok else 'FAILED',
                        'action': action,
                        'hardware_pointer': True,
                        'delivery_method': 'qemu_hmp_monitor',
                        'response': resp
                    }).encode())
                else:
                    # WHY unverified on the non-legacy profiles: the monitor
                    # ack below is all Studio can observe. On aarch64 the
                    # virtio-input devices are real and bound, but the guest
                    # gives no serial echo or counter for VirtIO-Input
                    # consumption, so guest receipt has no reaction to assert
                    # and the honest label is unverified — never a confirmation
                    # the monitor ack cannot support.
                    self.wfile.write(json.dumps({
                        'success': ok,
                        'status': 'DISPATCHED' if ok else 'FAILED',
                        'action': action,
                        'hardware_pointer': policy['hardware_pointer'],
                        'delivery_method': policy['delivery_method'],
                        'delivery_confirmed': policy['delivery_confirmed'],
                        'delivery_note': policy['delivery_note'],
                        'response': resp
                    }).encode())
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(exc)}).encode())
            return

        if self.path == '/api/input/key':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                if not isinstance(data, dict) or not isinstance(data.get('key'), str):
                    raise ValueError('key request must contain a string key')
                key = data['key']
                navigation = {
                    'Enter', 'Escape', 'Backspace', 'Tab',
                    'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
                    'Home', 'End', 'PageUp', 'PageDown',
                    'Power', 'Lock'
                }
                if key in ('Power', 'Lock'):
                    command = "LOCK_KEY"
                    response_key = {'key': key, 'action': 'lock' if key == 'Lock' else 'power_toggle'}
                elif key in ('VolumeUp', 'VolumeDown'):
                    command = f"VOLUME {'UP' if key == 'VolumeUp' else 'DOWN'}"
                    response_key = {'key': key, 'action': 'volume_up' if key == 'VolumeUp' else 'volume_down'}
                elif len(key) == 1 and not (ord(key) < 32 or 127 <= ord(key) <= 159 or 0xD800 <= ord(key) <= 0xDFFF):
                    command = f"INPUT_KEY {ord(key)}"
                    response_key = {'key': key, 'codepoint': ord(key)}
                elif key in navigation:
                    command = f"INPUT_KEYCODE {key}"
                    response_key = {'key': key, 'keycode': key}
                else:
                    raise ValueError('unsupported keyboard key')
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(exc)}).encode())
                return

            sent = False
            with serial_socket_lock:
                if serial_socket_conn:
                    try:
                        serial_socket_conn.sendall((command + "\n").encode('utf-8'))
                        sent = True
                    except Exception:
                        sent = False

            if not sent:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'status': 'UNAVAILABLE', 'source': 'UART_COM1'}).encode())
                return

            # Keyboard input may contain passwords or PINs; do not log it.
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': True, 'status': 'DISPATCHED', 'source': 'UART_COM1', **response_key}).encode())
            return

        if self.path == '/api/serial/write':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode('utf-8'))
                cmd = str(data.get('command', '')).strip()
            except (json.JSONDecodeError, TypeError):
                cmd = ''

            if not cmd or len(cmd) > 256 or any(ord(ch) < 0x20 and ch not in '\t' for ch in cmd):
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'invalid serial command'}).encode())
                return

            sent = False
            with serial_socket_lock:
                if serial_socket_conn:
                    try:
                        serial_socket_conn.sendall((cmd + '\n').encode('utf-8'))
                        sent = True
                    except Exception:
                        sent = False

            if not sent:
                self.send_response(503)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False,
                    'status': 'UNAVAILABLE',
                    'source': 'UART_COM1',
                    'error': 'QEMU COM1 serial input socket is offline or not connected'
                }).encode())
                return

            serial_lines.append(f"[STUDIO_COMMAND] {cmd}")
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': True, 'status': 'DISPATCHED', 'source': 'UART_COM1', 'command': cmd}).encode())
            return

        if self.path == '/api/themes/apply':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                raw_id = str(data.get('theme_id') or data.get('id') or '').strip()
            except Exception:
                raw_id = ''

            if not raw_id:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Missing theme_id'}).encode())
                return

            theme_id = re.sub(r'[^a-zA-Z0-9_-]', '_', raw_id).lower()
            target_theme = os.path.join(THEMES_DIR, f"{theme_id}.theme")
            target_json = os.path.join(THEMES_DIR, f"{theme_id}.json")
            if not os.path.exists(target_theme) and not os.path.exists(target_json):
                self.send_response(404)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Theme not found'}).encode())
                return

            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'DISABLED',
                'error': 'Theme switching is disabled; InterOS uses the canonical stock system theme'
            }).encode())
            return

        if self.path == '/api/themes/save':
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'DISABLED',
                'error': 'Custom themes are disabled; InterOS uses the canonical stock system theme'
            }).encode())
            return

        if self.path == '/api/themes/bootloader':
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'DISABLED',
                'error': 'Bootloader branding is immutable in Device Studio'
            }).encode())
            return

        if self.path == '/api/qemu/cmd':
            try:
                content_length = int(self.headers.get('Content-Length', 0))
            except (TypeError, ValueError):
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Invalid Content-Length'}).encode())
                return
            if content_length < 0 or content_length > 4096:
                if content_length > 0:
                    _ = self.rfile.read(min(content_length, 1024 * 1024))
                self.send_response(413 if content_length > 4096 else 400)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Payload too large'}).encode())
                return

            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8')) if body else {}
            except Exception:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Malformed JSON'}).encode())
                return

            if not isinstance(data, dict) or 'cmd' not in data:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Missing cmd field'}).encode())
                return

            raw_cmd = data.get('cmd')
            if not isinstance(raw_cmd, str):
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'cmd must be a string'}).encode())
                return

            raw_cmd = raw_cmd.strip()
            if len(raw_cmd) > 256:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'cmd exceeds maximum length (256 chars)'}).encode())
                return

            # Reject command chaining, newlines, semicolons, pipes, redirection
            if any(c in raw_cmd for c in ('\n', '\r', ';', '|', '&', '`', '$', '>', '<')):
                self.send_response(403)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Command injection or chaining detected.'}).encode())
                return

            # Structured allowlist validation: base operation and allowed subcommands/arguments
            tokens = raw_cmd.split()
            if not tokens:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Empty command'}).encode())
                return

            base_op = tokens[0].lower()
            ALLOWED_BASE_OPS = {'info', 'help', 'p', 'x'}
            if base_op not in ALLOWED_BASE_OPS:
                self.send_response(403)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': f'Command operation \'{base_op}\' restricted in Studio security sandbox.'}).encode())
                return

            # Validate subcommands and arguments for allowed operations
            if base_op == 'info':
                ALLOWED_INFO_SUBCMDS = {
                    'registers', 'cpus', 'mem', 'status', 'version', 'block',
                    'chardev', 'network', 'usb', 'pci', 'lapic', 'tlb',
                    'profile', 'mtree', 'jit', 'history'
                }
                if len(tokens) > 1 and tokens[1].lower() not in ALLOWED_INFO_SUBCMDS:
                    self.send_response(403)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'success': False, 'error': f'Subcommand \'info {tokens[1]}\' restricted in Studio security sandbox.'}).encode())
                    return
            elif base_op == 'help':
                if len(tokens) > 2:
                    self.send_response(403)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'success': False, 'error': 'Malformed help query.'}).encode())
                    return
            elif base_op in ('p', 'x'):
                if len(tokens) < 2:
                    self.send_response(400)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'success': False, 'error': f'Missing argument for \'{base_op}\' operation'}).encode())
                    return

            ok, resp = send_qemu_monitor_cmd(raw_cmd)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': ok, 'output': resp}).encode())
            return

        if self.path == '/api/fs/read':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                path = str(data.get('path', '')).strip()
            except Exception:
                path = ''
            if not is_safe_guest_path(path):
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Invalid or unsafe guest path'}).encode())
                return
            ok, err, content = guest_fs_read(path)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': ok, 'source': 'GUEST_VFS', 'path': path, 'content': content, 'error': err}).encode())
            return

        if self.path == '/api/fs/write':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                path = str(data.get('path', '')).strip()
                content = str(data.get('content', ''))
            except Exception:
                path, content = '', ''
            if not is_safe_guest_path(path, writable=True):
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': 'Invalid or unsafe guest write path'}).encode())
                return
            ok, err = guest_fs_write(path, content)
            self.send_response(200 if ok else 500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'success': ok, 'source': 'GUEST_VFS', 'path': path, 'error': err}).encode())
            return

        if self.path == '/api/screenshot/save':
            self._drain_incoming_body_if_any()
            device = qemu_device_state()
            if not device["running"]:
                self._send_json(503, {
                    'success': False,
                    'error': f"No guest frame available: {device['reason']}",
                    'device_state': device['state'],
                })
                return
            try:
                # WHY bounded retries: during the first frames after a boot the
                # VNC scanout can still be the pre-modeset geometry, which the
                # capture path refuses as non-canonical. The guest finishes its
                # modeset within a few hundred milliseconds; retrying is how a
                # capture requested at that moment succeeds instead of failing
                # on a frame that was never going to be saved.
                img_bytes, reason = None, None
                for attempt in range(4):
                    img_bytes, reason = capture_qemu_screen_frame(prefer_jpeg=False)
                    if img_bytes:
                        break
                    if attempt < 3:
                        time.sleep(0.25)
                if not img_bytes:
                    self._send_json(503, {
                        'success': False,
                        'error': f"No guest frame available: {reason}",
                    })
                    return
                from PIL import Image
                with Image.open(io.BytesIO(img_bytes)) as im:
                    # WHY this size: it is the resolution the guest Gallery's
                    # decoder and screenshot grid were built for. The full
                    # 720x1440 scanout remains available through QEMU directly.
                    preview_w, preview_h = 36, 72
                    resample = getattr(Image, 'Resampling', Image).LANCZOS
                    rgb = im.convert('RGB').resize((preview_w, preview_h), resample=resample)
                ppm = (
                    f"P6\n{preview_w} {preview_h}\n255\n".encode('ascii')
                    + rgb.tobytes()
                )
                path = f"/storage/photos/Studio/screenshot_studio_{int(time.time() * 1000)}.ppm"
                ok, err = guest_fs_write_bytes(path, ppm)
                if not ok:
                    self._send_json(500, {
                        'success': False,
                        'source': 'GUEST_VFS',
                        'path': path,
                        'error': err or 'guest filesystem write failed',
                    })
                    return
                self._send_json(200, {
                    'success': True,
                    'source': 'GUEST_VFS',
                    'path': path,
                    'width': preview_w,
                    'height': preview_h,
                    'bytes': len(ppm),
                    'note': 'Downscaled Studio capture; native scanout is 720x1440.',
                })
            except Exception as e:
                self._send_json(500, {
                    'success': False,
                    'error': f"Screenshot capture failed: {e}",
                })
            return

        if self.path == '/api/themes/bootloader':
            self._drain_incoming_body_if_any()
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False,
                'status': 'DISABLED',
                'error': 'Bootloader branding is immutable in Device Studio'
            }).encode())
            return

        if self.path == '/api/permission/request':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                app_id = str(data.get('app_id', '')).strip()
                perm = str(data.get('permission', '')).strip()
                grant = bool(data.get('grant', True))
                if not app_id or not perm:
                    raise ValueError('Missing app_id or permission')
                runtime_permission_grants[(app_id, perm)] = grant
                serial_lines.append(f"[PERMISSION] {app_id} requested {perm} -> {'GRANTED' if grant else 'DENIED'}")
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': True, 'app_id': app_id, 'permission': perm, 'granted': grant}).encode())
            except Exception as e:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(e)}).encode())
            return

        if self.path == '/api/web/hmr/notify':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                app_id = str(data.get('app_id', 'org.interos.webapp')).strip()
                file_name = str(data.get('file', 'index.html')).strip()
                event_type = str(data.get('event', 'update')).strip()
                with web_hmr_cond:
                    new_id = (web_hmr_events[-1]['id'] + 1) if web_hmr_events else 1
                    evt = {
                        'id': new_id,
                        'app_id': app_id,
                        'file': file_name,
                        'event': event_type,
                        'time': time.time(),
                    }
                    web_hmr_events.append(evt)
                    if len(web_hmr_events) > 500:
                        del web_hmr_events[:100]
                    web_hmr_cond.notify_all()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': True, 'event': evt}).encode())
            except Exception as e:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(e)}).encode())
            return

        if self.path == '/api/web/import':
            content_length = self._bounded_content_length()
            if content_length is None:
                return
            body = self.rfile.read(content_length) if content_length > 0 else b'{}'
            try:
                data = json.loads(body.decode('utf-8'))
                src = str(data.get('folder') or data.get('url') or data.get('source') or '').strip()
                app_name = str(data.get('name') or '').strip()
                pkg_id = str(data.get('package_id') or '').strip()
                is_hmr = bool(data.get('hmr', True))

                if not src or src == 'template':
                    src = os.path.join(WORKSPACE_ROOT, 'templates', 'web_app_template')
                if src.startswith('-'):
                    raise RuntimeError('Invalid source specifier')

                port_script = os.path.join(WORKSPACE_ROOT, 'tools', 'port_web.py')
                dist_dir = os.path.join(WORKSPACE_ROOT, 'dist')
                os.makedirs(dist_dir, exist_ok=True)

                clean_name = re.sub(r'[^a-zA-Z0-9_-]', '_', app_name or os.path.basename(src) or 'webapp')
                out_rapp = os.path.join(dist_dir, f"{clean_name}.rapp")

                # Strict boolean: only the JSON literal true enables developer-key
                # signing. A string "false" is truthy under bool() and would sign
                # a package the caller asked to leave unsigned (type confusion).
                sign_requested = data.get('sign') is True

                cmd = [sys.executable, port_script, src, '--output', out_rapp]
                if sign_requested:
                    cmd.append('--sign')
                if app_name:
                    cmd.extend(['--name', app_name])
                if pkg_id:
                    cmd.extend(['--id', pkg_id])

                res = subprocess.run(cmd, capture_output=True, text=True, cwd=WORKSPACE_ROOT)
                if res.returncode != 0:
                    raise RuntimeError(f"port_web.py failed: {res.stderr or res.stdout}")

                if not os.path.exists(out_rapp):
                    raise RuntimeError(f"Output .rapp bundle not found at {out_rapp}")

                with open(out_rapp, 'rb') as f:
                    rapp_bytes = f.read()

                guest_ok = False
                guest_msg = ""
                sideload_status = "unsigned"
                app_entry = None

                if sign_requested:
                    ok, msg, app_entry = verify_and_install_rapp(rapp_bytes, os.path.basename(out_rapp))
                    if not ok:
                        raise RuntimeError(f"Verification of generated .rapp failed: {msg}")
                    sideload_status = "verified"
                    if latest_telemetry.get("qemu_alive") or tracked_qemu_process_alive():
                        guest_ok, guest_msg = transfer_rapp_to_guest(rapp_bytes, app_entry["id"])
                        if guest_ok:
                            serial_lines.append(f"[WEB_IMPORT] Installed '{app_entry['name']}' ({app_entry['id']}) into guest.")
                else:
                    sideload_status = "unsigned"
                    guest_msg = "Package generated unsigned (signing authority not requested; guest installation requires explicit signed package)."
                    app_entry = {
                        "id": pkg_id or clean_name,
                        "name": app_name or clean_name,
                        "arch": "web",
                        "size": len(rapp_bytes),
                    }

                if is_hmr:
                    with web_hmr_cond:
                        new_id = (web_hmr_events[-1]['id'] + 1) if web_hmr_events else 1
                        web_hmr_events.append({
                            'id': new_id,
                            'app_id': app_entry['id'],
                            'file': 'index.html',
                            'event': 'import',
                            'time': time.time(),
                        })
                        web_hmr_cond.notify_all()

                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': True,
                    'package_id': app_entry['id'],
                    'arch': app_entry.get('arch', 'web'),
                    'signed': sign_requested,
                    'package_built': True,
                    'guest_installed': guest_ok,
                    'sideload_status': sideload_status,
                    'guest_message': guest_msg,
                    'package': app_entry,
                    'rapp_path': out_rapp,
                    'hmr_enabled': is_hmr,
                    'output': res.stdout
                }).encode())
            except Exception as e:
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'error': str(e)}).encode())
            return

        self._drain_incoming_body_if_any()
        self.send_response(404)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'success': False, 'error': 'Not found'}).encode())

    def do_OPTIONS(self):
        if not self._origin_allowed():
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        self.send_response(200)
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def do_HEAD(self):
        if not self._origin_allowed():
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        super().do_HEAD()

    def do_PUT(self):
        if not self._origin_allowed():
            self._drain_incoming_body_if_any()
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        self._send_method_not_allowed()

    def do_DELETE(self):
        if not self._origin_allowed():
            self._drain_incoming_body_if_any()
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        self._send_method_not_allowed()

    def do_PATCH(self):
        if not self._origin_allowed():
            self._drain_incoming_body_if_any()
            self._send_json(403, {'success': False, 'error': 'Cross-origin request rejected'})
            return
        self._send_method_not_allowed()


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # A client that navigates away or reloads mid-response aborts the
        # write; that is the ordinary end of a Studio request, not a server
        # fault. The default handler prints a full traceback per abort,
        # which buried every real error under disconnect noise.
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionAbortedError, BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


if __name__ == '__main__':
    ok, msg = start_qemu_backend()
    print(f"[*] InterOS Studio Backend: {msg}")

    start_websockify_if_needed()

    def _serial_supervisor():
        """Nothing may kill the UART reader silently; restart it if it ever dies."""
        while True:
            try:
                serial_stream_worker()
            except BaseException as e:
                print(f"[serial] worker died ({e!r}); restarting in 1s")
                time.sleep(1)

    serial_thread = threading.Thread(target=_serial_supervisor, daemon=True,
                                     name="SerialStreamWorker")
    serial_thread.start()

    try:
        # Loopback-only bind, pinned by STUDIO_BIND_HOST and the security
        # posture note above it. Do not parameterise this address.
        with ThreadedTCPServer((STUDIO_BIND_HOST, PORT), StudioAPIHandler) as httpd:
            url = f"http://localhost:{PORT}"
            print("============================================================")
            print("  INTER OS — Device Studio Server Online")
            print(f"  URL: {url}")
            print(f"  Target: Rust Mobile App Development & Emulation")
            print("============================================================")
            httpd.serve_forever()
    except KeyboardInterrupt:
        # The guest this Studio launched (or adopted) is stopped with it, so
        # the next Studio session starts from a clean device state.
        stop_tracked_qemu()
        print("\nStopping studio server.")
        sys.exit(0)
