#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Voice Refusal Acceptance in QEMU: the Agent Manager's ASR probe
reaches voiced and renders voiced's honest fail-closed refusal.

WHAT THIS JOURNEY PROVES:
1. The demo image boots with the Agents profile and voiced (service 15) is
   running in the LIVE service registry -- asked with the SVC_LIST console
   verb, not read off a boot line, because a boot line can predate the
   serial connection and the registry cannot misreport "now".
2. The Agent Manager's Runtime surface probes the Whisper ASR endpoint
   (the PROBE ASR plate) and the request reaches voiced.
3. voiced answers STATUS_UNAVAILABLE -- the Whisper full-graph gate
   (WHISPER_FULL_GRAPH_IMPLEMENTED = false,
   userspace/system-service/src/whisper.rs) refuses before any model work --
   and the app renders that refusal as an UNAVAILABLE chip: warning-amber
   ink on the probe chip, with no refusal-red (error) pixel anywhere on the
   screen. Before the kernel minted VoiceService to this app
   (kernel/src/task/user.rs, spawn_app_agent_manager), the same probe failed
   closed locally and rendered a DENIED chip ("Missing VoiceService
   capability handle") in that same red ink; the red-absence check is what
   separates the two states on the glass.
4. No transcript text appears anywhere in the captured stream: the refusal
   carries an empty text field, the app's probe discards the reply's text,
   and the platform logs no speech content. A transcript in the stream would
   mean the platform fabricated speech.

WHY the chip state is read from PPM pixels and not from the serial stream:
the app logs no line for a voice probe result, and voiced logs one line per
boot ("[voiced] userspace voice & audio service online.") and nothing per
request. The screen is the only place the refusal is rendered, so the
journey reads it there -- the same evidence a person reads.

WHY this journey scrolls the Runtime body before reading the glass (the
fold discovery, recorded 2027-01-01 after the acceptance lane's first
execution of this journey): the Runtime tab stacks the service registry
(header plus one row per registered service -- eighteen on the Agents
profile), the inference runtime card, the telemetry card, and finally the
Voice & speech (voiced) card. On the 720x1440 scanout that stack runs past
the fold: the voice card's chips -- the green GRANTED cap chip and the
amber UNAVAILABLE probe chip -- render at content-y of roughly 2,000 px
and beyond, while the visible body band is y=180..1284 (BODY_TOP and
ACTION_TOP in the app's own layout), and a tab switch resets the scroll to
zero. The chips were rendered and reachable all along, but only by
scrolling; this journey was authored without a body-scroll gesture, so its
first live execution read an unscrolled frame and counted amber=0. The
journey now sends two body swipes over the Runtime body before the
Phase-6 screendump; the scroll offset saturates at max scroll, and because
the voice card is the surface's last card, a saturated scroll lands every
chip on it in view with margin. Every tap and every assertion is
unchanged -- the amber/red/green thresholds stand as authored, and with
the voice card visible the green count now includes the GRANTED chip as
the assertions intend.

ENVIRONMENTAL NOTE for whoever reads a capture next (do not chase): this
journey attaches only the boot image (snapshot=on, no data disk), so the
kernel refuses to journal onto the protected boot device, and the
background file writer's refused container writes surface in the serial
stream as an IntegrityViolation line about every second. That storm is a
deterministic byproduct of the disk-less topology by design, harmless to
every assertion below, and orthogonal to the probe.

The colors and geometry are the app's own, read from its source:
- apps/agent_manager/src/theme.rs: error #EF4444 (Denied/Bad), warning
  #F59E0B (Unavailable), success #22C55E (Good, the GRANTED chip).
- apps/agent_manager/src/main.rs: the tab row is six segments over
  CONTENT_W=672 at GUTTER=24 with TAB_GAP=5 (segment 107 px, stride 112 px;
  Runtime is index 2, so x=300 lands on it; the band is y=120..164), and the
  Runtime action bar holds three live plates of (672-16)/3=218 px at
  y=1300..1352; PROBE ASR is plate 1 (x=250..468), whose center (359, 1326)
  this journey taps.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_interactive_lifecycle import (
    find_qemu,
    get_free_port,
    qemu_x86_audio_args,
    take_screendump,
    SerialReader,
)


WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The theme's three status colours (apps/agent_manager/src/theme.rs) and the
# per-channel tolerance the chip's anti-aliased ink is counted within. The
# windows are disjoint: amber (245,158,11) cannot land in the red window
# (g=158 > 104), red cannot land in amber (g=68 < 110), and neither lands in
# green (r or g outside). Greys and the page's whites land in none.
THEME_ERROR = (239, 68, 68)     # #EF4444 -- Denied / Bad ink (the pre-mint chips)
THEME_WARNING = (245, 158, 11)  # #F59E0B -- Unavailable ink (the refusal chip)
THEME_SUCCESS = (34, 197, 94)   # #22C55E -- Good ink (GRANTED chip, RUNNING rows)
COLOUR_TOLERANCE = (32, 40, 40)

# The refusal chip's ink must appear as a real cluster, not one stray pixel:
# the chip's status dot alone is a filled radius-4 circle (~40 full-coverage
# pixels) before its caption's glyphs are counted.
MIN_AMBER_PIXELS = 5

# The tap coordinates. The Agent Manager tile, the unlock swipe and the back
# button are the ones tests/test_qemu_inference_acceptance.py proves on this
# same image; the tab and plate taps are derived from the app's own geometry
# (see the module docstring).
UNLOCK_SWIPE = b"SWIPE 360 1350 360 300 5\n"
DRAWER_ICON_TAP = b"TAP 590 1110\n"
AGENT_MANAGER_TILE_TAP = b"TAP 146 988\n"
RUNTIME_TAB_TAP = b"TAP 300 142\n"
PROBE_ASR_TAP = b"TAP 359 1326\n"
BACK_BUTTON_TAP = b"TAP 48 80\n"

# The body scroll that brings the Voice & speech card into view (module
# docstring: the fold note). The console verb interpolates the swipe into
# its maximum 20 steps and posts a Down, the Moves and an Up; the input
# router turns each in-body Move into a drag carrying that step's dy (-45 px
# here) and the release into a drag carrying the full distance, and the app
# applies every one as a scroll drag -- but only inside the body band
# (y=180..1284, the app's BODY_TOP..ACTION_TOP); a drag outside the body is
# a navigation gesture the app answers by exiting. Both endpoints therefore
# stay well inside the band, and one drag moves the offset by roughly twice
# the 900 px the finger travels. Two draws guarantee the offset saturates at
# max scroll whatever the content height: the voice card is the Runtime
# surface's last card, so a saturated scroll lands every chip on it in view
# with margin.
SCROLL_RUNTIME_DOWN = b"SWIPE 360 1200 360 300 20\n"
SCROLL_RUNTIME_DRAWS = 2

# How long the probe round-trip is given after the tap. voiced answers a
# gate refusal in local-IPC microseconds; the drain is grace, not budget.
PROBE_REPLY_GRACE_SECONDS = 6.0

# The service registry's own answer about voiced: the SVC_LIST verb prints
# one "[SVC] id=<n> state=<state> ..." line per registered service.
VOICE_SERVICE_ID = 15  # interos_std::audio::SERVICE_VOICE

VOICED_BOOT_LINE = "[voiced] userspace voice & audio service online."
TRANSCRIPT_RE = re.compile(r"(?i)\btranscript")


def read_ppm(path):
    """Parse a binary P6 PPM. Returns (width, height, pixel_bytes) or raises."""
    with open(path, "rb") as fh:
        raw = fh.read()

    fields = []
    i = 0
    while len(fields) < 4:
        while i < len(raw) and raw[i:i + 1].isspace():
            i += 1
        if raw[i:i + 1] == b"#":
            while i < len(raw) and raw[i:i + 1] != b"\n":
                i += 1
            continue
        if i >= len(raw):
            raise ValueError("PPM header ended early")
        j = i
        while j < len(raw) and not raw[j:j + 1].isspace():
            j += 1
        fields.append(raw[i:j])
        i = j
    i += 1  # single whitespace byte after maxval

    magic, width, height, maxval = fields[0], int(fields[1]), int(fields[2]), int(fields[3])
    if magic != b"P6":
        raise ValueError("expected a binary P6 PPM, got %r" % magic)
    if maxval != 255:
        raise ValueError("expected maxval 255, got %d" % maxval)
    return width, height, raw[i:]


def count_pixels_near(pixels, target, tolerance):
    """Counts the pixels within `tolerance` (per channel) of `target` (r, g, b).

    WHY a full pass and not a stride: the chip's ink is a small cluster (the
    status dot and the caption's glyph cores), and a stride sample can miss
    it entirely. The frame is a megapixel; the pass costs seconds in a journey
    that already costs minutes.
    """
    tr, tg, tb = target
    dr, dg, db = tolerance
    r_lo, g_lo, b_lo = max(0, tr - dr), max(0, tg - dg), max(0, tb - db)
    r_hi, g_hi, b_hi = min(255, tr + dr), min(255, tg + dg), min(255, tb + db)
    count = 0
    for r, g, b in zip(pixels[0::3], pixels[1::3], pixels[2::3]):
        if r_lo <= r <= r_hi and g_lo <= g <= g_hi and b_lo <= b <= b_hi:
            count += 1
    return count


def agent_manager_ticks(reader):
    """The Agent Manager task's own tick counter, as the kernel reports it.

    Mirrors tests/test_qemu_inference_acceptance.py: the kernel counts how
    many times each task was scheduled, so the number says whether the app
    kept waking; the largest count is taken because the per-core views are
    taken at slightly different moments.
    """
    reader.send(b"PROC_LIST\n")
    reader.wait_for("[PROC_LIST] END", timeout=60.0, print_keywords=["PROC"])
    best = None
    for log in reader.captured_logs:
        if "name=app_agent_manager" not in log:
            continue
        match = re.search(r"ticks=(\d+)", log)
        if match:
            ticks = int(match.group(1))
            best = ticks if best is None else max(best, ticks)
    return best


def assert_no_transcript_in_stream(logs):
    """No captured line may carry transcript text.

    WHY this is a real assertion and not a tautology: the refusal path cannot
    produce speech (the reply's text field is empty and the app's probe
    discards it), so a transcript anywhere in the stream would mean some path
    fabricated or leaked speech content. No component of the platform logs
    the word at runtime today; the check fails loudly if one ever starts.
    """
    offenders = [line for line in logs if TRANSCRIPT_RE.search(line)]
    assert not offenders, (
        "the captured stream carries transcript text, but the ASR probe was "
        "refused -- the platform fabricated or leaked speech content. "
        "Offending line(s): " + " | ".join(offenders[:5])
    )


def assert_voiced_spoke_only_its_boot_line(logs):
    """voiced's own vocabulary is its boot line and nothing else.

    WHY: the service logs one line per boot and nothing per request, so any
    other "[voiced]" line in the stream would be output the refusal path has
    no business producing.
    """
    for line in logs:
        if "[voiced]" in line:
            assert VOICED_BOOT_LINE in line, (
                "voiced produced a line beyond its boot line: " + line
            )


def run_voice_refusal_acceptance_test():
    workspace = WORKSPACE
    boot_img = os.path.join(workspace, "target", "inter-os-bios.img")

    if not os.path.exists(boot_img):
        print(f"[VOICE REFUSAL TEST] Boot image not found at {boot_img}. Building demo image...")
        subprocess.run(["python", "tools/interos.py", "build", "demo"], check=True)

    assert os.path.exists(boot_img), f"Boot image missing: {boot_img}"

    qemu_exe = find_qemu()
    assert os.path.exists(qemu_exe) or shutil.which(qemu_exe), f"QEMU binary not found: {qemu_exe}"
    print(f"[VOICE REFUSAL TEST] Using QEMU binary: {qemu_exe}")

    ser_port = get_free_port()
    mon_port = get_free_port()

    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={boot_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-m", os.environ.get("INTEROS_VOICE_REFUSAL_MEMORY", "1024M"),
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    # Audio: the same default the inference acceptance uses -- a headless host
    # must not lose QEMU to a missing audio backend, and AC'97 still attaches
    # so the PCI topology matches the production image. The probe never
    # touches the capture hardware (the gate refuses first), so the backend
    # choice cannot change what this journey measures.
    saved_audiodev = os.environ.get("INTEROS_AUDIODEV")
    if saved_audiodev is None:
        os.environ["INTEROS_AUDIODEV"] = "none"
    audio_args = qemu_x86_audio_args(qemu_exe)
    if saved_audiodev is None:
        del os.environ["INTEROS_AUDIODEV"]
    args.extend(audio_args)
    if audio_args:
        print("[VOICE REFUSAL TEST] AC97 attached (audio backend args present).")
    else:
        print("[VOICE REFUSAL TEST] WARNING: audio card omitted (no backend available); PCI topology differs from production.")

    print("[VOICE REFUSAL TEST] Spawning QEMU with the demo boot image...")
    proc = subprocess.Popen(args)

    serial_sock = None
    monitor_sock = None
    reader = None

    try:
        time.sleep(1.0)
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        serial_sock.connect(("127.0.0.1", ser_port))
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock)
        print("[VOICE REFUSAL TEST] Connected to QEMU serial socket.")

        try:
            monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            monitor_sock.settimeout(5.0)
            monitor_sock.connect(("127.0.0.1", mon_port))
            monitor_sock.settimeout(0.5)
            print("[VOICE REFUSAL TEST] Connected to QEMU monitor socket.")
        except Exception as e:
            print(f"[VOICE REFUSAL TEST] Monitor socket error: {e}")
            monitor_sock = None

        # 1. Boot invariants: the launcher presents, and the live service
        #    registry reports voiced running.
        print("[VOICE REFUSAL TEST] Phase 1: Verifying boot and the live service registry...")
        launcher_ready = reader.wait_for(
            "Step 5: Initial presentation complete",
            timeout=120.0,
            print_keywords=["LAUNCHER", "Step 5", "Lock surface"],
        )
        assert launcher_ready, "Launcher failed to present initial frame"
        print("[VOICE REFUSAL TEST] [OK] Launcher presented initial frame.")

        reader.send(b"SVC_LIST\n")
        svc_done = reader.wait_for("[SVC_LIST] END", timeout=30.0, print_keywords=["SVC"])
        assert svc_done, "the kernel did not answer SVC_LIST"
        voice_re = re.compile(r"\[SVC\] id=%d\b state=(\w+)" % VOICE_SERVICE_ID)
        voice_lines = [line for line in reader.captured_logs if voice_re.search(line)]
        assert voice_lines, (
            f"service {VOICE_SERVICE_ID} (voiced) is not in the registry at all; "
            "the demo image must boot the Agents profile"
        )
        voice_state = voice_re.search(voice_lines[-1]).group(1)
        assert voice_state == "running", (
            f"voiced (service {VOICE_SERVICE_ID}) is registered but {voice_state}; "
            "the probe would fail closed before reaching it"
        )
        print(f"[VOICE REFUSAL TEST] [OK] voiced (service {VOICE_SERVICE_ID}) is running in the live registry.")

        # 2. Unlock the device.
        print("[VOICE REFUSAL TEST] Phase 2: Unlocking device...")
        time.sleep(1.0)
        reader.send(UNLOCK_SWIPE)
        unlocked = reader.wait_for("Device unlocked", timeout=25.0, print_keywords=["LAUNCHER", "Device unlocked"])
        if not unlocked:
            time.sleep(1.0)
            reader.send(UNLOCK_SWIPE)
            unlocked = reader.wait_for("Device unlocked", timeout=25.0, print_keywords=["LAUNCHER", "Device unlocked"])
        assert unlocked, "Failed to unlock device from LockScreen"
        print("[VOICE REFUSAL TEST] [OK] Device unlocked to HomeScreen.")

        # 3. Open the App Drawer and launch Agent Manager.
        print("[VOICE REFUSAL TEST] Phase 3: Opening App Drawer and launching Agent Manager...")
        time.sleep(1.5)
        reader.send(DRAWER_ICON_TAP)
        drawer_ready = reader.wait_for(
            "App Drawer opened",
            timeout=20.0,
            print_keywords=["LAUNCHER", "App Drawer opened", "App drawer surface rendered"],
        )
        if not drawer_ready:
            drawer_ready = reader.wait_for(
                "App drawer surface rendered",
                timeout=10.0,
                print_keywords=["LAUNCHER", "App drawer surface rendered"],
            )
        assert drawer_ready, "App Drawer failed to present"
        print("[VOICE REFUSAL TEST] [OK] App Drawer presented.")

        print("[VOICE REFUSAL TEST] Launching Agent Manager (tap at 146, 988)...")
        time.sleep(1.0)
        reader.send(AGENT_MANAGER_TILE_TAP)
        agent_ready = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.",
            timeout=25.0,
            print_keywords=["AGENT_MGR", "scanout", "Models", "Launched application"],
        )
        if not agent_ready:
            agent_ready = reader.wait_for(
                "Agent Manager",
                timeout=15.0,
                print_keywords=["AGENT_MGR", "Launched application"],
            )
        assert agent_ready, "Agent Manager failed to present"
        print("[VOICE REFUSAL TEST] [OK] Agent Manager presented.")

        # 4. Switch to the Runtime tab: the surface that carries the speech
        #    probes and the VoiceService cap row.
        print("[VOICE REFUSAL TEST] Phase 4: Switching to the Runtime tab...")
        time.sleep(1.0)
        reader.send(RUNTIME_TAB_TAP)
        runtime_tab = reader.wait_for(
            "[AGENT_MGR] Tab switched to Runtime.",
            timeout=20.0,
            print_keywords=["AGENT_MGR", "Runtime"],
        )
        assert runtime_tab, "Failed to switch to the Runtime tab"
        print("[VOICE REFUSAL TEST] [OK] Runtime tab presented.")

        # WHY wait for the rebuild's frame here: the tab-switch tap is answered
        # by a rebuild that repaints and flips, and the screendump below
        # otherwise races that flip -- PPM 01 can capture the pre-switch
        # Models frame. Evidence-only: no assertion reads PPM 01, so a miss
        # warns instead of failing.
        runtime_frame = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.",
            timeout=25.0,
            print_keywords=["AGENT_MGR", "scanout"],
        )
        if runtime_frame:
            print("[VOICE REFUSAL TEST] [OK] The Runtime tab's rebuilt frame is on scanout before the capture.")
        else:
            print("[VOICE REFUSAL TEST] WARNING: no post-switch frame line before the capture; PPM 01 may show the pre-switch frame.")

        ppm_runtime = os.path.join(workspace, "target", "test_voice_refusal_01_runtime.ppm")
        size_runtime = take_screendump(reader, monitor_sock, ppm_runtime)
        if size_runtime:
            print(f"[VOICE REFUSAL TEST] Captured pre-probe Runtime screendump: {ppm_runtime} ({size_runtime} bytes)")

        # 5. Fire the ASR probe. The plate is the Runtime action bar's second
        #    live button; the tap is answered by probe_voice_asr, which sends
        #    the VoiceAsrRequest to voiced and rebuilds (WAITING chip).
        print("[VOICE REFUSAL TEST] Phase 5: Firing the Whisper ASR probe (PROBE ASR plate)...")
        time.sleep(1.0)
        reader.send(PROBE_ASR_TAP)
        probe_frame = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.",
            timeout=25.0,
            print_keywords=["AGENT_MGR", "scanout"],
        )
        assert probe_frame, "the ASR probe tap produced no frame; the plate was not answered"
        print("[VOICE REFUSAL TEST] [OK] The probe tap was answered; waiting for voiced's reply...")
        reader.drain_for(PROBE_REPLY_GRACE_SECONDS)

        # 5b. Bring the Voice & speech card into view before reading the glass.
        #     The Runtime tab's stack runs past the fold on this 720x1440
        #     scanout (module docstring: the fold note): the GRANTED and
        #     UNAVAILABLE chips render at content-y of roughly 2,000 px and
        #     beyond, the body band is y=180..1284, and the tab switch reset
        #     the scroll to zero. The chips are rendered and reachable -- the
        #     probe's reply rebuilt this very surface -- but only by
        #     scrolling, so the journey scrolls. Two body swipes; the offset
        #     saturates at max scroll, and the voice card is the surface's
        #     last card, so every chip on it lands in view with margin.
        print("[VOICE REFUSAL TEST] Scrolling the Runtime body down to the Voice & speech card...")
        for draw in range(SCROLL_RUNTIME_DRAWS):
            reader.send(SCROLL_RUNTIME_DOWN)
            scrolled = reader.wait_for(
                "[AGENT_MGR] Frame presented to scanout.",
                timeout=25.0,
                print_keywords=["AGENT_MGR", "scanout"],
            )
            assert scrolled, (
                "the Runtime body scroll produced no frame: the swipe was not "
                "answered as a body drag (check the [INPUT GESTURE] and "
                "[ROUTER] lines); the voice card would stay below the fold"
            )
        print(f"[VOICE REFUSAL TEST] [OK] Runtime body scrolled ({SCROLL_RUNTIME_DRAWS} draws); the post-scroll frame is on scanout.")
        # Settle: let any split event batch finish and its final repaint
        # present before the screendump reads the scanout.
        reader.drain_for(1.0)

        # 6. The refusal, read off the glass.
        print("[VOICE REFUSAL TEST] Phase 6: Reading the refusal off the screendump...")
        ppm_refusal = os.path.join(workspace, "target", "test_voice_refusal_02_asr_refusal.ppm")
        size_refusal = take_screendump(reader, monitor_sock, ppm_refusal)
        assert size_refusal > 1000, (
            f"the refusal screendump is missing or truncated ({size_refusal} bytes); "
            "this journey reads the refusal off the frame, so the monitor must be connected"
        )
        width, height, pixels = read_ppm(ppm_refusal)
        assert (width, height) == (720, 1440), (
            f"the screendump geometry is {width}x{height}, expected the 720x1440 scanout"
        )
        assert len(pixels) >= width * height * 3, (
            f"the screendump is truncated: {len(pixels)} pixel bytes for "
            f"{width}x{height}, expected at least {width * height * 3}"
        )

        amber = count_pixels_near(pixels, THEME_WARNING, COLOUR_TOLERANCE)
        red = count_pixels_near(pixels, THEME_ERROR, COLOUR_TOLERANCE)
        green = count_pixels_near(pixels, THEME_SUCCESS, COLOUR_TOLERANCE)
        print(
            f"[VOICE REFUSAL TEST] Chip-ink pixels: amber (UNAVAILABLE)={amber}, "
            f"red (DENIED/NOT GRANTED)={red}, green (GRANTED/RUNNING)={green}"
        )
        assert amber >= MIN_AMBER_PIXELS, (
            "no warning-amber chip ink on the screen: the ASR probe did not render "
            "voiced's STATUS_UNAVAILABLE refusal (an UNAVAILABLE chip). The probe "
            "may not have completed, or the app did not reach the refusal state."
        )
        assert red == 0, (
            f"{red} refusal-red (error #EF4444) pixel(s) on the screen: that ink is "
            "the pre-mint state -- the NOT GRANTED / DENIED chips "
            "(\"Missing VoiceService capability handle\"). On a healthy boot the "
            "only Bad-tone elements on this surface are those chips, so red here "
            "means the VoiceService mint is not in effect (or a service failed at "
            "boot; check the SVC_LIST answer above)."
        )
        assert green > 0, (
            "no success-green ink (GRANTED chip / RUNNING rows): the VoiceService "
            "grant is not visible on this surface"
        )
        print("[VOICE REFUSAL TEST] [OK] The UNAVAILABLE refusal chip is rendered; no refusal-red ink; the grant reads GRANTED.")

        # 7. No transcript text anywhere in the captured stream.
        assert_no_transcript_in_stream(reader.captured_logs)
        assert_voiced_spoke_only_its_boot_line(reader.captured_logs)
        print("[VOICE REFUSAL TEST] [OK] The captured stream carries no transcript text and no voiced output beyond its boot line.")

        # 8. Liveness: the kernel's own process table.
        ticks = agent_manager_ticks(reader)
        assert ticks is not None and ticks > 0, (
            f"the kernel did not report the Agent Manager task as scheduled (ticks={ticks})"
        )
        print(f"[VOICE REFUSAL TEST] [OK] Agent Manager task is live and scheduled (ticks={ticks}).")

        # 9. Clean exit: back button, reap, home.
        print("[VOICE REFUSAL TEST] Phase 9: Exiting Agent Manager via the Back button...")
        time.sleep(1.0)
        reader.send(BACK_BUTTON_TAP)
        reaped = reader.wait_for(
            "Foreground application exited and was reaped",
            timeout=25.0,
            print_keywords=["LAUNCHER", "reaped", "WAITPID", "AGENT_MGR"],
        )
        if not reaped:
            time.sleep(1.0)
            reader.send(BACK_BUTTON_TAP)
            reaped = reader.wait_for(
                "Foreground application exited and was reaped",
                timeout=25.0,
                print_keywords=["LAUNCHER", "reaped", "WAITPID", "AGENT_MGR"],
            )
        assert reaped, "Agent Manager exit and waitpid reaping was not observed"
        home_restored = reader.wait_for(
            "Home surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Home surface rendered"],
        )
        assert home_restored, "Launcher failed to re-render HomeScreen"
        print("[VOICE REFUSAL TEST] [OK] Agent Manager exited cleanly and HomeScreen re-rendered.")

        print("\n========================================================")
        print("[VOICE REFUSAL TEST] ALL VOICE REFUSAL CONTRACTS VERIFIED!")
        print("[VOICE REFUSAL TEST] voiced answered the Agent Manager's ASR probe with")
        print("[VOICE REFUSAL TEST] its honest fail-closed refusal, and the app rendered")
        print("[VOICE REFUSAL TEST] it as an UNAVAILABLE chip. No transcript fabricated.")
        print("========================================================\n")
        return True

    finally:
        # Same evidence discipline as the inference acceptance: keep the whole
        # serial log, and ask the process table before tearing the guest down.
        try:
            if reader is not None:
                try:
                    reader.send(b"PROC_LIST\n")
                    reader.wait_for("[PROC_LIST] END", timeout=15.0, print_keywords=["PROC"])
                except Exception:
                    pass
                log_path = os.path.join(workspace, "target", "verify", "voice_refusal_acceptance_serial.log")
                os.makedirs(os.path.dirname(log_path), exist_ok=True)
                with open(log_path, "w", encoding="utf-8", errors="replace") as fh:
                    times = getattr(reader, "log_times", [])
                    for index, line in enumerate(reader.captured_logs):
                        stamp = f"{times[index]:8.2f}s " if index < len(times) else ""
                        fh.write(f"{stamp}{line}\n")
                print(f"[VOICE REFUSAL TEST] Serial log written to {log_path}")
        except Exception:
            pass
        if serial_sock:
            try:
                serial_sock.close()
            except Exception:
                pass
        if monitor_sock:
            try:
                monitor_sock.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        print("[VOICE REFUSAL TEST] QEMU process terminated.")


if __name__ == "__main__":
    success = run_voice_refusal_acceptance_test()
    sys.exit(0 if success else 1)
