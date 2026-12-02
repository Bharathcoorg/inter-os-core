#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Asks the running guest to generate from the model it holds.

WHY this script exists: the engine's host case proves the graph over the file's
own bytes, and the acceptance suite proves the device's own registry, but
neither of them is the claim this script makes. This one drives the phone:
it unlocks the guest, opens the Agent Manager, types a prompt on the on-screen
keyboard and presses send, and then reads the guest's own console to see
whether the inference service ran the model's graph and produced tokens. The
words it reports are the guest's; this script writes none of its own.

HOW IT TALKS TO THE DEVICE: through the Device Studio's own HTTP surface,
because the Studio holds the guest's serial and monitor sockets. `/api/serial`
is the console log, `/api/serial/write` is the console input line, and
`/api/screen/frame` is the live scanout the guest is drawing.

WHAT IT NEEDS: a guest that is already running (the Device Studio launches
one) and holding the model. The model has to be installed on the device first
-- `python tools/interos.py models install --model <id>` and then
`python tools/interos.py models load --model <id>` are the two verbs that do
that, and both are the device's own.

HOW LONG IT TAKES: a guest under emulation computes a four-billion-parameter
checkpoint on a CPU that is a hundred times slower than the phone it stands
for, and every token walks the whole file again. The wait here is measured in
hours, not seconds, and the script says so rather than cutting it short.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

STUDIO_URL = os.environ.get("GUEST_STUDIO_URL", "http://127.0.0.1:4300").rstrip("/")
# WHY hours and not minutes: the run reads the whole two-gigabyte file for
# every token it samples, through the guest's own read path, on an emulated
# CPU. A wait that ended before the device finished would report the device as
# broken when it is merely slow.
GENERATION_TIMEOUT = float(os.environ.get("GUEST_GENERATION_TIMEOUT", "10800"))
# The host reference for the prompt "Hi" on the published E2B file, measured by
# `cargo test -p interos-system-service --lib the_published_generative_file_runs_on_this_host_and_samples_a_token`:
# 6 tokens, ids [236888, 2088, 659, 611, 3490, 3124], first token 10.17 s.
#
# WHY a constant: the engine is deterministic and greedy, so the same prompt on
# the same bytes has one right answer. A device that produces a different
# sentence is running a different graph, and a test that only checked "some
# token appeared" would pass on a wrong one.
HOST_REFERENCE_TEXT = "! How are you doing today"
# WHY two markers and not one: the app says it is online when its event loop
# starts and says a frame reached the scanout when it presents one, and a guest
# that is slow to draw has said the first without the second yet. Either line is
# the app's own word that it is running, so either one opens the run.
AGENT_MANAGER_MARKERS = (
    "[AGENT_MGR] Frame presented to scanout.",
    "[AGENT_MGR (Ring 3)] Agent Manager online.",
)
EVIDENCE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "target", "verify", "e2b_guest"
)


class Studio:
    """The Device Studio's HTTP surface for the one guest it is running."""

    def __init__(self, base_url):
        self.base_url = base_url
        self.cursor = 0
        self.seen = []

    def _get(self, path):
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=30) as response:
            return response.read()

    def _post_json(self, path, payload):
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def start_reading(self):
        """Reads the console log from the start, so the run can read the state
        the device is already in before it touches anything."""
        payload = json.loads(self._get("/api/serial").decode("utf-8"))
        self.seen.extend(str(line) for line in payload.get("lines", []))
        self.cursor = int(payload.get("cursor", 0))

    def history_has(self, marker):
        """Whether the guest has already printed the marker.

        WHY a tuple is accepted: a run that is slow to draw has said the app is
        online without having presented a frame yet, and either line is the
        app's own word that it is running.
        """
        markers = (marker,) if isinstance(marker, str) else marker
        return any(m in line for line in self.seen for m in markers)

    def poll(self):
        """Returns the console lines the guest has printed since the last poll."""
        payload = json.loads(self._get(f"/api/serial?after={self.cursor}").decode("utf-8"))
        lines = [str(line) for line in payload.get("lines", [])]
        self.cursor = int(payload.get("next_index", self.cursor))
        self.seen.extend(lines)
        return lines

    def write(self, command):
        """Types one console line into the guest."""
        self._post_json("/api/serial/write", {"command": command})

    def frame(self, path):
        """Saves the live guest scanout, so the screen is evidence too."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = self._get("/api/screen/frame?format=png")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def composer_region(self):
        """The pixels of the composer's own band, with the keyboard up.

        WHY a pixel comparison and not a reading of the transcript: the app
        does not print what the composer holds, and the screenshot is the only
        record of it. The band is compared before and after typing, so a prompt
        that never reached the device is caught rather than sent empty.
        """
        try:
            from io import BytesIO

            from PIL import Image
        except ImportError:
            return None
        try:
            data = self._get("/api/screen/frame?format=png")
            image = Image.open(BytesIO(data)).convert("L")
        except (urllib.error.URLError, OSError):
            return None
        if image.height < 1010:
            return None
        return image.crop((0, 938, image.width, 1010)).tobytes()


def wait_for(studio, markers, timeout, poll_interval=0.5, on_token=None):
    """Waits for the guest to print one of the markers, and returns that line."""
    if isinstance(markers, str):
        markers = [markers]
    deadline = time.time() + timeout
    while time.time() < deadline:
        for line in studio.poll():
            # WHY the echo: a token takes minutes on an emulated phone, and a
            # wait that prints nothing until it ends says nothing about how
            # far the device has come. The words are the guest's own.
            if "[aid] transformer: token" in line:
                print(f"[E2B GUEST] guest: {line}")
                if on_token is not None:
                    on_token(line)
            for marker in markers:
                if marker in line:
                    return line
        time.sleep(poll_interval)
    return None


def stage(studio, markers, timeout, what):
    """Waits for one line the guest prints, and says which one it was."""
    line = wait_for(studio, markers, timeout)
    if line is None:
        tail = "\n".join(studio.seen[-25:])
        raise AssertionError(f"the guest never printed {markers!r} while {what}. Last lines:\n{tail}")
    print(f"[E2B GUEST] guest: {line}")
    return line


def capture(studio, name):
    """Saves one screenshot of the phone, so the screen is evidence too."""
    path = os.path.join(EVIDENCE_DIR, name)
    try:
        studio.frame(path)
    except (urllib.error.URLError, OSError) as error:
        print(f"[E2B GUEST] no frame for {name} ({error}).")
        return None
    print(f"[E2B GUEST] captured {path}")
    return path


def main():
    studio = Studio(STUDIO_URL)
    try:
        studio.start_reading()
    except urllib.error.URLError as error:
        print(f"[E2B GUEST] the Device Studio is not answering on {STUDIO_URL} ({error}).")
        return 2
    print(f"[E2B GUEST] reading the guest's console through the Studio on {STUDIO_URL}.")

    # 1. The Agent Manager, which is the surface a person asks the model on.
    #    The guest may already be sitting in it, because the model's own verbs
    #    were run from it; the script starts where the device already is.
    if not studio.history_has(AGENT_MANAGER_MARKERS):
        print("[E2B GUEST] unlocking the device...")
        time.sleep(1.0)
        studio.write("SWIPE 360 1350 360 300 5")
        if wait_for(studio, "Device unlocked", 25.0) is None:
            time.sleep(1.0)
            studio.write("SWIPE 360 1350 360 300 5")
            stage(studio, "Device unlocked", 25.0, "unlocking the device")
        capture(studio, "01_home.png")

        print("[E2B GUEST] opening the Agent Manager...")
        time.sleep(1.0)
        studio.write("TAP 590 1110")
        if wait_for(studio, ["App Drawer opened", "App drawer surface rendered"], 20.0) is None:
            studio.write("TAP 590 1110")
            stage(studio, ["App Drawer opened", "App drawer surface rendered"], 20.0,
                  "opening the drawer")
        time.sleep(1.0)
        studio.write("TAP 146 988")
        stage(studio, AGENT_MANAGER_MARKERS, 30.0, "opening the Agent Manager")
        capture(studio, "02_agent_manager.png")
    else:
        print("[E2B GUEST] the guest is already in the Agent Manager.")

    # 2. The chat surface, the composer, and the prompt on the keyboard.
    print("[E2B GUEST] switching to the chat surface...")
    time.sleep(1.0)
    studio.write("TAP 630 147")
    if wait_for(studio, "[AGENT_MGR] Tab switched to Chat.", 20.0) is None:
        print("[E2B GUEST] the chat surface was already open; the composer is the gate.")
    time.sleep(1.0)
    studio.write("TAP 300 1000")
    stage(studio, "[AGENT_MGR] Composer field focused.", 20.0, "focusing the composer")
    # WHY the pause: the keyboard is drawn on the frame after the composer is
    # focused, and a key tapped before it is drawn lands on the chat body
    # instead of on the key. The guest draws at its own pace, so the wait is
    # the drawing's, not a guess.
    time.sleep(3.0)
    capture(studio, "03_composer.png")
    before = studio.composer_region()
    print("[E2B GUEST] typing 'Hi' on the on-screen keyboard...")
    time.sleep(1.0)
    studio.write("TAP 430 1224")   # 'h'
    time.sleep(2.5)
    studio.write("TAP 535 1142")   # 'i'
    time.sleep(2.5)
    capture(studio, "04_prompt_typed.png")
    after = studio.composer_region()
    if before is not None and after is not None and before == after:
        raise AssertionError(
            "the composer is unchanged after typing, so the prompt never reached the "
            "device; the screenshot is the evidence"
        )

    # 3. Send it, and watch the guest's own console for the run.
    print("[E2B GUEST] sending the prompt...")
    time.sleep(1.0)
    studio.write("TAP 645 1388")   # Enter
    stage(studio, "[aid] received inference / embedding query over IPC", 120.0,
          "sending the prompt")
    started = time.time()
    # WHY the device's words are collected: a token is not a correct token. The
    # engine is deterministic and greedy, so the same prompt on the same bytes
    # must produce the same text the host reference produced, and a device that
    # decodes a different sentence is running a different graph.
    device_words = []

    def collect(line):
        marker = "is generated: "
        if marker in line:
            device_words.append(line.split(marker, 1)[1].strip())

    generated = wait_for(
        studio,
        "[aid] native transformer execution generated new tokens.",
        GENERATION_TIMEOUT,
        on_token=collect,
    )
    elapsed = time.time() - started
    capture(studio, "05_after_generation.png")
    if generated is None:
        tail = "\n".join(studio.seen[-40:])
        raise AssertionError(
            f"the guest's inference service did not report generated tokens in "
            f"{elapsed:.0f} s. Last lines:\n{tail}"
        )
    print(f"[E2B GUEST] the guest reported generated tokens after {elapsed:.0f} s.")
    for line in studio.seen:
        if "[aid]" in line and ("token" in line or "transformer" in line or "context" in line):
            print(f"[E2B GUEST] guest: {line}")
    # WHY the reference is a constant and not a second run: the host run is the
    # trusted implementation, and its answer for this prompt is measured, not
    # guessed. A device answer that differs is a defect in the device's graph,
    # not a different opinion.
    device_text = "".join(device_words)
    if device_text != HOST_REFERENCE_TEXT:
        raise AssertionError(
            "the device's answer differs from the host reference: "
            f"device {device_text!r} != reference {HOST_REFERENCE_TEXT!r}"
        )
    print(
        "[E2B GUEST] PASS: the device generated tokens from the model it holds, "
        f"and its answer matches the host reference {HOST_REFERENCE_TEXT!r}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
