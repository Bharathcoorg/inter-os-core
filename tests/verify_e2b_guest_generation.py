#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Asks the running guest to generate from the model it holds.

WHY this script exists: the engine's host case proves the graph over the file's
own bytes, and the acceptance suite proves the device's own registry, but
neither of them is the claim this script makes. This one drives the phone:
it unlocks the guest, opens the Agent Manager, types the prompt "Hi" on the
on-screen keyboard and presses send, and then reads the guest's own console to
see whether the inference service ran the model's graph and produced tokens.
The words it reports are the guest's; this script writes none of its own.

HOW IT TALKS TO THE DEVICE: through the Device Studio's own HTTP surface,
because the Studio holds the guest's serial and monitor sockets. `/api/serial`
is the console log, `/api/serial/write` is the console input line, and
`/api/screen/frame` is the live scanout the guest is drawing.

WHERE IT STARTS: the launcher. The console's model verbs put an application in
front, and the device is still locked underneath it, so the journey leaves the
application, unlocks the device the way a person does, and opens the Agent
Manager from the drawer's own tile. Every step waits for the guest's own word
that it happened.

HOW IT CHECKS THE ANSWER. The device redacts the words a model produced -- the
console is a development channel, and an answer is the person's own text -- so
the device prints a SHA-256 commitment to the answer it has produced so far
instead of the answer. This script compares that commitment against the
commitment of the host reference. A different sentence is a different
commitment, so the check says the device ran the reference graph, and neither
side prints the words to prove it.

HOW LONG IT TAKES: a guest under emulation computes a four-billion-parameter
checkpoint on a CPU that is a hundred times slower than the phone it stands
for, and every token walks the whole file again. The wait here is measured in
hours, not seconds, and the script says so rather than cutting it short.
"""

import json
import hashlib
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
# 6 tokens, ids [236888, 2088, 659, 611, 3490, 3124], first token 2.30 s.
#
# WHY a constant: the engine is deterministic and greedy, so the same prompt on
# the same bytes has one right answer. A device that produces a different
# sentence is running a different graph, and a test that only checked "some
# token appeared" would pass on a wrong one.
HOST_REFERENCE_TEXT = "! How are you doing today"
# WHY the digest and not the text: the device redacts the words a model
# produced, because the console is a development channel and an answer is the
# person's own text. What the device does print is a commitment to the answer
# it has produced so far -- a SHA-256 over exactly those bytes -- and a
# commitment is what proves the device produced the reference answer without
# either side printing it. The digest below is the digest of
# `HOST_REFERENCE_TEXT`, so the two cannot drift apart: the check below
# recomputes it and refuses to run if they do.
HOST_REFERENCE_DIGEST = "2d6f02316a1d3f0bdd53f80ab50a13164b313a27d969d29c33b29bc18b16f5f9"
# WHY a prefix and not an equality: the host reference ran with a context of
# eight positions, which is all that the prompt and six tokens need, and the
# device runs with the context the file declares. Both are the same greedy
# sequence over the same bytes, and the device's answer therefore begins with
# the reference. The device is expected to keep generating past it; what the
# check below proves is that its first tokens are the reference's tokens.
assert hashlib.sha256(HOST_REFERENCE_TEXT.encode("utf-8")).hexdigest() == HOST_REFERENCE_DIGEST, (
    "the recorded reference text and the recorded reference digest disagree, so one "
    "of them was typed by hand and the pair proves nothing"
)
# WHY two markers and not one: the app says it is online when its event loop
# starts and says a frame reached the scanout when it presents one, and a guest
# that is slow to draw has said the first without the second yet. Either line is
# the app's own word that it is running, so either one opens the run.
AGENT_MANAGER_MARKERS = (
    "[AGENT_MGR] Frame presented to scanout.",
    "[AGENT_MGR (Ring 3)] Agent Manager online.",
)
# The package the Agent Manager is registered under, and the package the
# launcher is. The kernel's own package listing names both, and it names the
# one that owns the surface on the screen as the active one.
AGENT_MANAGER_PACKAGE = "org.interos.agentmanager"
LAUNCHER_PACKAGE = "org.interos.launcher"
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


def foreground_package(studio):
    """Asks the kernel which package owns the surface on the screen.

    WHY the kernel is asked and not the screen guessed: an application that is
    running is not an application that is in front, and every tap this journey
    makes is aimed at whatever is in front. The kernel's package listing names
    the foreground owner, and it is the kernel's own answer.
    """
    studio.write("STUDIO_PKG_LIST")
    deadline = time.time() + 30.0
    active = []
    while time.time() < deadline:
        for line in studio.poll():
            if "[STUDIO_PKG] END" in line:
                return active
            if "[STUDIO_PKG]" in line and "state=active" in line:
                fields = {}
                for part in line.split():
                    if "=" in part and not part.startswith("["):
                        key, _, value = part.partition("=")
                        fields[key] = value
                package = fields.get("id")
                if package:
                    active.append(package)
        time.sleep(0.25)
    raise AssertionError("the kernel did not answer the package listing")


def leave_foreground_app(studio):
    """Sends the foreground application back to the launcher.

    WHY this is here and not a swipe: the console's model verbs put an
    application in front, and the device is still locked underneath it. A
    locked device has no person to answer a prompt, and the inference service
    refuses a request whose session is locked -- so the journey puts the
    launcher back in front before it unlocks the device.

    WHY the kernel is asked whether the launcher came back: the application
    that the console's verbs put in front was started by the kernel's
    development bridge, not by the launcher, so the launcher never reaps it
    and never says so. The kernel's own package listing is the answer that
    does not depend on who started what.
    """
    print("[E2B GUEST] leaving the foreground application so the launcher can be reached...")
    time.sleep(1.0)
    studio.write("TAP 48 80")   # the app bar's back control
    deadline = time.time() + 30.0
    while time.time() < deadline:
        active = foreground_package(studio)
        # WHY the launcher and not merely "the application is gone": a
        # foreground with nothing in it is not a foreground a person can tap,
        # and every coordinate after this one is aimed at what is in front.
        if LAUNCHER_PACKAGE in active:
            print(f"[E2B GUEST] the launcher is in front; the foreground is {active}.")
            capture(studio, "00_launcher.png")
            return
        time.sleep(1.0)
    # WHY the home indicator is the second try: an application whose back
    # control is not where this journey thinks it is still leaves through the
    # indicator at the bottom of its own screen.
    print("[E2B GUEST] the back control did not leave the application; trying the home indicator...")
    time.sleep(1.0)
    studio.write("TAP 360 1420")   # the home indicator
    deadline = time.time() + 30.0
    while time.time() < deadline:
        active = foreground_package(studio)
        if LAUNCHER_PACKAGE in active:
            print(f"[E2B GUEST] the launcher is in front; the foreground is {active}.")
            capture(studio, "00_launcher.png")
            return
        time.sleep(1.0)
    raise AssertionError(
        f"the foreground application would not leave; the foreground is still {active}"
    )


def unlock_device(studio):
    """Swipes the lock screen away, if the device is still locked.

    WHY the launcher's own word is the gate: the launcher says "Device
    unlocked" when a person has swiped, and a journey that swiped at a device
    that was already unlocked would be opening the app drawer instead.
    """
    if studio.history_has("Device unlocked"):
        print("[E2B GUEST] the device is already unlocked.")
        return
    print("[E2B GUEST] unlocking the device...")
    time.sleep(1.0)
    studio.write("SWIPE 360 1350 360 300 5")
    if wait_for(studio, "Device unlocked", 25.0) is None:
        time.sleep(1.0)
        studio.write("SWIPE 360 1350 360 300 5")
        stage(studio, "Device unlocked", 25.0, "unlocking the device")
    capture(studio, "01_home.png")


def main():
    studio = Studio(STUDIO_URL)
    try:
        studio.start_reading()
    except urllib.error.URLError as error:
        print(f"[E2B GUEST] the Device Studio is not answering on {STUDIO_URL} ({error}).")
        return 2
    print(f"[E2B GUEST] reading the guest's console through the Studio on {STUDIO_URL}.")

    # 1. The launcher, because the journey starts at the device's front door:
    #    an application that is running behind the lock screen is not one a
    #    person can type into, and the generative route refuses a prompt from
    #    a session the lock screen still holds.
    foreground = foreground_package(studio)
    print(f"[E2B GUEST] the package in front is {foreground}.")
    if AGENT_MANAGER_PACKAGE in foreground:
        leave_foreground_app(studio)

    # 2. The unlock, because the generative route answers a person, and a
    #    person is behind the lock screen.
    unlock_device(studio)

    # 3. The Agent Manager, which is the surface a person asks the model on.
    print("[E2B GUEST] opening the Agent Manager...")
    time.sleep(1.0)
    studio.write("TAP 590 1110")   # the apps tile on the home surface
    if wait_for(studio, ["App Drawer opened", "App drawer surface rendered"], 20.0) is None:
        studio.write("TAP 590 1110")
        stage(studio, ["App Drawer opened", "App drawer surface rendered"], 20.0,
              "opening the drawer")
    time.sleep(1.0)
    studio.write("TAP 146 988")   # the Agent Manager's tile in the drawer
    stage(studio, AGENT_MANAGER_MARKERS, 30.0, "opening the Agent Manager")
    capture(studio, "02_agent_manager.png")

    # 4. The chat surface, the composer, and the prompt on the keyboard.
    print("[E2B GUEST] switching to the chat surface...")
    time.sleep(1.0)
    studio.write("TAP 645 142")   # the Chat segment of the tab row
    if wait_for(studio, "[AGENT_MGR] Tab switched to Chat.", 20.0) is None:
        print("[E2B GUEST] the chat surface was already open; the composer is the gate.")
    time.sleep(1.0)
    # WHY the keyboard's own position is tried first: the composer sits above
    # the keyboard when the keyboard is up and above the action bar when it is
    # down. A tap at the wrong one either types a letter into the prompt or
    # lands on the chat body, and the app's own line says which one answered.
    print("[E2B GUEST] focusing the composer...")
    studio.write("TAP 300 970")
    if wait_for(studio, "[AGENT_MGR] Composer field focused.", 8.0) is None:
        studio.write("TAP 300 1246")
        stage(studio, "[AGENT_MGR] Composer field focused.", 20.0, "focusing the composer")
    # WHY the pause: the keyboard is drawn on the frame after the composer is
    # focused, and a key tapped before it is drawn lands on the chat body
    # instead of on the key. The guest draws at its own pace, so the wait is
    # the drawing's, not a guess.
    time.sleep(3.0)
    capture(studio, "03_composer.png")
    before = studio.composer_region()
    # WHY the prompt is typed in full: the host reference was measured with the
    # prompt "Hi", and the engine's answer for "Hi" is not the engine's answer
    # for "hi". The keyboard's shift key is a key like any other, and the
    # keyboard does not release shift by itself, so the journey taps it around
    # the letter that needs it.
    print("[E2B GUEST] typing 'Hi' on the on-screen keyboard...")
    time.sleep(1.0)
    studio.write("TAP 55 1305")    # shift on
    time.sleep(1.5)
    studio.write("TAP 430 1224")   # 'H'
    time.sleep(2.0)
    studio.write("TAP 55 1305")    # shift off
    time.sleep(1.5)
    studio.write("TAP 535 1142")   # 'i'
    time.sleep(2.5)
    capture(studio, "04_prompt_typed.png")
    after = studio.composer_region()
    if before is not None and after is not None and before == after:
        raise AssertionError(
            "the composer is unchanged after typing, so the prompt never reached the "
            "device; the screenshot is the evidence"
        )

    # 5. Send it, and watch the guest's own console for the run.
    print("[E2B GUEST] sending the prompt...")
    time.sleep(1.0)
    studio.write("TAP 645 1388")   # Enter
    stage(studio, "[aid] received inference / embedding query over IPC", 120.0,
          "sending the prompt")
    started = time.time()
    # WHY the device's commitments are collected: a token is not a correct
    # token. The engine is deterministic and greedy, so the same prompt on the
    # same bytes must produce the same text the host reference produced, and a
    # device that decodes a different sentence is running a different graph.
    # The device prints a digest of the answer so far rather than the answer,
    # so a digest that equals the reference digest is what says the device's
    # answer is the reference's answer.
    device_digests = []

    def collect(line):
        marker = "answer digest sha256:"
        if marker in line:
            device_digests.append(line.split(marker, 1)[1].split("]")[0].strip())

    # WHY the wait ends on the commitment and not on the end of the run: the
    # device runs with the context the file declares, so it would keep
    # generating for hours after it has produced the reference answer. The
    # claim this run makes is about the answer the device produced, and the
    # commitment settles it the moment the answer is the reference's.
    deadline = time.time() + GENERATION_TIMEOUT
    matched = None
    finished = False
    while time.time() < deadline and matched is None:
        for line in studio.poll():
            if "[aid] transformer: token" in line:
                print(f"[E2B GUEST] guest: {line}")
                collect(line)
                if HOST_REFERENCE_DIGEST in device_digests:
                    matched = device_digests.index(HOST_REFERENCE_DIGEST) + 1
            if "[aid] native transformer execution generated new tokens." in line:
                finished = True
            # WHY a refusal ends the wait at once: a run that the device has
            # refused will never produce a token, and a wait that only ended
            # on the timeout would spend three hours proving a refusal.
            for refusal in (
                "Generation refused",
                "Generation unavailable",
                "Inference service busy",
                "generative route could not",
            ):
                if refusal in line:
                    raise AssertionError(f"the device refused the prompt: {line}")
        if matched is not None:
            break
        if finished:
            break
        time.sleep(0.5)
    elapsed = time.time() - started
    capture(studio, "05_after_generation.png")
    if matched is None and not finished:
        tail = "\n".join(studio.seen[-40:])
        raise AssertionError(
            f"the guest's inference service did not report the reference answer in "
            f"{elapsed:.0f} s, and its run had not ended either. Last lines:\n{tail}"
        )
    print(f"[E2B GUEST] the guest reported its answer after {elapsed:.0f} s.")
    for line in studio.seen:
        if "[aid]" in line and ("token" in line or "transformer" in line or "context" in line):
            print(f"[E2B GUEST] guest: {line}")
    # WHY the reference is a constant and not a second run: the host run is the
    # trusted implementation, and its answer for this prompt is measured, not
    # guessed. A device answer that differs is a defect in the device's graph,
    # not a different opinion.
    if not device_digests:
        raise AssertionError(
            "the device reported no answer digest, so nothing says what it generated"
        )
    if matched is None:
        raise AssertionError(
            "the device's answer differs from the host reference: no commitment the "
            f"device reported equals the reference digest {HOST_REFERENCE_DIGEST}; the "
            f"device reported {device_digests[:8]}"
        )
    # WHY the run is cancelled and not left going: the device's context is the
    # one the file declares, so a run that is left alone keeps the phone's
    # inference service busy for hours over an answer that has already been
    # proven. The cancel is the platform's own, and the device reports it.
    if not finished:
        print("[E2B GUEST] the answer is proven; cancelling the rest of the run...")
        time.sleep(1.0)
        studio.write("TAP 645 1388")   # Enter cancels an active generation
        wait_for(studio, "[aid] generation cancelled; resources reclaimed.", 300.0)
    print(
        "[E2B GUEST] PASS: the device generated tokens from the model it holds, and "
        f"its answer commits to the host reference answer (sha256 {HOST_REFERENCE_DIGEST}) "
        f"after {matched} token(s)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
