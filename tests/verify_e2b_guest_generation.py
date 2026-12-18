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
instead of the answer. This script compares those commitments against the
commitments of the host reference, one per token: the first token's
commitment is over the first byte of the reference answer, the second's over
the first five bytes, and so on. The chain says the device produced the
reference answer in the reference's token sequence, which the final digest
alone cannot say -- a device that emitted the whole sentence in one token
would carry the same final digest. Neither side prints the words to prove it.

HOW LONG IT TAKES: a guest under emulation computes a four-billion-parameter
checkpoint on a CPU that is a hundred times slower than the phone it stands
for, and every token walks the whole file again. The wait here is measured in
hours, not seconds, and the script says so rather than cutting it short.

WHICH VERBS ARE DEVELOPMENT-ONLY. The journey itself only types on the device:
the taps, the swipe and the package listing are the emulator's input and query
surface, and they answer in every image. The model verbs -- `MODEL LIST`,
`MODEL INSTALL`, `MODEL LOAD` -- are a different thing: they are the kernel's
debug control plane, they are compiled out of a production image, and the
journey only runs against a development guest because the orchestrator that
brings the guest up asks the device to make its trust decision through them.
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
# 6 tokens, ids [236888, 2088, 659, 611, 3490, 3124]. The host's first-token
# time is not part of the check: it moved between 1.4 s and 5.4 s across host
# runs, because the host's own storage and load are what decide it. What the
# check needs is the token sequence and the commitment, not a stopwatch.
#
# WHY a constant: the engine is deterministic and greedy, so the same prompt on
# the same bytes has one right answer. A device that produces a different
# sentence is running a different graph, and a test that only checked "some
# token appeared" would pass on a wrong one.
#
# WHY the byte counts are here and not only the digest: the host reference
# produced the answer in six tokens, and the guest's own log records how many
# bytes each of those tokens carried. Those counts are what turn the final
# commitment into a chain: the first token's commitment is over one byte, the
# second's over five, and so on. A device that emitted the whole sentence in
# one token would carry the same final commitment and a different chain, and
# the chain is what says the device ran the same token sequence.
HOST_REFERENCE_TOKEN_BYTES = (1, 4, 4, 4, 6, 6)
HOST_REFERENCE_TOKENS = len(HOST_REFERENCE_TOKEN_BYTES)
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


def reference_commitments():
    """The cumulative commitments of the reference answer, one per token.

    The first commitment is over the first token's bytes, the second over the
    first two tokens' bytes, and so on; the last one is the digest of the
    whole answer. They are computed from the reference text and the recorded
    per-token byte counts, so the chain and the text cannot drift apart.
    """
    text = HOST_REFERENCE_TEXT.encode("utf-8")
    commitments = []
    offset = 0
    for count in HOST_REFERENCE_TOKEN_BYTES:
        offset += count
        commitments.append(hashlib.sha256(text[:offset]).hexdigest())
    return commitments


HOST_REFERENCE_COMMITMENTS = reference_commitments()

# The shape of the line the inference service prints for one generated token:
#   [aid] transformer: token 6 is generated: [redacted; 6 bytes;
#   answer digest sha256:<64 hex digits>]
# WHY these markers and not a regular expression over the whole line: the
# service's own prefix and suffix are stable, and a parse that keys on them
# refuses a line it does not understand instead of guessing at it.
TOKEN_MARKER = "[aid] transformer: token "
TOKEN_SUFFIX = " is generated:"
TOKEN_BYTES_MARKER = " bytes;"
TOKEN_DIGEST_MARKER = "answer digest sha256:"


def parse_token_line(line):
    """The token a service line carries, or None when it carries none.

    The returned tuple is `(number, byte_count, digest)`: the token's own
    number in the run, how many bytes of the answer it carried, and the
    commitment over the answer produced so far. All three come from the
    device's line; none of them is inferred.
    """
    if TOKEN_MARKER not in line:
        return None
    rest = line.split(TOKEN_MARKER, 1)[1]
    number_text, separator, rest = rest.partition(TOKEN_SUFFIX)
    if not separator:
        return None
    number = int(number_text.strip()) if number_text.strip().isdigit() else None
    if TOKEN_BYTES_MARKER not in rest or TOKEN_DIGEST_MARKER not in rest:
        return None
    bytes_text = rest.split(TOKEN_BYTES_MARKER, 1)[0].rsplit(";", 1)[-1].strip()
    count = int(bytes_text) if bytes_text.isdigit() else None
    digest = rest.split(TOKEN_DIGEST_MARKER, 1)[1].split("]", 1)[0].strip()
    if number is None or count is None or len(digest) != 64:
        return None
    return number, count, digest


def chain_status(tokens):
    """Where the device's token chain stands against the reference chain.

    Returns `(matched_token_number, divergence)`. The matched number is the
    token that carried the whole reference answer, and it is only returned
    when every token before it matched the reference chain exactly: the same
    number, the same byte count, and the same commitment over the answer so
    far. The divergence is a sentence saying where the device's answer left
    the reference's, and it is None while the device is still on the chain.

    WHY the chain and not only the final digest: the final commitment is a
    hash of the whole answer, so a device that emitted the whole sentence in
    one token would carry the same digest as the reference. The chain says
    which token sequence produced it.
    """
    for index, token in enumerate(tokens):
        number, count, digest = token
        if index >= len(HOST_REFERENCE_COMMITMENTS):
            break  # past the reference; the run has already been proven
        expected_bytes = HOST_REFERENCE_TOKEN_BYTES[index]
        expected_digest = HOST_REFERENCE_COMMITMENTS[index]
        if number != index + 1:
            return None, (
                "the device's answer differs from the host reference: its token "
                f"{number} arrived where the reference's run numbered it {index + 1}, "
                "so the device is not running the same token sequence"
            )
        if count != expected_bytes:
            return None, (
                "the device's answer differs from the host reference: its token "
                f"{number} carried {count} bytes where the reference's carried "
                f"{expected_bytes}, so the device is not running the same token sequence"
            )
        if digest != expected_digest:
            return None, (
                "the device's answer differs from the host reference: its token "
                f"{number} committed to {digest} where the reference committed to "
                f"{expected_digest}, so the device is not running the same token sequence"
            )
    if len(tokens) >= len(HOST_REFERENCE_COMMITMENTS):
        return len(HOST_REFERENCE_COMMITMENTS), None
    return None, None
# WHY a prefix and not an equality: the host reference ran with a context of
# eight positions, which is all that the prompt and six tokens need, and the
# device runs with the context its own budget allows -- 7280 positions, not the
# 131072 the file declares. Both are the same greedy sequence over the same
# bytes, and the device's answer therefore begins with the reference. The
# device is expected to keep generating past it; what the check below proves is
# that its first tokens are the reference's tokens.
assert hashlib.sha256(HOST_REFERENCE_TEXT.encode("utf-8")).hexdigest() == HOST_REFERENCE_DIGEST, (
    "the recorded reference text and the recorded reference digest disagree, so one "
    "of them was typed by hand and the pair proves nothing"
)
assert HOST_REFERENCE_COMMITMENTS[-1] == HOST_REFERENCE_DIGEST, (
    "the recorded per-token byte counts and the reference digest disagree, so the "
    "commitment chain does not describe the recorded answer"
)
assert sum(HOST_REFERENCE_TOKEN_BYTES) == len(HOST_REFERENCE_TEXT.encode("utf-8")), (
    "the recorded per-token byte counts do not add up to the reference answer, so the "
    "commitment chain describes a different text"
)
# WHY two markers and not one: the app says it is online when its event loop
# starts and says a frame reached the scanout when it presents one, and a guest
# that is slow to draw has said the first without the second yet. Either line is
# the app's own word that it is running, so either one opens the run.
AGENT_MANAGER_MARKERS = (
    "[AGENT_MGR] Frame presented to scanout.",
    "[AGENT_MGR (Ring 3)] Agent Manager online.",
)
# The service's own line for the moment it received the query, for the moment
# a run ended by itself, and for the moment a cancelled run gave its resources
# back. All three are the device's words, and the run's boundaries are drawn
# with them.
RECEIPT_MARKER = "[aid] received inference / embedding query over IPC"
FINISH_MARKER = "[aid] native transformer execution generated new tokens."
CANCEL_MARKER = "[aid] generation cancelled; resources reclaimed."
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
        self._started = False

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
        """Positions the reader at the console's end, so the run reads only
        what the guest prints from now on.

        WHY the cursor alone and not the whole console: the console of a long
        session holds tens of thousands of lines, and the journey's claim is
        about what the guest does while the journey is running. A line from
        before the run started cannot be evidence for it.

        WHY this is idempotent: the orchestrator reads the console to prove
        what the guest holds, and then hands this same Studio to the journey.
        A second read would re-fetch every line the guest has ever printed and
        leave the failure tails full of the same line twice, so the second
        call is a no-op.
        """
        if self._started:
            return
        payload = json.loads(self._get("/api/serial?after=0&limit=0").decode("utf-8"))
        self.cursor = int(payload.get("cursor", 0))
        self._started = True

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


def wait_for(studio, markers, timeout, poll_interval=0.5, on_line=None):
    """Waits for the guest to print one of the markers, and returns that line.

    WHY every line in the batch is handed to `on_line` and not only the one
    that matched: a poll returns everything the guest printed since the last
    one, and a wait that returned on the first match would throw the rest of
    that batch away. The token lines of a generation and the device's receipt
    of the query can arrive in the same batch, and a line thrown away here is
    a line the run never sees.
    """
    if isinstance(markers, str):
        markers = [markers]
    deadline = time.time() + timeout
    while time.time() < deadline:
        matched = None
        for line in studio.poll():
            if on_line is not None:
                on_line(line)
            # WHY the echo: a token takes minutes on an emulated phone, and a
            # wait that prints nothing until it ends says nothing about how
            # far the device has come. The words are the guest's own.
            if "[aid] transformer: token" in line:
                print(f"[E2B GUEST] guest: {line}")
            if matched is None:
                for marker in markers:
                    if marker in line:
                        matched = line
                        break
        if matched is not None:
            return matched
        time.sleep(poll_interval)
    return None


def stage(studio, markers, timeout, what, on_line=None):
    """Waits for one line the guest prints, and says which one it was."""
    line = wait_for(studio, markers, timeout, on_line=on_line)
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
    # WHY the name and not the path: the path carries the operator's own
    # directory layout, and a log that is shared outside the machine should not
    # carry it.
    print(f"[E2B GUEST] captured {name}")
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

    WHY this swipes instead of believing the console's history: the console
    keeps every line the guest has ever printed, so a line that says the device
    was unlocked once says nothing about the state it is in now. The swipe is
    the gesture a person makes, and the launcher says what it did.

    WHY the unlock and the drawer are waited for together: the launcher
    answers a swipe on an unlocked device by opening the drawer, and a wait
    that looked for the unlock alone would consume that answer and throw it
    away -- the next wait would then be looking for a line that had already
    arrived. One wait for both answers keeps the device's own word.
    """
    print("[E2B GUEST] unlocking the device...")
    time.sleep(1.0)
    studio.write("SWIPE 360 1350 360 300 5")
    outcome = wait_for(
        studio,
        ["Device unlocked", "App Drawer opened", "App drawer surface rendered"],
        25.0,
    )
    if outcome is not None and "Device unlocked" in outcome:
        print(f"[E2B GUEST] guest: {outcome}")
        capture(studio, "01_home.png")
        return
    if outcome is not None:
        print(f"[E2B GUEST] guest: {outcome}")
        print("[E2B GUEST] the swipe opened the drawer, so the device was already unlocked; "
              "closing it again")
        studio.write("TAP 48 80")   # the app bar's back control
        deadline = time.time() + 20.0
        while time.time() < deadline:
            # WHY the launcher and not merely "something is in front": every
            # coordinate after this one is aimed at what is in front, and the
            # journey's next tap is the launcher's apps tile.
            if LAUNCHER_PACKAGE in foreground_package(studio):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(
                "the drawer did not close back to the launcher, so the journey's next "
                "tap would not be aimed at the home surface"
            )
        capture(studio, "01_home.png")
        return
    # WHY the second swipe: the first one can land while the launcher is still
    # drawing its lock screen, and a gesture into a half-drawn screen is a
    # gesture into nothing.
    time.sleep(1.0)
    studio.write("SWIPE 360 1350 360 300 5")
    stage(studio, "Device unlocked", 25.0, "unlocking the device")
    capture(studio, "01_home.png")


def main(studio=None):
    """Runs the journey against a Studio, and returns 0 when it passes.

    WHY the Studio can be handed in: the decision this journey makes -- whether
    the device's answer is the reference's answer -- has to be testable without
    a guest, so the contract tests drive this same function with a Studio that
    answers from a script. The journey does not know the difference.
    """
    if studio is None:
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
        # WHY this is a note and not a failure: the Agent Manager opens on its
        # own chat surface, so a device that was already there says nothing at
        # all. The composer focus below is the gate that follows, and it fails
        # closed when the surface is not the one this journey needs.
        print("[E2B GUEST] NOTE: the app did not report a tab switch, so it was already "
              "on its chat surface; the composer focus below is the gate.")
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
    if before is None or after is None:
        # WHY this is a note and not a pass: the pixel guard could not run,
        # because the frame or the image library was missing, and a guard that
        # did not run is not a guard that passed. What proves the prompt
        # reached the device is the answer commitment below.
        print("[E2B GUEST] NOTE: the composer pixel guard could not run (no frame, or no "
              "image library), so the prompt's arrival rests on the answer commitment.")
    elif before == after:
        raise AssertionError(
            "the composer is unchanged after typing, so the prompt never reached the "
            "device; the screenshot is the evidence"
        )

    # WHY the device's tokens are collected: a token is not a correct token.
    # The engine is deterministic and greedy, so the same prompt on the same
    # bytes must produce the same text the host reference produced, and a
    # device that decodes a different sentence is running a different graph.
    # The device prints a commitment to the answer it has produced so far
    # rather than the answer, and the chain of those commitments -- one per
    # token -- is what says the device's answer is the reference's answer.
    device_tokens = []
    receipt_seen = False
    finished = False

    def observe(line):
        """Reads the service's lines, and keeps the state they describe.

        WHY one reader for every line: the service prints its receipt of the
        query, its tokens, a refusal or the end of the run, and the console
        can deliver several of those in one batch. A reader that only ran
        during the wait for the answer would miss the lines that arrived
        with the receipt, and a run that missed the end of its own generation
        would go on to cancel a run that had already finished.
        """
        nonlocal receipt_seen, finished
        if FINISH_MARKER in line:
            finished = True
        for refusal in (
            "Generation refused",
            "Generation unavailable",
            "Inference service busy",
            "generative route could not",
        ):
            if refusal in line:
                raise AssertionError(f"the device refused the prompt: {line}")
        if RECEIPT_MARKER in line:
            receipt_seen = True
            return
        # WHY the tokens before the receipt are ignored: a reused guest may
        # still be finishing an earlier generation, and its token lines would
        # land here before this run's query was received. The boundary is the
        # device's own receipt of the query, not the clock.
        if not receipt_seen:
            return
        parsed = parse_token_line(line)
        if parsed is not None:
            device_tokens.append(parsed)

    # 5. Send it, and watch the guest's own console for the run.
    print("[E2B GUEST] sending the prompt...")
    time.sleep(1.0)
    studio.write("TAP 645 1388")   # Enter
    # WHY the reader is attached here too: the guest can print the service's
    # receipt and the first token in the same batch, and a line the journey
    # never saw is a line it cannot check.
    stage(studio, RECEIPT_MARKER, 120.0, "sending the prompt", on_line=observe)
    started = time.time()

    # WHY the wait ends on the commitment chain and not on the end of the run:
    # the device runs with the context its budget allows, so it would keep
    # generating for hours after it has produced the reference answer. The
    # claim this run makes is about the answer the device produced, and the
    # chain settles it the moment the answer is the reference's.
    deadline = time.time() + GENERATION_TIMEOUT
    matched = None
    while time.time() < deadline and matched is None:
        for line in studio.poll():
            if "[aid] transformer: token" in line:
                print(f"[E2B GUEST] guest: {line}")
            observe(line)
        matched, divergence = chain_status(device_tokens)
        if divergence is not None:
            raise AssertionError(divergence)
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
    if not device_tokens:
        raise AssertionError(
            "the device reported no answer digest, so nothing says what it generated"
        )
    if matched is None:
        raise AssertionError(
            "the device's answer differs from the host reference: its commitment chain "
            f"never reached the reference digest {HOST_REFERENCE_DIGEST}; the device "
            f"reported {device_tokens[:8]}"
        )
    # WHY the token count is checked and not only the commitment: the
    # commitment is a hash of the answer so far, and a device that emitted the
    # whole sentence in one token would commit to the same hash. The host
    # reference produced the sentence in six tokens, so a match in any other
    # number of tokens is a different token sequence wearing the same answer.
    if matched != HOST_REFERENCE_TOKENS:
        raise AssertionError(
            f"the device committed to the reference answer after {matched} token(s), but "
            f"the host reference produced it in {HOST_REFERENCE_TOKENS}; the device is "
            "not running the same token sequence"
        )
    # WHY the run is cancelled and not left going: the device's context is the
    # one its budget allows, so a run that is left alone keeps the phone's
    # inference service busy for hours over an answer that has already been
    # proven. The cancel is the platform's own, and the device has to say that
    # the run ended -- either because it was cancelled, or because it ended on
    # its own. A tap that nothing answers is neither.
    if not finished:
        print("[E2B GUEST] the answer is proven; cancelling the rest of the run...")
        time.sleep(1.0)
        studio.write("TAP 645 1388")   # Enter cancels an active generation
        outcome = wait_for(studio, [CANCEL_MARKER, FINISH_MARKER], 300.0)
        if outcome is None:
            raise AssertionError(
                "the device did not report that the generation ended -- neither that it "
                "was cancelled nor that it finished -- so the run's cleanup could not "
                "be confirmed"
            )
        print(f"[E2B GUEST] guest: {outcome}")
    print(
        "[E2B GUEST] PASS: the device generated tokens from the model it holds, and "
        f"its answer commits to the host reference answer (sha256 {HOST_REFERENCE_DIGEST}) "
        f"after {matched} token(s)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
