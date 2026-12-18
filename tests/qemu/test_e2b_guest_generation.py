#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Runs the published Gemma 4 E2B checkpoint inside the guest, on the phone.

WHY this script exists: the engine's host case proves the graph over the file's
own bytes, and the acceptance suite proves the device's own registry, but
neither of them is the claim this script makes. This one drives the phone:
it boots a guest that holds the real two-gigabyte checkpoint, makes the
device trust the publication the kernel made, opens the Agent Manager, types a
prompt on the on-screen keyboard, and then reads the guest's own console to
see whether the inference service ran the model's graph and produced tokens.
The words it reports are the guest's; this script writes none of its own.

HOW IT TALKS TO THE DEVICE: through the Device Studio's own HTTP surface,
because the Studio holds the guest's serial and monitor sockets. `/api/serial`
is the console log, `/api/serial/write` is the console input line, and
`/api/screen/frame` is the live scanout the guest is drawing.

WHAT IT NEEDS, AND WHY EACH PIECE IS HERE:

- A development image. The model verbs this script uses -- `MODEL INSTALL` and
  `MODEL LOAD` -- are the kernel's debug control plane, and they are compiled
  out of a production image, so a production guest refuses them by name. The
  journey's own verbs are a different thing: the taps, the swipe and the
  package listing are the emulator's input and query surface, and they answer
  in every image.
- A data disk holding the published checkpoint. The kernel imports it at boot
  and publishes it under the name the catalogue gives it, which is what the
  install request then adopts.
- The console verbs, run before the journey: the install request is the
  person's trust decision, and the generative route refuses to read the bytes
  of a model nobody has trusted. The journey therefore starts from a device
  that has made that decision.

HOW LONG IT TAKES. The measured run (target/verify/e2b_guest/final_run.log):
the guest booted in 40 s with the published checkpoint already on its disk, and
the six tokens of the reference answer took 215 s of the guest's own clock --
41 s to the first token, with 4.96 GB read across 12,762 tensors. A fresh disk
adds the import, which copies every byte of the two-gigabyte file through the
guest's own read and write paths. The wait here is bounded in hours because
the file is read again for every token, and the script says so rather than
cutting it short.

    python tests/qemu/test_e2b_guest_generation.py

The journey itself lives in `tests/verify_e2b_guest_generation.py`, which can
also be run against a guest this script has already brought up.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import verify_e2b_guest_generation as journey  # noqa: E402

STUDIO_PORT = int(os.environ.get("GUEST_STUDIO_PORT", "4300"))
STUDIO_URL = f"http://127.0.0.1:{STUDIO_PORT}"
MODEL_ID = "gemma-4-e2b-it-qat-mobile-q2k"
MODEL_FILE = os.path.join(ROOT, "models", "gemma-4-e2b-it-qat-UD-Q2_K_XL.gguf")
DEVICE_PATH = "/data/models/gemma4-mobile-lite.gguf"
DATA_DISK = os.path.join(ROOT, "target", "verify", "e2b_guest", "e2b-data.img")
DEV_IMAGE = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
EVIDENCE_DIR = os.path.join(ROOT, "target", "verify", "e2b_guest")
# WHY the catalogue is read here and not copied into this file: the digest,
# the size and the device path the device reports have to be the ones the
# catalogue states, and a copy of them here would be a second truth that can
# drift away from the first.
REGISTRY = os.path.join(ROOT, "models", "registry.json")
# WHY the provenance banner is looked for: a guest that answers the console
# verbs is not necessarily the guest this run meant to test. The banner names
# the tree the image was built from and whether it carries the debug control
# plane, and those two facts are what make the run's PASS mean something.
PROVENANCE_MARKER = "[BUILD_PROVENANCE] git_sha="
# WHY the window is bounded: the banner is printed in the first moments of the
# boot, so the lines that follow the boot's cursor hold it without reading the
# whole console of a long session.
PROVENANCE_WINDOW = 4000

# WHY the boot wait is measured in tens of minutes: on a fresh disk the guest
# imports the checkpoint at boot, and the import copies every byte of a
# two-gigabyte file through the guest's own read and write paths before the
# launcher appears. A wait that ended earlier would report a device that was
# still importing as a device that never booted.
BOOT_TIMEOUT = float(os.environ.get("E2B_BOOT_TIMEOUT", "5400"))
# WHY the live-guest and provenance waits are their own bounds: a Studio
# answers its port before the machine behind it has said a word, and the
# build banner comes after the kernel's authenticated boot check. Both waits
# are about the guest's own pace, and both are bounded so a broken run fails
# instead of hanging.
LIVE_GUEST_TIMEOUT = float(os.environ.get("E2B_LIVE_GUEST_TIMEOUT", "600"))
PROVENANCE_TIMEOUT = float(os.environ.get("E2B_PROVENANCE_TIMEOUT", "1800"))
# WHY the verb waits are long: the install request reads the published
# artifact's identity through the kernel's own record, and the load walks the
# file's descriptor table -- which for this file is 51579 bytes of metadata
# read through the guest's own path.
VERB_TIMEOUT = float(os.environ.get("E2B_VERB_TIMEOUT", "3600"))
LAUNCHER_MARKER = "[LAUNCHER]"


def log(message):
    print(message, flush=True)


def studio_is_up():
    """Whether a Studio is already answering on the port."""
    try:
        with urllib.request.urlopen(f"{STUDIO_URL}/api/status", timeout=10) as response:
            return json.loads(response.read().decode("utf-8")).get("qemu") is True
    except Exception:
        return False


def studio_status():
    """The Studio's own answer about the guest it is holding, or None."""
    try:
        with urllib.request.urlopen(f"{STUDIO_URL}/api/status", timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def serial_payload(after=None, limit=None):
    """The console the Studio is holding, with the source it came from.

    WHY the cursor is absolute: the Studio's ring buffer drops its oldest
    lines when it grows, and a cursor kept as a position inside that buffer
    then points at a different line. An absolute cursor keeps meaning the same
    moment in the guest's life for the whole session, so a reader that fell
    behind is served the lines it missed instead of silently losing them.
    """
    query = []
    if after is not None:
        query.append(f"after={after}")
    if limit is not None:
        query.append(f"limit={limit}")
    suffix = ("?" + "&".join(query)) if query else ""
    with urllib.request.urlopen(f"{STUDIO_URL}/api/serial{suffix}", timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def console_state():
    """Where the console is, and which boot it belongs to, without the lines."""
    payload = serial_payload(after=0, limit=0)
    return int(payload.get("cursor", 0)), int(payload.get("boot_cursor", 0)), payload


def catalogue_entry():
    """The catalogue's own entry for the checkpoint this run installs."""
    with open(REGISTRY, "r", encoding="utf-8") as handle:
        catalogue = json.load(handle)
    for entry in catalogue.get("models", []):
        if entry.get("id") == MODEL_ID:
            return entry
    raise AssertionError(f"the catalogue has no entry for {MODEL_ID}")


def head_commit():
    """The commit the tree under test is at."""
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise AssertionError(f"the tree's own commit could not be read: {result.stderr.strip()}")
    return result.stdout.strip()


def parse_provenance(lines):
    """The fields of the LAST build banner in these lines, or None.

    WHY the last one: a guest that boots twice inside one window prints its
    banner twice, and the later banner is the one that describes the boot
    that is running now. Taking the first would let an earlier boot's build
    answer for a later one.
    """
    fields = None
    for line in lines:
        text = str(line)
        if PROVENANCE_MARKER not in text:
            continue
        parsed = {}
        for part in text.split():
            key, separator, value = part.partition("=")
            if separator:
                parsed[key] = value
        fields = parsed
    return fields


def guest_provenance(boot_cursor):
    """The build banner the current boot printed, parsed into its fields.

    WHY the banner is the guest's own line and not the host's guess: the
    image on the disk is a file, and a file can be older than the tree that is
    being tested. The guest prints what it was built from when it boots, and
    that line is the only thing that ties the device under test to this tree.

    WHY the search starts at the boot's own cursor: the Studio keeps every
    line the guest has ever printed, and a banner from an earlier boot would
    describe a device that is not running now. The cursor the Studio
    publishes for the boot is where that boot began.
    """
    payload = serial_payload(after=boot_cursor, limit=PROVENANCE_WINDOW)
    return parse_provenance(payload.get("lines", []))


def wait_for_live_guest(timeout):
    """Waits until the Studio is holding a guest that is running.

    WHY this waits rather than checking once: a Studio answers its port
    before the machine it launches has said anything, and a run that gave up
    on the first silence would report a device that was still booting as a
    device that is not there.
    """
    deadline = time.time() + timeout
    payload = console_state()[2]
    while time.time() < deadline:
        if payload.get("source") == "LIVE_GUEST_UART" and payload.get("session_active"):
            return payload
        time.sleep(2.0)
        payload = console_state()[2]
    raise AssertionError(
        f"the Studio on {STUDIO_URL} is answering, but its console is "
        f"{payload.get('source')!r} and session_active is "
        f"{payload.get('session_active')!r}: it is not holding a live guest, so "
        "this run would be reporting on a device that is not there"
    )


def tree_is_clean():
    """Whether the tree under test has no uncommitted changes."""
    result = subprocess.run(
        ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise AssertionError(f"the tree's own status could not be read: {result.stderr.strip()}")
    return not result.stdout.strip()


def wait_for_guest_provenance(expected_sha, boot_cursor, timeout):
    """The guest's image must be this tree, and must carry the control plane.

    WHY the dirty tree is refused: the banner names the commit the image was
    built from and whether that commit's checkout was clean. An image built
    from a dirty checkout cannot be tied to the tree in front of the operator,
    because the tree in front of the operator may hold different changes from
    the ones the image holds. A run that cannot name the source it tested has
    to say so instead of passing on a guess.
    """
    deadline = time.time() + timeout
    fields = None
    while time.time() < deadline:
        fields = guest_provenance(boot_cursor)
        if fields:
            break
        time.sleep(2.0)
    if not fields:
        raise AssertionError(
            "the guest did not print its build provenance, so this run cannot say "
            "which tree the device under test came from"
        )
    if fields.get("debug_control_plane") != "true":
        raise AssertionError(
            "the guest's image carries no debug control plane (debug_control_plane="
            f"{fields.get('debug_control_plane')!r}), so the console verbs this run needs "
            "are compiled out of it"
        )
    if fields.get("git_sha") != expected_sha:
        raise AssertionError(
            f"the guest's image was built from commit {fields.get('git_sha')} but the tree "
            f"under test is {expected_sha}; rebuild the development image before running "
            "the acceptance"
        )
    if fields.get("git_dirty") != "false":
        raise AssertionError(
            "the guest's image was built from a dirty checkout (git_dirty="
            f"{fields.get('git_dirty')!r}), so it cannot be tied to the tree under test; "
            "rebuild the development image from a clean checkout"
        )
    if not tree_is_clean():
        raise AssertionError(
            "the tree under test has uncommitted changes, so the image the guest is "
            "running cannot be tied to it; commit the changes and rebuild the "
            "development image before running the acceptance"
        )
    log(
        f"[e2b] the guest's image is commit {fields.get('git_sha')} "
        f"(git_dirty={fields.get('git_dirty')}), debug control plane on."
    )
    return fields


def ensure_image():
    """Builds the development image the run will boot.

    WHY the image is rebuilt rather than reused: the guest's build banner
    names the commit the image was built from, and the run refuses an image
    that does not match the tree under test. An image left over from an
    earlier commit would be refused at the provenance check, after the guest
    had already spent minutes importing a checkpoint into it. Building it
    first is the cheaper way to fail.

    WHY `E2B_KEEP_IMAGE` exists: a run that only wants to re-drive a guest
    that is already up can ask for the image to be left alone.
    """
    if os.environ.get("E2B_KEEP_IMAGE", "") not in ("", "0"):
        if os.path.exists(DEV_IMAGE):
            log("keeping the development image that is already there (E2B_KEEP_IMAGE)")
            return
    env = dict(os.environ)
    env["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
    log("building the development image (the console verbs are compiled out of production images)")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "interos.py"), "build", "acceptance_dev"],
        cwd=ROOT, env=env, check=True, timeout=3600,
    )


def ensure_data_disk():
    """Makes sure a data disk holding the published checkpoint exists.

    WHY an existing disk is kept rather than replaced: the guest imports the
    checkpoint at boot by copying every byte of it to an immutable backing
    name, and that copy takes a quarter of an hour on an emulated phone. A
    disk that already holds the published checkpoint boots straight into it,
    and the state it holds is exactly the state the device is supposed to be
    in -- the checkpoint published and ready to be asked about.

    WHY the disk is still checked when it is kept: a disk left over from a run
    that failed halfway holds a truncated payload, and the guest would import
    that. The check reads the disk's own bytes back and compares them with the
    checkpoint on the host.

    WHY `E2B_FRESH_DISK` exists: a run that wants the import measured from
    nothing asks for a fresh disk and pays the import.
    """
    if not os.path.exists(MODEL_FILE):
        raise SystemExit(
            f"{MODEL_FILE} is missing; the run cannot provision the checkpoint it installs"
        )
    fresh = os.environ.get("E2B_FRESH_DISK", "") not in ("", "0")
    if os.path.exists(DATA_DISK) and not fresh:
        log("checking the data disk that is already there")
        result = subprocess.run(
            [
                sys.executable, os.path.join(ROOT, "tools", "model_provisioning.py"), "verify",
                "--image", DATA_DISK,
                "--model", MODEL_FILE,
                "--vfs-path", DEVICE_PATH,
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=3600,
        )
        if result.returncode == 0:
            log("the data disk holds the checkpoint; keeping it")
            return
        log("the data disk does not hold the checkpoint; provisioning a fresh one")
    log("provisioning the data disk with the published checkpoint")
    subprocess.run(
        [
            sys.executable, os.path.join(ROOT, "tools", "model_provisioning.py"), "provision",
            "--model", MODEL_FILE,
            "--vfs-path", DEVICE_PATH,
            "--output", DATA_DISK,
            "--full-data-disk",
            "--overwrite",
        ],
        cwd=ROOT, check=True, timeout=3600,
    )


def start_studio():
    """Starts the Studio with the checkpoint's disk attached.

    WHY the disk is named rather than left to the Studio's default: the
    Studio's own master disk is a blank disk, and the checkpoint has to be on
    the device before the journey can ask the device about it.
    """
    env = dict(os.environ)
    env["DATA_DISK_PATH"] = DATA_DISK
    env["INTEROS_KERNEL_IMAGE"] = DEV_IMAGE
    log("starting the Device Studio with the checkpoint's data disk attached")
    process = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "emulator", "server.py")],
        cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        # WHY its own group: the Studio's children -- the guest and the VNC
        # bridge -- are stopped with the Studio, and a group is how that is
        # done without reaching for processes this run did not start.
        start_new_session=(os.name != "nt"),
    )

    def reader():
        for line in process.stdout:
            log(f"[studio] {line.rstrip()}")

    import threading

    threading.Thread(target=reader, daemon=True).start()
    return process


def stop_studio(process):
    """Stops the Studio this run started, and everything it started.

    WHY the whole tree and not just the Studio: the Studio launches the guest
    and the VNC bridge as its own children, and on this platform a terminate
    of the Studio alone leaves those two running. A Studio that is left
    without its guest still answers the port, and a later suite that reuses
    whatever is on the port inherits a Studio whose guest is gone -- a fault
    that looks like a security failure somewhere else entirely. The run that
    started a process is the run that ends it.

    WHY the liveness check comes first: the Studio may have exited on its own
    while the run was measuring the guest. The check narrows the window in
    which the process id could have been handed to something else; it does
    not close it, because the operating system offers no way to ask whether a
    process id still names the process this run started.
    """
    if process is None:
        return
    if process.poll() is not None:
        log("[e2b] the Studio this run started has already exited.")
        return
    if os.name == "nt":
        # `/T` is the tree: the Studio, the guest, and the bridge go together.
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True, text=True, timeout=60,
            )
        except subprocess.TimeoutExpired:
            log("[e2b] the Studio did not stop within its timeout; it is left to the "
                "operating system rather than killed by a guess.")
            return
    else:
        # WHY the group and not the process: the Studio's children are in the
        # group this run created, and the escalation has to reach the group too
        # or the guest and the bridge outlive the Studio.
        try:
            group = os.getpgid(process.pid)
        except (ProcessLookupError, PermissionError):
            group = None
        try:
            if group is not None:
                os.killpg(group, 15)
            else:
                process.terminate()
        except (ProcessLookupError, PermissionError):
            pass
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(os.getpgid(process.pid), 9)
            except (ProcessLookupError, PermissionError):
                process.kill()
        process.wait(timeout=30)


def console_lines(studio, after=0, limit=5000):
    """The console lines the guest has printed since `after`.

    WHY the read is bounded: a guest that imports a two-gigabyte checkpoint
    prints tens of thousands of lines while it does so, and one unbounded
    read would carry all of them at once. The cursor moves with the read, so
    a bounded read loses nothing.
    """
    payload = serial_payload(after=after, limit=limit)
    return (
        [str(line) for line in payload.get("lines", [])],
        int(payload.get("next_index", after)),
    )


def wait_for_launcher(studio, start_cursor):
    """Waits for the guest to present its launcher.

    WHY this waits rather than assuming: the guest imports a two-gigabyte
    checkpoint before it starts the launcher, and a request sent before the
    launcher is up is answered by nothing.

    WHY the cursor moves: the guest prints tens of thousands of lines while it
    imports the checkpoint, and re-reading the whole console every second
    would cost more than the wait it is measuring.

    WHY the wait starts at this run's own cursor and not at zero: the console
    keeps every line the guest has ever printed, so a line that says the
    launcher came up says nothing about the guest that is running now. A
    reused Studio that still holds the previous boot's lines would satisfy a
    zero-cursor wait before the device had booted at all.
    """
    deadline = time.time() + BOOT_TIMEOUT
    started = time.time()
    cursor = start_cursor
    while time.time() < deadline:
        lines, cursor = console_lines(studio, after=cursor)
        for line in lines:
            if LAUNCHER_MARKER in line or "name=launcher" in line:
                log(f"[e2b] the guest presented its launcher after {time.time() - started:.0f} s.")
                return True
        time.sleep(2.0)
    raise AssertionError(
        f"the guest never presented its launcher in {BOOT_TIMEOUT:.0f} s; the import "
        "or the boot did not finish"
    )


def run_verb(studio, verb, model_id=None):
    """Runs one model verb on the device and returns the lines it answered with.

    WHY the cursor moves and the whole log is not re-read: the console holds
    every line the guest has ever printed, and a verb that is asked twice
    would otherwise collect the first answer twice. The lines that come after
    the verb was written are this verb's answer.
    """
    command = f"MODEL {verb}" + (f" {model_id}" if model_id else "")
    log(f"[e2b] asking the device: {command}")
    body = json.dumps({"command": command}).encode("utf-8")
    request = urllib.request.Request(
        f"{STUDIO_URL}/api/serial/write", data=body, method="POST"
    )
    request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not payload.get("success"):
        raise AssertionError(f"the device refused the console write: {payload.get('error')}")

    deadline = time.time() + VERB_TIMEOUT
    expect = f"[AGENT_MGR] MODEL {verb}"
    collected = []
    while time.time() < deadline:
        for line in studio.poll():
            if expect in line:
                collected.append(line)
                if "END OF ANSWER" in line:
                    for answer in collected:
                        log(f"[e2b] guest: {answer}")
                    return collected
        time.sleep(0.5)
    raise AssertionError(
        f"the device did not finish answering {command!r} in {VERB_TIMEOUT:.0f} s"
    )


# WHY the row is parsed with a pattern as well as with tabs: the console is a
# serial line, and a row that arrives with its tabs turned into spaces still
# carries every field. A row that cannot be read is a row this run refuses,
# not a row it guesses at.
LISTING_ROW_PATTERN = re.compile(
    r"^(?P<id>\S+)\s+(?P<state>installed|absent)\s+(?P<admission>\S+)\s+"
    r"(?P<role>\S+)\s+(?P<size>\d+)\s+(?P<digest>[0-9a-f]{64})\s+(?P<path>/\S+)"
)


def parse_listing_row(lines):
    """The device's own row for the checkpoint, as the fields it printed."""
    marker = "MODEL LIST : "
    for line in lines:
        if marker in line and MODEL_ID in line:
            row = line.split(marker, 1)[1].strip()
            fields = row.split("\t")
            if len(fields) >= 7:
                return {
                    "state": fields[1].strip(),
                    "admission": fields[2].strip(),
                    "role": fields[3].strip(),
                    "size": fields[4].strip(),
                    "digest": fields[5].strip(),
                    "path": fields[6].strip(),
                }
            match = LISTING_ROW_PATTERN.match(row)
            if match:
                return {key: match.group(key) for key in
                        ("state", "admission", "role", "size", "digest", "path")}
            raise AssertionError(f"the device's listing of the checkpoint is unreadable: {row!r}")
    return None


def require_install_reply(install, entry):
    """The device's install answer has to name the artifact it installed.

    WHY the identity and not only the word "installed": a device that
    installed a different artifact, or installed this one somewhere else,
    would answer the same way and would not be the device this run prepared.
    """
    installed = [line for line in install if "Model installed:" in line]
    if not installed:
        raise AssertionError(
            f"the device did not report the install; it answered: {install[-3:]}"
        )
    if not any(f"Model installed: {entry['id']}" in line for line in installed):
        raise AssertionError(
            f"the device reported an install of a different model; it answered: {installed}"
        )
    if not any(str(entry["size_bytes"]) in line for line in installed):
        raise AssertionError(
            f"the device reported an install of a different size; it answered: {installed}"
        )
    if not any(entry["device_path"] in line for line in installed):
        raise AssertionError(
            f"the device reported an install at a different path; it answered: {installed}"
        )
    return installed


def require_load_reply(load, model_id):
    """The device's load answer has to name the model that became resident.

    WHY the "no tensor was read" sentence is checked: the load request makes
    the descriptor table resident, and a load that read the whole checkpoint
    would have been a different event with the same name.
    """
    resident = [line for line in load if "Model resident:" in line]
    if not resident:
        raise AssertionError(
            f"the device did not report that the model became resident; it answered: "
            f"{load[-3:]}"
        )
    if not any(f"Model resident: {model_id}" in line for line in resident):
        raise AssertionError(
            f"the device reported a different model as resident; it answered: {resident}"
        )
    if not any("No tensor of the model was read." in line for line in resident):
        raise AssertionError(
            f"the device's load did not say that it read no tensor; it answered: {resident}"
        )
    return resident


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    ensure_image()
    ensure_data_disk()

    expected_sha = head_commit()
    entry = catalogue_entry()
    studio = journey.Studio(STUDIO_URL)
    process = None
    reused = False
    try:
        studio.start_reading()
        reused = True
    except urllib.error.URLError:
        process = start_studio()
        deadline = time.time() + 300
        while time.time() < deadline and not studio_is_up():
            time.sleep(2.0)
        if not studio_is_up():
            raise AssertionError("the Device Studio never came up on the port")
        studio = journey.Studio(STUDIO_URL)
        studio.start_reading()

    try:
        # WHY the live-guest check comes first: a Studio that answers the port
        # without a guest behind it would otherwise let this run report on a
        # device that is not there.
        wait_for_live_guest(LIVE_GUEST_TIMEOUT)
        # WHY the boot cursor: it is where the boot that is running now began,
        # and every claim about this guest has to come from the lines of that
        # boot rather than from an earlier one.
        _, boot_cursor, _ = console_state()
        # WHY the provenance check comes next: it is what ties the guest under
        # test to this tree, and the console verbs the run needs are only
        # compiled into a development image.
        wait_for_guest_provenance(expected_sha, boot_cursor, PROVENANCE_TIMEOUT)
        if reused:
            # A reused Studio's guest booted before this run started watching,
            # so its launcher line is already in the console. The Studio's own
            # readiness flag is what says the guest presented it.
            status = studio_status() or {}
            if not status.get("launcher_ready"):
                raise AssertionError(
                    "the Studio that was already running does not report a live guest with "
                    "its launcher up, so this run would be driving a device that is not ready"
                )
            log("[e2b] reusing the Studio that was already running; its guest is live, its "
                "image is this tree, and its launcher is up.")
        else:
            wait_for_launcher(studio, boot_cursor)

        # The listing, so the run says what the device held before it decided.
        listing = run_verb(studio, "LIST")
        row = parse_listing_row(listing)
        if row is None:
            raise AssertionError(
                "the device's own catalogue does not name the checkpoint this run asked about"
            )
        # WHY the state and the identity are both checked: the catalogue names
        # every model the platform knows about, whether or not this device
        # holds it, and a device that holds a different artifact under the
        # same name is not the device this run prepared.
        if row["state"] != "installed":
            raise AssertionError(
                f"the device does not hold the checkpoint this run prepared; its own "
                f"listing says {row['state']!r}"
            )
        if row["size"] != str(entry["size_bytes"]):
            raise AssertionError(
                f"the device holds {row['size']} bytes of the checkpoint, and the "
                f"catalogue says {entry['size_bytes']}"
            )
        if row["digest"] != entry["digest"]:
            raise AssertionError(
                f"the device's copy of the checkpoint has digest {row['digest']}, and the "
                f"catalogue says {entry['digest']}"
            )
        if row["path"] != entry["device_path"]:
            raise AssertionError(
                f"the device holds the checkpoint at {row['path']}, and the catalogue says "
                f"{entry['device_path']}"
            )
        log(
            f"[e2b] the device holds {MODEL_ID}: {row['size']} bytes, sha256 {row['digest']}, "
            f"at {row['path']} (catalogue admission {row['admission']})."
        )

        # The trust decision. The install request adopts the publication the
        # kernel made, and the generative route refuses to read the bytes of a
        # model nobody has trusted -- so this verb is what makes the journey
        # possible, and it is the device's decision, not this script's.
        install = run_verb(studio, "INSTALL", MODEL_ID)
        require_install_reply(install, entry)
        load = run_verb(studio, "LOAD", MODEL_ID)
        require_load_reply(load, MODEL_ID)

        log("[e2b] the device has the checkpoint and has been asked to trust it; "
            "starting the journey")
        result = journey.main(studio=studio)
        if result != 0:
            raise AssertionError(f"the journey did not pass (exit {result})")
        log("e2b guest generation: PASS")
        return 0
    finally:
        stop_studio(process)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"e2b guest generation: FAIL ({exc})")
        raise SystemExit(1)
