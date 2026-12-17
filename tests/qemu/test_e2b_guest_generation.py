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

- A development image. The console verbs this script uses -- `MODEL INSTALL`,
  `MODEL LOAD`, and the touch injection the journey needs -- are compiled out
  of a production image, so a production guest cannot answer them at all.
- A data disk holding the published checkpoint. The kernel imports it at boot
  and publishes it under the name the catalogue gives it, which is what the
  install request then adopts.
- The console verbs, run before the journey: the install request is the
  person's trust decision, and the generative route refuses to read the bytes
  of a model nobody has trusted. The journey therefore starts from a device
  that has made that decision.

HOW LONG IT TAKES. The measured run: the guest booted in 38 s with the
published checkpoint already on its disk, and the six tokens of the reference
answer took 209 s of the guest's own clock -- 41 s to the first token, with
4.96 GB read across 12,762 tensors. A fresh disk adds the import, which
copies every byte of the two-gigabyte file through the guest's own read and
write paths. The wait here is bounded in hours because the file is read again
for every token, and the script says so rather than cutting it short.

    python tests/qemu/test_e2b_guest_generation.py

The journey itself lives in `tests/verify_e2b_guest_generation.py`, which can
also be run against a guest this script has already brought up.
"""

import json
import os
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

# WHY the boot wait is measured in tens of minutes: on a fresh disk the guest
# imports the checkpoint at boot, and the import copies every byte of a
# two-gigabyte file through the guest's own read and write paths before the
# launcher appears. A wait that ended earlier would report a device that was
# still importing as a device that never booted.
BOOT_TIMEOUT = float(os.environ.get("E2B_BOOT_TIMEOUT", "5400"))
# WHY the verb waits are long: the install request reads the published
# artifact's identity through the kernel's own record, and the load walks the
# file's descriptor table -- which for this file is sixteen megabytes of
# metadata read through the guest's own path.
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


def ensure_image():
    """Builds the development image when it is missing."""
    if os.path.exists(DEV_IMAGE):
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
    """
    if process is None:
        return
    if os.name == "nt":
        # `/T` is the tree: the Studio, the guest, and the bridge go together.
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            capture_output=True, text=True, timeout=60,
        )
    else:
        try:
            os.killpg(os.getpgid(process.pid), 15)
        except (ProcessLookupError, PermissionError):
            process.terminate()
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            process.kill()
        process.wait(timeout=30)


def console_lines(studio, after=0):
    """The console lines the guest has printed since `after`."""
    with urllib.request.urlopen(f"{STUDIO_URL}/api/serial?after={after}", timeout=30) as response:
        payload = json.loads(response.read().decode("utf-8"))
    return [str(line) for line in payload.get("lines", [])], int(payload.get("next_index", after))


def wait_for_launcher(studio):
    """Waits for the guest to present its launcher.

    WHY this waits rather than assuming: the guest imports a two-gigabyte
    checkpoint before it starts the launcher, and a request sent before the
    launcher is up is answered by nothing.

    WHY the cursor moves: the guest prints tens of thousands of lines while it
    imports the checkpoint, and re-reading the whole console every second
    would cost more than the wait it is measuring.
    """
    deadline = time.time() + BOOT_TIMEOUT
    started = time.time()
    cursor = 0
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


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    ensure_image()
    ensure_data_disk()

    studio = journey.Studio(STUDIO_URL)
    process = None
    try:
        studio.start_reading()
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
        wait_for_launcher(studio)

        # The listing, so the run says what the device held before it decided.
        listing = run_verb(studio, "LIST")
        if not any(MODEL_ID in line for line in listing):
            raise AssertionError(
                "the device's own catalogue does not name the checkpoint this run asked about"
            )
        # WHY the state is checked and not only the name: the catalogue names
        # every model the platform knows about, whether or not this device
        # holds it. A listing that names the checkpoint without saying the
        # device has it would let the run continue against a guest whose disk
        # was never the one this run prepared.
        #
        # WHY the text is joined without its spaces: the console wraps a long
        # line, and the wrap can land between the identifier and the state.
        joined = "".join("".join(line.split()) for line in listing)
        if f"{MODEL_ID}installed" not in joined:
            raise AssertionError(
                "the device does not hold the checkpoint this run prepared; its own "
                f"listing says: {joined}"
            )

        # The trust decision. The install request adopts the publication the
        # kernel made, and the generative route refuses to read the bytes of a
        # model nobody has trusted -- so this verb is what makes the journey
        # possible, and it is the device's decision, not this script's.
        run_verb(studio, "INSTALL", MODEL_ID)
        run_verb(studio, "LOAD", MODEL_ID)

        log("[e2b] the device has the checkpoint and has been asked to trust it; "
            "starting the journey")
        result = journey.main()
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
