#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Native Local Embedding Acceptance in QEMU.

Drives the device's own embedding path end to end and measures it on the guest:

1. Provisions the chosen model onto a data disk at a path the platform's
   embedding probe reads, and checks the manifest's own digest and byte count
   against the file the suite was pointed at.
2. Boots QEMU with that disk and waits for the guest to place the file, for the
   inference service to come up, and for the launcher to present.
3. Unlocks the device and launches Agent Manager from the App Drawer.
4. Selects the provider whose weights are a file on the device and asks the
   inference service to install it. That request is the person's trust
   decision: the service serves a model only after it, and its own line names
   the bytes the decision was made about.
5. Types a prompt in the Chat surface's composer.
6. Presses the Search surface's EMBED TEXT plate, which asks the service for an
   embedding of the text the composer holds.
7. Waits for the service's own file-backed embedding line and reads the numbers
   out of it: the bytes the run read, the positions it ran, the blocks it
   walked, the width it produced, the pooling head it applied, and the
   normalisation it finished with.
8. Asks the host its own run of the same file over the same ids, and checks
   that the device's first components are the host's.
9. Checks the device stayed alive across the run: the Agent Manager's own tick
   count has to have grown while the service computed.

WHAT THE EVIDENCE IS: the service's line is the device's own report of a run
that read the published file's bytes on the guest. It is an emulated device,
not hardware, and the timings below are the guest's. The journey asks for the
host's hardware accelerator (WHPX) and falls back to TCG where the host has
none, because under TCG every floating-point operation in the guest is
emulated in software and a latency measured there is the emulator's arithmetic
rather than the platform's. The report names the accelerator it ran under.

WHY THE MODEL IS AN ENVIRONMENT VARIABLE: the platform's embedding probe reads
a fixed set of paths, and one of them names EmbeddingGemma 2. A file placed
there would be announced as that artifact whatever it is, so this suite puts
the file it was given in the platform's generic model slot and lets the guest
read the architecture out of the file's own metadata.

Run it with:
    INTEROS_ACCEPTANCE_MODEL=models/embeddinggemma-300M-Q8_0.gguf \\
        python tests/test_qemu_embedding_acceptance.py
"""

import os
import re
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_interactive_lifecycle import (
    find_qemu,
    get_free_port,
    send_monitor_cmd,
    wait_for_screendump,
    SerialReader,
    qemu_x86_audio_args,
)
from tests.test_qemu_inference_acceptance import (
    agent_manager_ticks,
    latest_provider_selection,
    on_device_provider_name,
)
from tools.model_provisioning import sha256_file, verify_image


WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where the guest will find the file, and which host file the suite puts there.
#
# WHY the generic slot: the platform's embedding candidates are fixed paths, and
# /data/models/embeddinggemma-2.gguf names the published EmbeddingGemma 2
# artifact. A file placed there would be announced as that artifact whatever its
# own metadata says, so this suite writes to /data/models/model.gguf and lets
# the guest read the architecture out of the bytes.
MODEL_VFS_PATH = os.environ.get(
    "INTEROS_ACCEPTANCE_VFS_PATH", "/data/models/model.gguf"
)
MODEL_HOST_FILE = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL",
    os.path.join(WORKSPACE, "models", "embeddinggemma-300M-Q8_0.gguf"),
)
MODEL_DISK = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL_DISK",
    os.path.join(WORKSPACE, "target", "verify", "provisioned_embedding_disk.img"),
)
# The guest's memory. The embedding run holds the model's cache beside the
# scratch, so a guest with less RAM than the model's shape refuses it for its
# bytes -- which is the device's honest answer, not a suite failure.
GUEST_MEMORY = os.environ.get("INTEROS_ACCEPTANCE_MEMORY", "4096M")
# How long the guest may take to answer. The published file walks twenty-four
# blocks of real weights, which under emulation is minutes, not seconds.
EMBED_TIMEOUT = float(os.environ.get("INTEROS_ACCEPTANCE_TIMEOUT", "1800"))
# The text the composer holds. Two letters is two positions: enough to prove the
# path runs the file's own weights and keeps the guest's time bounded.
EMBED_TEXT = os.environ.get("INTEROS_ACCEPTANCE_TEXT", "hi")

# The soft keyboard's own reference geometry: six rows of keys, each 60 wide
# with a 72-tall pill, laid out in the dock at y=1010. The letters the prompt
# needs are addressed here rather than by a screen guess, because the keyboard
# is a fixed reference layout and the screen it is drawn on is 720 wide.
KEY_ROWS = {
    "1": (15, 14), "2": (85, 14), "3": (155, 14), "4": (225, 14), "5": (295, 14),
    "6": (365, 14), "7": (435, 14), "8": (505, 14), "9": (575, 14), "0": (645, 14),
    "q": (15, 96), "w": (85, 96), "e": (155, 96), "r": (225, 96), "t": (295, 96),
    "y": (365, 96), "u": (435, 96), "i": (505, 96), "o": (575, 96), "p": (645, 96),
    "a": (50, 178), "s": (120, 178), "d": (190, 178), "f": (260, 178),
    "g": (330, 178), "h": (400, 178), "j": (470, 178), "k": (540, 178),
    "l": (610, 178),
    "z": (105, 260), "x": (175, 260), "c": (245, 260), "v": (315, 260),
    "b": (385, 260), "n": (455, 260), "m": (525, 260),
    " ": (175, 342),
}
KEY_DOCK_TOP = 1010

# The surfaces and the plates the journey touches. The Agent Manager lays six
# surfaces across the tab row: 107 wide each, 5 apart, starting 24 from the
# left, so the fourth (Search) and the fifth (Test) sit where they are here.
TAB_SEARCH = (413, 142)
# The composer when the keyboard is idle, the models surface's floating action
# button (the install request), and the Search surface's second live plate.
COMPOSER_IDLE = (300, 1246)
FAB_INSTALL = (652, 1240)
EMBED_PLATE = (530, 1326)

# WHY the phases are optional in the pattern: the device quotes what it measured
# (metadata, weights, compute, peak bytes) between the width and the head, and a
# device whose clock could not be read leaves those out. The numbers the journey
# checks are the ones that are always there.
#
# WHY the prompt and the components are captured: the vector is the answer to a
# question, and the question is the ids that were stepped. The device prints
# both, so the same run can be repeated on the host and the two answers
# compared.
FILE_BACKED_RE = re.compile(
    r"\[file-backed embedding: (\d+) bytes, (\d+) positions x (\d+) blocks over "
    r"(\d+) wide, (?:.*?, )?prompt (\d+(?: \d+)*), components "
    r"((?:0x[0-9a-f]{8} ){3}0x[0-9a-f]{8}), digest 0x[0-9a-f]{16} over (\d+) components, "
    r"(pooling head|output projection) applied, L2-normalised\]"
)
# The host's own answer, in the same shape the device prints.
HOST_EMBEDDING_RE = re.compile(
    r"HOST EMBEDDING: prompt (\d+(?: \d+)*), components "
    r"((?:0x[0-9a-f]{8} ){3}0x[0-9a-f]{8})"
)
# The host's own digest over the whole vector, in the shape the device prints.
#
# WHY this is compared and not just the four components: the notice carries one
# number that stands for every component of the answer, and a reader that can
# check that number against the host's own run of the same file over the same
# ids has checked the whole vector rather than its first four numbers.
HOST_DIGEST_RE = re.compile(
    r"HOST EMBEDDING DIGEST: prompt (\d+(?: \d+)*), width (\d+), digest 0x([0-9a-f]{16})"
)
# The device's own digest, as it appears in its notice.
DEVICE_DIGEST_RE = re.compile(r"digest 0x([0-9a-f]{16})")


def key_tap(letter: str):
    """The screen point of one key of the soft keyboard.

    WHY the arithmetic: the keyboard is a reference layout 720 wide and 430
    tall drawn into the dock at y=1010, so a key's reference position and its
    screen position differ by exactly that dock's top.
    """
    x, y = KEY_ROWS[letter]
    return (x + 30, KEY_DOCK_TOP + y + 36)


def ensure_provisioned_model_disk(workspace: str, model_disk: str, model: str) -> None:
    """Builds the provisioned data disk when the tree does not carry one.

    WHY the suite provisions its own disk: the guest reads the model's bytes
    from a data disk that a host tool wrote, and a suite that merely asserts
    somebody else produced that disk cannot say where it came from. The disk is
    written by the same tool the guest's manifest format is specified against,
    with the full data-disk geometry, so the suite and the guest are talking
    about the same bytes.
    """
    if os.path.exists(model_disk):
        return
    print(f"[ACCEPTANCE TEST] Provisioning the model disk at {model_disk}...")
    subprocess.run(
        [
            "python",
            os.path.join(workspace, "tools", "model_provisioning.py"),
            "provision",
            "--model", model,
            "--vfs-path", MODEL_VFS_PATH,
            "--output", model_disk,
            "--full-data-disk",
            "--overwrite",
        ],
        check=True,
        cwd=workspace,
    )
def last_matching(reader: SerialReader, needle: str):
    """The last captured line holding `needle`, or None."""

    found = None
    for line in reader.captured_logs:
        if needle in line:
            found = line
    return found


def task_ticks(reader: SerialReader, name: str):
    """The kernel's own tick count for a task, from the newest process table.

    WHY the kernel's table: the registry says whether a service is published
    as running, and the table says whether the platform actually gave it the
    CPU. A service that was answering a request and whose tick count did not
    move was not running, whatever the registry said -- so the two are worth
    reading together.

    WHY the largest count is taken: the table is printed once per core and the
    per-core views are taken at slightly different moments, so the newest view
    is the one with the most ticks.
    """

    best = None
    for line in reader.captured_logs:
        if f"name={name}" not in line:
            continue
        match = re.search(r"ticks=(\d+)", line)
        if not match:
            continue
        value = int(match.group(1))
        if best is None or value > best:
            best = value
    return best



def bits_to_float(bits: str) -> float:
    """The f32 a raw bit pattern stands for.

    WHY the bits and not the printed decimals: the decimals are rounded for a
    person, and the comparison here is between two runs of the same arithmetic.
    """
    return struct.unpack("<f", struct.pack("<I", int(bits, 16)))[0]


def host_embedding_components(workspace: str, ids: list, width: int) -> tuple:
    """The host's own first four components and its digest for the named ids.

    WHY the host is asked with the device's ids: the vector is the answer to
    those ids, and a run over other ids would answer a different question.

    WHY the host is asked for the device's width: a caller that asked for a
    narrower answer got a narrower vector, and the host's own run has to cut
    and renormalise its vector the same way the device did, or the two sides
    are answering two different questions over one file.

    WHY this is the host and not a stored transcript: a stored number says what
    the host answered once; a run says what the host answers now, over the file
    the device read.

    WHY the digest comes back too: the four components are a sample, and the
    digest is the whole vector. A comparison over the sample says the two runs
    agree where they were looked at; a comparison over the digest says they
    agree everywhere.
    """
    env = dict(os.environ)
    env["INTEROS_REAL_GGUF_PATH"] = (
        os.path.abspath(MODEL_HOST_FILE)
        if os.path.exists(MODEL_HOST_FILE)
        else os.path.abspath(os.path.join(workspace, MODEL_HOST_FILE))
    )
    env["INTEROS_REAL_GGUF_PROMPT"] = ",".join(ids)
    env["INTEROS_REAL_GGUF_DIM"] = str(width)
    finished = subprocess.run(
        [
            "cargo", "test", "-p", "interos-system-service", "--release",
            "the_named_prompt_is_reported_with_the_digest_the_device_prints",
            "--", "--nocapture",
        ],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    assert finished.returncode == 0, (
        f"The host's own run of the file failed: {finished.stdout[-2000:]}\n"
        f"{finished.stderr[-2000:]}"
    )
    match = HOST_EMBEDDING_RE.search(finished.stdout)
    assert match, (
        "The host's own run did not print the vector it produced: "
        f"{finished.stdout[-2000:]}"
    )
    host_ids = match.group(1).split()
    assert host_ids == list(ids), (
        f"The host stepped {host_ids} where the device stepped {list(ids)}"
    )
    digest_match = HOST_DIGEST_RE.search(finished.stdout)
    assert digest_match, (
        "The host's own run did not print the digest of the vector it produced: "
        f"{finished.stdout[-2000:]}"
    )
    assert digest_match.group(1).split() == list(ids), (
        f"The host's digest names {digest_match.group(1)} where the device stepped "
        f"{list(ids)}"
    )
    return match.group(2).split(), digest_match.group(3), int(digest_match.group(2))


def run_embedding_acceptance_test():
    workspace = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    boot_img = os.path.join(workspace, "target", "inter-os-bios.img")
    model_disk = MODEL_DISK

    if not os.path.exists(boot_img):
        print(f"[ACCEPTANCE TEST] Boot image not found at {boot_img}. Building demo image...")
        subprocess.run(["python", "tools/interos.py", "build", "demo"], check=True)
    assert os.path.exists(boot_img), f"Boot image missing: {boot_img}"

    assert os.path.isfile(MODEL_HOST_FILE), (
        f"The model file this journey runs is missing: {MODEL_HOST_FILE}. Point "
        f"INTEROS_ACCEPTANCE_MODEL at a published embedding artifact; the "
        f"platform's embedding path needs a file with an embedding head."
    )
    model_bytes = os.path.getsize(MODEL_HOST_FILE)
    ensure_provisioned_model_disk(workspace, model_disk, MODEL_HOST_FILE)
    assert os.path.exists(model_disk), f"Provisioned model disk missing: {model_disk}"

    disk_report = verify_image(model_disk, expect_gguf=False)
    assert disk_report["ok"], f"Provisioned model disk invalid: {disk_report['problems']}"
    record = next(
        (r for r in disk_report["files"] if r["vfs_path"] == MODEL_VFS_PATH), None
    )
    assert record is not None, f"Model missing on disk: {MODEL_VFS_PATH}"
    # WHY the magic is checked here and not by the verifier: the disk is shared
    # with the retrieval journey, and it carries that journey's document beside
    # the model. The verifier's one rule -- every payload opens with the GGUF
    # magic -- is a rule about models. The model still has to be one, so its own
    # bytes are asked for directly.
    assert record["payload_magic"] == "GGUF", (
        f"The provisioned model does not open with the GGUF magic: "
        f"{record['payload_magic']!r}"
    )
    assert record["read_back_bytes"] == model_bytes, (
        f"The provisioned model must be {model_bytes:,} bytes, but the disk contains "
        f"{record['read_back_bytes']:,} bytes ({record['payload_sha256_on_disk']})"
    )
    assert sha256_file(MODEL_HOST_FILE) == (record["payload_sha256_on_disk"], model_bytes), (
        "Provisioned GGUF does not match the reference model"
    )
    print(
        f"[ACCEPTANCE TEST] Model on disk: {MODEL_VFS_PATH} "
        f"({model_bytes:,} bytes, sha256 {record['payload_sha256_on_disk'][:16]}...)"
    )

    qemu_exe = find_qemu()
    ser_port = get_free_port()
    mon_port = get_free_port()
    args = [
        qemu_exe,
        "-machine", "q35",
        "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        "-drive", f"file={boot_img},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={model_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", GUEST_MEMORY,
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    saved_audiodev = os.environ.get("INTEROS_AUDIODEV")
    if saved_audiodev is None:
        os.environ["INTEROS_AUDIODEV"] = "none"
    audio_args = qemu_x86_audio_args(qemu_exe)
    if saved_audiodev is None:
        del os.environ["INTEROS_AUDIODEV"]
    args.extend(audio_args)

    # The accelerator, and why the journey asks for one.
    #
    # WHY: under TCG every f32 operation in the guest is emulated in software,
    # so a measured latency is the emulator's arithmetic cost and not the
    # platform's. The same arithmetic on the host sustains 1.2 G quantised
    # weights per second; the emulated device measured 420x slower per weight,
    # which says nothing about the engine. WHPX runs the guest's own x86
    # instructions on the host's CPU, so the numbers this journey prints are
    # the platform's arithmetic and not QEMU's softfloat.
    #
    # WHY the fallback stays: a host without the Windows Hypervisor Platform
    # cannot run WHPX, and a journey that refused to run there would be a
    # journey that measures nothing. The accelerator that was actually used is
    # printed, and the report says which one it was.
    #
    # WHY WHPX is opt-in (INTEROS_ACCEPTANCE_ACCEL=whpx): the guest's storage
    # path is the emulated ATA, and under WHPX that path is slower than under
    # TCG on this host. Measured on the same 333,590,944-byte model, with the
    # same 113,152,608 bytes read: the weights phase took 699,158 ms under
    # WHPX against 26,476 ms under TCG, while the compute phase took 10,223 ms
    # under WHPX against 119,161 ms under TCG. The arithmetic under WHPX is
    # the platform's own and the transport is still the emulator's, so the
    # accelerator makes the number more honest about the engine and less
    # honest about the storage path. Making it the default would trade the
    # journey's reliability for a mixed number.
    #
    # WHY the vector still has to match: the accelerator changes how the guest
    # computes, not what it computes, so the device's four components are
    # compared against the host's own run over the same token ids. A WHPX run
    # that agreed with the host to 0.000e+00 is the check that the transport
    # speed did not change the arithmetic.
    accel = os.environ.get("INTEROS_ACCEPTANCE_ACCEL", "none")
    accelerator = "tcg"
    if accel != "none":
        args.extend(["-accel", f"{accel},kernel-irqchip=off"])

    print(f"[ACCEPTANCE TEST] Spawning QEMU with memory {GUEST_MEMORY}...")
    proc = subprocess.Popen(args)
    if accel != "none":
        # WHY a sleep and not a drain: the serial socket is not open yet, so
        # there is nothing to read. The drain below replaces a sleep only
        # where the reader already owns the socket.
        time.sleep(1.5)
        if proc.poll() is not None:
            print(
                f"[ACCEPTANCE TEST] {accel} is unavailable here "
                f"(QEMU exited {proc.returncode}); falling back to TCG."
            )
            args = args[:-2]
            accelerator = "tcg"
            proc = subprocess.Popen(args)
        else:
            accelerator = accel
    print(f"[ACCEPTANCE TEST] Accelerator in use: {accelerator}.")

    serial_sock = None
    monitor_sock = None
    reader = None
    try:
        # WHY a sleep and not a drain: the reader is created from the socket
        # two lines below, so there is no reader to drain from yet.
        time.sleep(1.0)
        serial_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        serial_sock.settimeout(5.0)
        serial_sock.connect(("127.0.0.1", ser_port))
        serial_sock.settimeout(0.5)
        reader = SerialReader(serial_sock)
        print("[ACCEPTANCE TEST] Connected to QEMU serial socket.")
        try:
            monitor_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            monitor_sock.settimeout(5.0)
            monitor_sock.connect(("127.0.0.1", mon_port))
            monitor_sock.settimeout(0.5)
            print("[ACCEPTANCE TEST] Connected to QEMU monitor socket.")
        except Exception as error:
            print(f"[ACCEPTANCE TEST] Monitor socket error: {error}")
            monitor_sock = None

        # 1. The guest places the file, the service comes up, the launcher paints.
        print("[ACCEPTANCE TEST] Phase 1: Verifying the guest's own boot invariants...")
        placed = reader.wait_for(
            [
                f"[VFS PROVISION] Added provisioned file: {MODEL_VFS_PATH} ({model_bytes} bytes)",
                f"[VFS RESTORE] Restored device-held file: {MODEL_VFS_PATH} ({model_bytes} bytes)",
            ],
            timeout=180.0,
            print_keywords=["VFS PROVISION", "VFS RESTORE", "aid", "ATA"],
        )
        assert placed, "VFS failed to place the provisioned model at its path"
        print("[ACCEPTANCE TEST] [OK] VFS placed the provisioned model at its path.")

        launcher_ready = reader.wait_for(
            "Step 5: Initial presentation complete",
            timeout=180.0,
            print_keywords=["LAUNCHER", "Step 5", "Lock surface"],
        )
        assert launcher_ready, "Launcher failed to present initial frame"
        print("[ACCEPTANCE TEST] [OK] Launcher presented initial frame.")

        # 2. Unlock and open the Agent Manager.
        print("[ACCEPTANCE TEST] Phase 2: Unlocking and launching Agent Manager...")
        reader.drain_for(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for(
            "Device unlocked", timeout=30.0, print_keywords=["LAUNCHER", "Device unlocked"]
        )
        if not unlocked:
            reader.drain_for(1.0)
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for(
                "Device unlocked", timeout=30.0, print_keywords=["LAUNCHER", "Device unlocked"]
            )
        assert unlocked, "Failed to unlock device from LockScreen"
        print("[ACCEPTANCE TEST] [OK] Device unlocked to HomeScreen.")

        reader.drain_for(1.5)
        reader.send(b"TAP 590 1110\n")
        drawer = reader.wait_for(
            "App Drawer opened", timeout=30.0,
            print_keywords=["LAUNCHER", "App Drawer opened", "App drawer surface rendered"],
        )
        assert drawer, "App Drawer failed to present"
        reader.drain_for(1.0)
        reader.send(b"TAP 146 988\n")
        agent = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.", timeout=40.0,
            print_keywords=["AGENT_MGR"],
        )
        if not agent:
            agent = reader.wait_for(
                "Agent Manager online.", timeout=60.0, print_keywords=["AGENT_MGR"]
            )
        assert agent, "Agent Manager failed to present a frame"
        print("[ACCEPTANCE TEST] [OK] Agent Manager presented.")

        # 3. The trust decision: the service serves a model only after it.
        print("[ACCEPTANCE TEST] Phase 3: Asking the service to trust the model on the device...")
        reader.drain_for(1.0)
        selection = None
        for _ in range(3):
            reader.send(b"INPUT_KEYCODE RIGHT\n")
            reader.wait_for(
                "[AGENT_MGR] Provider selected:", timeout=30.0,
                print_keywords=["AGENT_MGR", "Provider selected"],
            )
            selection = latest_provider_selection(reader)
            if selection == on_device_provider_name():
                break
        assert selection == on_device_provider_name(), (
            f"The provider whose weights are a file on the device was not selected: {selection}"
        )
        print(f"[ACCEPTANCE TEST] [OK] Provider selected: {selection}")

        reader.drain_for(1.0)
        reader.send(f"TAP {FAB_INSTALL[0]} {FAB_INSTALL[1]}\n".encode())
        reprobed = reader.wait_for(
            "[aid] re-probed the model namespace after an install.",
            timeout=900.0,
            print_keywords=["aid"],
        )
        assert reprobed, "The service did not re-probe the model namespace after the install"
        print("[ACCEPTANCE TEST] [OK] The service re-probed the model namespace.")

        # 4. Type the prompt in the Chat surface's composer.
        print("[ACCEPTANCE TEST] Phase 4: Typing the prompt in the composer...")
        reader.drain_for(1.5)
        reader.send(b"TAP 645 142\n")
        switched = reader.wait_for(
            "[AGENT_MGR] Tab switched to Chat.", timeout=20.0, print_keywords=["AGENT_MGR"]
        )
        assert switched, "The Agent Manager did not switch to its Chat surface"
        reader.drain_for(1.0)
        reader.send(f"TAP {COMPOSER_IDLE[0]} {COMPOSER_IDLE[1]}\n".encode())
        focused = reader.wait_for(
            "[AGENT_MGR] Composer field focused.", timeout=20.0, print_keywords=["AGENT_MGR"]
        )
        assert focused, "The composer did not take the focus"
        for letter in EMBED_TEXT:
            point = key_tap(letter)
            reader.send(f"TAP {point[0]} {point[1]}\n".encode())
            reader.drain_for(0.8)
        print(f"[ACCEPTANCE TEST] [OK] Typed {EMBED_TEXT!r} in the composer.")

        # 5. The embedding request, from the Search surface's own plate.
        print("[ACCEPTANCE TEST] Phase 5: Asking for the embedding...")
        reader.send(f"TAP {TAB_SEARCH[0]} {TAB_SEARCH[1]}\n".encode())
        on_search = reader.wait_for(
            "[AGENT_MGR] Tab switched to Search.", timeout=20.0, print_keywords=["AGENT_MGR"]
        )
        assert on_search, "The Agent Manager did not switch to its Search surface"
        reader.drain_for(1.0)
        before_ticks = agent_manager_ticks(reader)
        before_service_ticks = task_ticks(reader, "aid")
        reader.send(f"TAP {EMBED_PLATE[0]} {EMBED_PLATE[1]}\n".encode())

        # 5b. The registry's own view of the service while it computes.
        #
        # WHY this is sampled here and not after the answer: a model pass on the
        # emulated device takes minutes, and the kernel declares a service
        # failed once its heartbeat goes stale. A service that was answering a
        # request the whole time was not dead, so the registry has to keep
        # publishing it as running while the answer is still being computed --
        # the state after the answer says nothing about the state during it.
        #
        # WHY the waits below are waits and not sleeps: the guest's serial line
        # is drained by the reader, and a guest that fills the socket's buffer
        # stops writing to it -- and a guest that cannot write cannot answer a
        # command either. A sleep here stalls the device this journey is
        # measuring.
        #
        # WHY the samples wait for the query to reach the service first: the
        # registry's entry for a service still carries the state it had before
        # the request arrived, and the engine's first report inside the pass
        # follows within its own report interval. A sample taken in the instant
        # the request is sent therefore describes the service before the pass,
        # not the pass.
        query_marker = "[aid] received inference / embedding query over IPC"
        received = reader.wait_for(query_marker, timeout=180.0, print_keywords=["aid"])
        assert received, (
            "The inference service never received the embedding query, so its state "
            "during the pass was never observable"
        )
        print("[ACCEPTANCE TEST] [OK] The service received the embedding query.")
        # WHY the grace period: the engine reports at least every 100 ms of work
        # and the kernel's window is 500 ms, so two seconds is longer than the
        # first in-pass report needs to reach the registry.
        reader.drain_for(2.0)
        registry_samples = []
        answered_before_sampling = False
        for _ in range(4):
            reader.wait_for(
                "[file-backed embedding:", timeout=15.0, print_keywords=["aid", "embedding"]
            )
            if any("[file-backed embedding:" in line for line in reader.captured_logs):
                answered_before_sampling = True
                break
            reader.send(b"SVC_LIST\n")
            reader.wait_for("[SVC_LIST] END", timeout=20.0, print_keywords=["SVC"])
            sample = last_matching(reader, "[SVC] id=12 ")
            if sample is None:
                print("[ACCEPTANCE TEST] The registry published no line for service 12.")
                continue
            registry_samples.append(sample.strip())
            print(f"[ACCEPTANCE TEST] {sample.strip()}")
        if not answered_before_sampling:
            assert registry_samples, (
                "The registry published nothing about the inference service while it "
                "was computing, so its state during a long pass was not observed"
            )
            for sample in registry_samples:
                assert "state=running" in sample, (
                    f"The registry published the inference service as not running "
                    f"while it was computing: {sample}"
                )
            print(
                f"[ACCEPTANCE TEST] [OK] The registry kept the inference service "
                f"running across {len(registry_samples)} samples taken while it computed."
            )

        answered = reader.wait_for(
            "[file-backed embedding:", timeout=EMBED_TIMEOUT,
            print_keywords=["aid", "embedding", "ATA"],
        )
        if not answered:
            # WHY the task table is asked for here: a request that never comes
            # back leaves one task either spinning or wedged, and which of the
            # two it is decides whether the fault is in the service's loop or in
            # the work it was doing. The table says which.
            print("[ACCEPTANCE TEST] The service did not answer; asking for the task table.")
            try:
                reader.send(b"PROC_LIST\n")
                reader.wait_for("[PROC_LIST] END", timeout=20.0, print_keywords=["PROC"])
            except OSError:
                pass
        assert answered, (
            "The inference service did not report a file-backed embedding; the "
            "device's own line is the evidence this journey is about"
        )
        line = last_matching(reader, "[file-backed embedding:")
        print(f"[ACCEPTANCE TEST] [OK] {line.strip()}")

        # Which path the device moved the bytes over.
        #
        # WHY this is reported rather than assumed: the bus-master engine is
        # the path that makes a large read cheap, and a drive that refuses it
        # falls back to the data port without the journey noticing. The
        # guest's own line says which one it used, so the report names it.
        engine = last_matching(reader, "[ATA] bus-master engine online")
        accepted = last_matching(reader, "[ATA] this drive accepted the bus-master read command")
        refused = last_matching(reader, "[ATA] the bus-master read failed")
        if engine:
            print(f"[ACCEPTANCE TEST] {engine.strip()}")
        if refused:
            print(f"[ACCEPTANCE TEST] {refused.strip()}")
            print(
                "[ACCEPTANCE TEST] The device read the model over the data port; "
                "the bus-master engine was present but the drive refused it."
            )
        elif accepted:
            print(f"[ACCEPTANCE TEST] {accepted.strip()}")
            print("[ACCEPTANCE TEST] The device read the model over the bus-master engine.")
        else:
            print(
                "[ACCEPTANCE TEST] The device reported no bus-master transfer; "
                "the run's timings are the data port's."
            )

        match = FILE_BACKED_RE.search(line)
        assert match, f"The device's embedding line did not carry the numbers: {line}"
        bytes_read = int(match.group(1))
        positions = int(match.group(2))
        blocks = int(match.group(3))
        width = int(match.group(4))
        assert bytes_read > 0, "The device reported reading no bytes of the file"
        assert bytes_read <= model_bytes, (
            f"The device reported reading {bytes_read:,} bytes of a {model_bytes:,} byte file"
        )
        assert positions >= 1, "The device reported embedding no positions"
        assert blocks >= 1, "The device reported walking no blocks"
        assert width >= 1, "The device reported an embedding of no width"

        # 6. The device's own vector, checked against the host's own run of the
        # same file over the same ids.
        #
        # WHY this is here and not in the host's own test: the host's numbers are
        # the host's. What has never been shown is that the device -- reading
        # the file through the platform, under an emulated CPU -- answers with
        # the same numbers the host does. The device prints the ids it stepped
        # and the first components it produced, and the host is asked the same
        # question with the same ids over the same bytes.
        device_ids = match.group(5).split()
        device_bits = match.group(6).split()
        answered_width = int(match.group(7))
        assert len(device_ids) == positions, (
            f"The device reported {positions} positions but named {len(device_ids)} ids"
        )
        assert answered_width <= width, (
            f"The device answered {answered_width} components where the file's own width "
            f"is {width}"
        )
        host_bits, host_digest, host_width = host_embedding_components(
            workspace, device_ids, answered_width
        )
        device_values = [bits_to_float(bits) for bits in device_bits]
        host_values = [bits_to_float(bits) for bits in host_bits]
        worst = max(
            abs(device - host) for device, host in zip(device_values, host_values)
        )
        print(
            f"[ACCEPTANCE TEST] [OK] The device's first four components: "
            f"{', '.join(f'{value:.6f}' for value in device_values)}"
        )
        print(
            f"[ACCEPTANCE TEST] [OK] The host's own run over the same ids: "
            f"{', '.join(f'{value:.6f}' for value in host_values)} "
            f"(largest difference {worst:.3e})"
        )
        assert worst <= 1e-5, (
            f"The device's vector differs from the host's own run of the same file "
            f"over the same ids by {worst:.3e}, which is more than the two runs of "
            f"the same arithmetic may differ"
        )

        # The whole vector, as one number on each side.
        #
        # WHY this is here and not only the four components: the four are a
        # sample of the answer, and a defect in the arithmetic can leave the
        # first four right and the rest wrong. The digest covers every component
        # of both vectors, so the two answers are compared as a whole.
        device_digest_match = DEVICE_DIGEST_RE.search(line)
        assert device_digest_match, (
            f"The device's embedding line carried no digest over the whole vector: {line}"
        )
        device_digest = device_digest_match.group(1)
        print(
            f"[ACCEPTANCE TEST] [OK] The device's digest over its whole vector: "
            f"0x{device_digest}"
        )
        print(
            f"[ACCEPTANCE TEST] [OK] The host's digest over the same file and ids: "
            f"0x{host_digest}"
        )
        assert host_width == answered_width, (
            f"The device answered {answered_width} components where the host answered "
            f"{host_width} over the same file"
        )
        assert device_digest == host_digest, (
            f"The device's whole vector (digest 0x{device_digest}) differs from the "
            f"host's own run of the same file over the same ids (digest 0x{host_digest})"
        )

        # 7. The trust gate, as the service itself reported it.
        gate = last_matching(reader, "[aid] trust gate: the registry answered")
        assert gate is not None, "The service did not report what the trust registry answered"
        assert "Some(Trusted)" in gate, f"The service did not serve the model as trusted: {gate}"
        print(f"[ACCEPTANCE TEST] [OK] {gate.strip()}")

        # 8. The device stayed alive across the run.
        after_ticks = agent_manager_ticks(reader)
        assert after_ticks > before_ticks, (
            f"The Agent Manager did not run while the service computed: "
            f"{before_ticks} ticks before, {after_ticks} after"
        )
        print(
            f"[ACCEPTANCE TEST] [OK] The Agent Manager kept running while the model computed "
            f"({before_ticks} -> {after_ticks} ticks)."
        )

        # 8b. The service itself was given the CPU while it computed.
        #
        # WHY this is measured and not inferred: the registry's state during
        # the pass is the platform's report about the service, and the tick
        # count is the kernel's report about how much time the service was
        # given. A service that was answering a request and whose count did not
        # move was not running, whatever the registry published -- so the two
        # are checked together.
        after_service_ticks = task_ticks(reader, "aid")
        assert before_service_ticks is not None and after_service_ticks is not None, (
            "the kernel did not report the inference service in its process table"
        )
        assert after_service_ticks > before_service_ticks, (
            f"The inference service was not given the CPU while it computed: "
            f"{before_service_ticks} ticks before, {after_service_ticks} after"
        )
        print(
            f"[ACCEPTANCE TEST] [OK] The inference service kept running while it computed "
            f"({before_service_ticks} -> {after_service_ticks} ticks)."
        )

        if monitor_sock:
            ppm = os.path.join(workspace, "target", "test_embedding_probe_card.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm}")
            wait_for_screendump(ppm)
            print(f"[ACCEPTANCE TEST] Captured the Search surface: {ppm}")

        print("")
        print("[ACCEPTANCE TEST] Embedding acceptance PASSED.")
        print(
            f"[ACCEPTANCE TEST]   file: {MODEL_VFS_PATH} ({model_bytes:,} bytes on the device)"
        )
        print(f"[ACCEPTANCE TEST]   read: {bytes_read:,} bytes, {positions} positions, {blocks} blocks")
        print(
            f"[ACCEPTANCE TEST]   vector: {answered_width} of {width} components, "
            f"{match.group(8)} applied, L2-normalised"
        )
        print("[ACCEPTANCE TEST]   device: emulated x86_64 under QEMU, not hardware")
        print(f"[ACCEPTANCE TEST]   accelerator: {accelerator}")
        return 0
    finally:
        # The guest's own serial transcript, kept next to the other evidence.
        #
        # WHY this is written even when the journey failed: the lines that
        # explain a failure are the ones the journey does not print -- a
        # driver that falls back says so in its own words, and the phase
        # filters only carry what the phase is looking for.
        try:
            transcript = os.path.join(workspace, "target", "verify", "embedding_journey_serial.log")
            os.makedirs(os.path.dirname(transcript), exist_ok=True)
            with open(transcript, "w", encoding="utf-8", errors="replace") as handle:
                times = getattr(reader, "log_times", [])
                for index, line in enumerate(getattr(reader, "captured_logs", [])):
                    stamp = f"{times[index]:8.2f}s " if index < len(times) else ""
                    handle.write(f"{stamp}{line}\n")
            print(f"[ACCEPTANCE TEST] Guest serial transcript: {transcript}")
        except OSError as error:
            print(f"[ACCEPTANCE TEST] Could not write the serial transcript: {error}")
        for sock in (serial_sock, monitor_sock):
            try:
                if sock:
                    sock.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(run_embedding_acceptance_test() or 0)
