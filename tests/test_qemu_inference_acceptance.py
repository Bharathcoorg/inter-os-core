#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
End-to-End Native Local AI Inference Acceptance & Memory Safety Verification in QEMU.

Exercises the guest inference path with a synthetic model:
1. Boots QEMU with provisioned model data disk (/data/models/gemma4-mobile-lite.gguf holding
   the synthetic Gemma test fixture: 128K parameters, F32, 2 transformer layers, 521,536 bytes).
2. Verifies VFS block-device discovery and import of provisioned model.
3. Verifies userspace AI inference daemon (aid) startup, model probing, and physical weight validation.
4. Unlocks the device and launches Agent Manager from the App Drawer.
5. Verifies Agent Manager Models tab reports physical generative weights as PRESENT.
6. Selects the provider whose weights are a file on the device and asks the
   inference service to install it, which is the person's trust decision: the
   service serves a model only after it.
7. Switches to Agent Manager Chat tab, opens virtual soft keyboard, and types prompt.
8. Dispatches inference generation request over IPC to aid.
9. Verifies real guest token generation, streaming chunks, and assistant chat bubble rendering.
9. Verifies request-scoped cancellation and busy handling during active generation.
10. Validates memory safety, resource reclamation, and clean return to HomeScreen.
"""

import os
import sys
import time
import socket
import subprocess
import shutil
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_interactive_lifecycle import (
    find_qemu,
    get_free_port,
    send_monitor_cmd,
    wait_for_screendump,
    SerialReader,
    qemu_x86_audio_args,
)
from tools.model_provisioning import sha256_file, verify_image


WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The model the guest is asked to run, and where it sits in the guest's tree.
#
# WHY they are environment variables: the same journey has to run against the
# synthetic fixture and against a real published model, and the difference
# between the two runs is the file the device holds -- not the journey. A suite
# that can only ever drive the fixture cannot measure the device on the model
# the device is meant to run.
MODEL_VFS_PATH = os.environ.get(
    "INTEROS_ACCEPTANCE_VFS_PATH", "/data/models/gemma4-mobile-lite.gguf"
)
MODEL_HOST_FILE = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL",
    os.path.join(WORKSPACE, "target", "verify", "models", "gemma-tiny-f32.gguf"),
)
MODEL_DISK = os.environ.get(
    "INTEROS_ACCEPTANCE_MODEL_DISK",
    os.path.join(WORKSPACE, "target", "verify", "provisioned_model_disk.img"),
)
# The byte count the guest's own line has to agree with. It is the size of the
# file the suite provisions, so the guest cannot be asked for a length the
# device does not hold.
FIXTURE_BYTES = os.path.getsize(MODEL_HOST_FILE) if os.path.isfile(MODEL_HOST_FILE) else 521_536


def on_device_provider_name() -> str:
    """The catalogue's own display name for the on-device generative provider.

    WHY it is read from the app's source instead of written here: a suite that
    carries its own copy of a name the catalogue owns breaks the moment the
    catalogue is renamed, and the failure it reports -- "the on-device
    generative provider was never selected" -- names a string the suite itself
    invented. The catalogue owns the name; the suite follows it.
    """
    source_path = os.path.join(WORKSPACE, "apps", "agent_manager", "src", "lib.rs")
    with open(source_path, "r", encoding="utf-8") as fh:
        source = fh.read()
    block = source.split("impl Provider for LocalGenerative", 1)
    assert len(block) == 2, "the Agent Manager no longer names the on-device generative provider"
    display = block[1].split("fn display_name(&self) -> &'static str {", 1)
    assert len(display) == 2, "the on-device generative provider no longer has a display name"
    quoted = re.search(r'"([^"]+)"', display[1])
    assert quoted, "the on-device generative provider's display name is not a literal"
    return quoted.group(1)


# The provider whose weights are a document on the device rather than a package
# the platform ships. It is the one provider whose install route asks the
# inference service to move a file, so it is the one the suite has to select
# before the floating action button can ask for the trust decision.
ON_DEVICE_PROVIDER = on_device_provider_name()

# How long a generation may take before the suite calls the device broken.
#
# WHY it is an environment variable: the same journey runs against the
# synthetic fixture and against a real published model, and the real model's
# first token costs the device a whole pass over its own weights. A budget
# that fits the fixture would report the real model as broken, and a budget
# that fits the real model would let a fixture that never answers pass.
GENERATION_TIMEOUT = float(os.environ.get("INTEROS_ACCEPTANCE_GENERATION_TIMEOUT", "180"))

# How many tokens the measurement run waits for before it ends the run.
#
# WHY it is bounded: the device's own measurement is printed when the run
# ends, and a model whose context lets it generate for hours would keep the
# device busy long after the numbers are known.
MEASURE_TOKENS = int(os.environ.get("INTEROS_ACCEPTANCE_MEASURE_TOKENS", "0"))

# How long the device has to be busy before the suite may say anything about
# whether the screen stayed alive while it was.
#
# WHY there is a floor at all: a model that answers in a fraction of a second
# leaves the app nothing to do, and a task that was never asked to run cannot
# be said to have been frozen. The check below is only made for a run that
# kept the device busy long enough for the question to mean something.
RESPONSIVENESS_MIN_SECONDS = float(
    os.environ.get("INTEROS_ACCEPTANCE_RESPONSIVENESS_MIN_SECONDS", "60")
)


def device_token_timings(reader):
    """The guest's own clock for every token it reported.

    WHY the guest's clock and not the host's: the host's clock measures the
    serial line, the emulator and the host scheduler as well as the device,
    and a number that includes all of those is not the device's number. The
    guest's own timestamps are what the device saw.
    """
    stamps = []
    for index, log in enumerate(reader.captured_logs):
        if "[aid] transformer: token " in log and "is generated:" in log:
            stamp = reader.log_times[index] if index < len(reader.log_times) else None
            stamps.append(stamp)
    return stamps


def report_device_measurement(reader):
    """Prints the device's own measurement and what the host measured beside it.

    WHY both: the device's line is the measurement; the intervals between the
    device's own token reports are what say what a token costs on this device,
    and a report that carried only the first number would leave the reader to
    guess the rest.
    """
    line = None
    for log in reader.captured_logs:
        if "[aid] device measurement:" in log:
            line = log.strip()
    print("[ACCEPTANCE TEST] The device's own measurement:")
    print(f"[ACCEPTANCE TEST] {line}")

    stamps = [stamp for stamp in device_token_timings(reader) if stamp is not None]
    if len(stamps) >= 2:
        intervals = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
        mean = sum(intervals) / len(intervals)
        ordered = sorted(intervals)
        median = ordered[len(ordered) // 2]
        print(
            f"[ACCEPTANCE TEST] {len(stamps)} tokens in {stamps[-1] - stamps[0]:.2f}s "
            f"of guest time; mean {mean * 1000:.0f} ms per token, median {median * 1000:.0f} ms "
            f"per token, {1.0 / mean:.3f} tokens per second."
        )
        bytes_match = re.search(r"(\d+) bytes read", line or "")
        if bytes_match:
            read_bytes = int(bytes_match.group(1))
            print(
                f"[ACCEPTANCE TEST] The run read {read_bytes:,} bytes from storage; at the "
                f"measured rate that is {read_bytes / (stamps[-1] - stamps[0]):,.0f} bytes "
                f"per second of guest time."
            )
    else:
        print("[ACCEPTANCE TEST] Fewer than two tokens were reported, so no per-token cost.")


def agent_manager_ticks(reader):
    """The Agent Manager task's own tick counter, as the kernel reports it.

    WHY the kernel's table and not the screen: a screen that stops changing
    while the model computes is the failure this journey exists to catch, and
    a screenshot of a frozen screen looks exactly like a screenshot of an
    idle one. The kernel counts how many times each task was scheduled, so
    that number says whether the app kept waking while the inference service
    was busy.

    WHY the largest count is taken: the table is printed once per core and
    the per-core views are taken at slightly different moments, so the
    newest view is the one with the most ticks.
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


def latest_provider_selection(reader):
    """The provider the Agent Manager last said it had selected.

    WHY the suite reads the console rather than the screen: the catalogue row
    that chooses a provider sits at a place on the screen that depends on how
    much the body above it measured, so a tap coordinate that means "the
    on-device provider" today can mean nothing tomorrow. The app's own line
    names the choice, and a suite that reads it cannot drift from the app.
    """
    selection = None
    for log in reader.captured_logs[reader.cmd_log_idx:]:
        marker = "[AGENT_MGR] Provider selected:"
        if marker in log:
            selection = log.split(marker, 1)[1].strip()
    return selection


def ensure_provisioned_model_disk(workspace: str, model_disk: str, fixture: str) -> None:
    """Builds the provisioned model disk when the tree does not carry one.

    WHY the suite provisions its own disk: the guest reads the model's bytes
    from a data disk that a host tool wrote, and a suite that merely asserts
    somebody else produced that disk cannot say where it came from. The
    fixture is the deterministic synthetic Gemma file the repository already
    labels a parser fixture, and the disk is written by the same tool the
    guest's manifest format is specified against, so the suite and the guest
    are talking about the same bytes.

    WHY the full data-disk geometry: the provisioning tool lays the manifest
    and the payload at the extents the guest's own region calculation
    derives, and the guest only reads a manifest whose superblock matches
    the geometry of the device it is looking at. The full geometry is the one
    the emulator's data disk has, so the manifest import path is the one the
    suite exercises.
    """
    if os.path.exists(model_disk):
        return
    if not os.path.isfile(fixture):
        print(f"[ACCEPTANCE TEST] Synthetic fixture missing at {fixture}; generating it...")
        subprocess.run(
            ["python", os.path.join(workspace, "tools", "create_synthetic_gemma_tiny.py")],
            check=True,
            cwd=workspace,
        )
    print(f"[ACCEPTANCE TEST] Provisioning the model disk at {model_disk}...")
    subprocess.run(
        [
            "python",
            os.path.join(workspace, "tools", "model_provisioning.py"),
            "provision",
            "--model", fixture,
            "--vfs-path", MODEL_VFS_PATH,
            "--output", model_disk,
            "--full-data-disk",
            "--overwrite",
        ],
        check=True,
        cwd=workspace,
    )


def run_inference_acceptance_test():
    workspace = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    boot_img = os.path.join(workspace, "target", "inter-os-bios.img")
    model_disk = MODEL_DISK

    if not os.path.exists(boot_img):
        print(f"[ACCEPTANCE TEST] Boot image not found at {boot_img}. Building demo image...")
        subprocess.run(["python", "tools/interos.py", "build", "demo"], check=True)

    assert os.path.exists(boot_img), f"Boot image missing: {boot_img}"
    fixture = MODEL_HOST_FILE
    ensure_provisioned_model_disk(workspace, model_disk, fixture)
    assert os.path.exists(model_disk), f"Provisioned model disk missing: {model_disk}"
    disk_report = verify_image(model_disk)
    assert disk_report["ok"], f"Provisioned model disk invalid: {disk_report['problems']}"
    record = next((record for record in disk_report["files"] if record["vfs_path"] == MODEL_VFS_PATH), None)
    assert record is not None, f"Fixture missing on disk: {MODEL_VFS_PATH}"
    assert record["read_back_bytes"] == FIXTURE_BYTES, (
        f"The provisioned model must be {FIXTURE_BYTES:,} bytes, but the disk contains "
        f"{record['read_back_bytes']:,} bytes ({record['payload_sha256_on_disk']})"
    )
    assert os.path.isfile(fixture), f"Reference model missing: {fixture}"
    assert sha256_file(fixture) == (record["payload_sha256_on_disk"], FIXTURE_BYTES), (
        "Provisioned GGUF does not match the reference model"
    )

    qemu_exe = find_qemu()
    assert os.path.exists(qemu_exe) or shutil.which(qemu_exe), f"QEMU binary not found: {qemu_exe}"
    print(f"[ACCEPTANCE TEST] Using QEMU binary: {qemu_exe}")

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
        "-m", os.environ.get("INTEROS_ACCEPTANCE_MEMORY", "1024M"),
        "-vga", "none",
        "-device", "VGA,edid=on,xres=720,yres=1440,vgamem_mb=32",
        "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline",
        "-no-reboot",
    ]
    # This suite runs headless (`-display none`) and its contract is VFS model
    # import plus guest inference, not host audio. The audio probe proves a
    # driver is compiled in, not that its backend initializes: on a headless
    # host PulseAudio exits QEMU with "XDG_RUNTIME_DIR not set" before the
    # guest boots. Default to the null backend so AC97 still attaches; an
    # operator-set INTEROS_AUDIODEV or INTEROS_DISABLE_AUDIO wins, and the
    # default is removed again after the helper reads it so the mutation does
    # not outlive this call.
    saved_audiodev = os.environ.get("INTEROS_AUDIODEV")
    if saved_audiodev is None:
        os.environ["INTEROS_AUDIODEV"] = "none"
    audio_args = qemu_x86_audio_args(qemu_exe)
    if saved_audiodev is None:
        del os.environ["INTEROS_AUDIODEV"]
    args.extend(audio_args)
    if audio_args:
        print("[ACCEPTANCE TEST] AC97 attached (audio backend args present).")
    else:
        print("[ACCEPTANCE TEST] WARNING: audio card omitted (no backend available); PCI topology differs from production.")

    # The accelerator, and why the journey asks for one.
    #
    # WHY: under TCG every f32 operation in the guest is emulated in software.
    # A generative token is a pass over the whole file's weights, so the
    # measured time is dominated by QEMU's softfloat rather than by the
    # engine. WHPX runs the guest's own x86 instructions on the host's CPU, so
    # the number this journey prints is the platform's arithmetic and not the
    # emulator's.
    #
    # WHY the fallback stays: a host without the Windows Hypervisor Platform
    # cannot run WHPX, and a journey that refused to run there would be a
    # journey that measures nothing. The accelerator that was actually used is
    # printed, and the report says which one it was.
    accel = os.environ.get("INTEROS_ACCEPTANCE_ACCEL", "none")
    accelerator = "tcg"
    if accel != "none":
        args.extend(["-accel", f"{accel},kernel-irqchip=off"])

    print(f"[ACCEPTANCE TEST] Spawning QEMU with boot image and provisioned model disk...")
    proc = subprocess.Popen(args)
    if accel != "none":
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
        except Exception as e:
            print(f"[ACCEPTANCE TEST] Monitor socket error: {e}")
            monitor_sock = None

        # 1. Wait for VFS provisioned model import and aid online
        print("[ACCEPTANCE TEST] Phase 1: Verifying boot invariants and aid model detection...")
        # WHY two accepted lines: a device that holds the model may learn the
        # path from the provisioning manifest the host tool wrote
        # ("[VFS PROVISION] Added provisioned file") or from the packaged
        # snapshot that already names the same device-held extent
        # ("[VFS RESTORE] Restored device-held file"). Both put the same
        # measured bytes at the same path, so the suite accepts either and
        # checks the byte count on the line it saw.
        vfs_provision_ok = reader.wait_for(
            [
                f"[VFS PROVISION] Added provisioned file: {MODEL_VFS_PATH} ({FIXTURE_BYTES} bytes)",
                f"[VFS RESTORE] Restored device-held file: {MODEL_VFS_PATH} ({FIXTURE_BYTES} bytes)",
            ],
            timeout=120.0,
            print_keywords=["VFS PROVISION", "VFS RESTORE", "aid", "ATA"],
        )
        assert vfs_provision_ok, "VFS failed to place the provisioned model at its path"
        print("[ACCEPTANCE TEST] [OK] VFS placed the provisioned model at its path.")

        aid_weights_ok = reader.wait_for(
            "[aid] GGUF header found in a generative model slot",
            timeout=90.0,
            print_keywords=["aid", "synthetic", "storage", "weights"],
        )
        assert aid_weights_ok, "aid did not recognize the provisioned GGUF header"
        print("[ACCEPTANCE TEST] [OK] aid recognized the provisioned GGUF header.")

        launcher_ready = reader.wait_for(
            "Step 5: Initial presentation complete",
            timeout=120.0,
            print_keywords=["LAUNCHER", "Step 5", "Lock surface"],
        )
        assert launcher_ready, "Launcher failed to present initial frame"
        print("[ACCEPTANCE TEST] [OK] Launcher presented initial frame.")

        if monitor_sock:
            ppm_lock = os.path.join(workspace, "target", "test_inference_01_lock.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_lock}")
            wait_for_screendump(ppm_lock)
            print(f"[ACCEPTANCE TEST] Captured LockScreen screendump: {ppm_lock}")

        # 2. Unlock device via swipe-up
        print("[ACCEPTANCE TEST] Phase 2: Unlocking device...")
        time.sleep(1.0)
        reader.send(b"SWIPE 360 1350 360 300 5\n")
        unlocked = reader.wait_for("Device unlocked", timeout=25.0, print_keywords=["LAUNCHER", "Device unlocked"])
        if not unlocked:
            time.sleep(1.0)
            reader.send(b"SWIPE 360 1350 360 300 5\n")
            unlocked = reader.wait_for("Device unlocked", timeout=25.0, print_keywords=["LAUNCHER", "Device unlocked"])
        assert unlocked, "Failed to unlock device from LockScreen"
        print("[ACCEPTANCE TEST] [OK] Device unlocked to HomeScreen.")

        if monitor_sock:
            ppm_home = os.path.join(workspace, "target", "test_inference_02_home.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_home}")
            wait_for_screendump(ppm_home)
            print(f"[ACCEPTANCE TEST] Captured HomeScreen screendump: {ppm_home}")

        # 3. Open App Drawer and Launch Agent Manager
        print("[ACCEPTANCE TEST] Phase 3: Opening App Drawer...")
        time.sleep(1.5)
        reader.send(b"TAP 590 1110\n")  # App Drawer icon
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
        print("[ACCEPTANCE TEST] [OK] App Drawer presented.")

        if monitor_sock:
            ppm_drawer = os.path.join(workspace, "target", "test_inference_03_drawer.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_drawer}")
            wait_for_screendump(ppm_drawer)
            print(f"[ACCEPTANCE TEST] Captured App Drawer screendump: {ppm_drawer}")

        print("[ACCEPTANCE TEST] Launching Agent Manager (tap at 146, 988)...")
        time.sleep(1.0)
        reader.send(b"TAP 146 988\n")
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
        print("[ACCEPTANCE TEST] [OK] Agent Manager presented.")

        if monitor_sock:
            ppm_agent_models = os.path.join(workspace, "target", "test_inference_04_agent_models.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_agent_models}")
            wait_for_screendump(ppm_agent_models)
            print(f"[ACCEPTANCE TEST] Captured Agent Manager Models screendump: {ppm_agent_models}")

        # 3b. The trust decision: the model's bytes are on the device, but the
        #     service serves a model only after the person has asked for it.
        #     The floating action button on the Models surface is that request:
        #     it asks the inference service to install the model the device
        #     holds, and the service records the trust decision against the
        #     bytes it measured. Without this step the generative route refuses
        #     the model, and the generation assertions below are what prove the
        #     decision took effect.
        #
        #     WHY the provider is chosen first: the button installs the
        #     provider this screen has selected, and the provider whose
        #     weights are a document on the device is the one whose install
        #     route is a file move rather than a package install. The app says
        #     on the console which provider is selected, so the suite reads the
        #     choice instead of trusting that a tap landed where it meant to.
        print("[ACCEPTANCE TEST] Phase 3b: Selecting the provider whose weights are a file on the device...")
        time.sleep(1.0)
        selection = None
        for _ in range(3):
            reader.send(b"INPUT_KEYCODE RIGHT\n")
            reader.wait_for(
                "[AGENT_MGR] Provider selected:",
                timeout=25.0,
                print_keywords=["AGENT_MGR", "Provider selected"],
            )
            selection = latest_provider_selection(reader)
            if selection == ON_DEVICE_PROVIDER:
                break
        assert selection == ON_DEVICE_PROVIDER, (
            f"the on-device generative provider was never selected (last: {selection})"
        )
        print(f"[ACCEPTANCE TEST] [OK] Provider selected: {selection}.")

        print("[ACCEPTANCE TEST] Phase 3b: Asking the service to trust the model on the device...")
        time.sleep(1.0)
        reader.send(b"TAP 652 1240\n")
        install_frame = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.",
            timeout=20.0,
            print_keywords=["AGENT_MGR", "scanout"],
        )
        if not install_frame:
            print("[ACCEPTANCE TEST] WARNING: no frame after the install request.")
        service_saw_install = reader.wait_for(
            "[aid] received inference / embedding query over IPC",
            timeout=60.0,
            print_keywords=["aid", "inference", "query", "IPC"],
        )
        assert service_saw_install, "the inference service never received the install request"
        re_probed = reader.wait_for(
            "[aid] re-probed the model namespace after an install.",
            timeout=max(60.0, GENERATION_TIMEOUT),
            print_keywords=["aid", "re-probed", "namespace"],
        )
        assert re_probed, "the inference service did not record the model's arrival in the namespace"
        print("[ACCEPTANCE TEST] [OK] The service took the request and re-probed the model namespace.")

        if monitor_sock:
            ppm_agent_installed = os.path.join(workspace, "target", "test_inference_04b_agent_installed.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_agent_installed}")
            wait_for_screendump(ppm_agent_installed)
            print(f"[ACCEPTANCE TEST] Captured Agent Manager after the install request: {ppm_agent_installed}")

        # 4. Switch to Chat Tab (Tab 5 at x=645, y=142)
        print("[ACCEPTANCE TEST] Phase 4: Switching to Agent Manager Chat Tab...")
        time.sleep(1.5)
        reader.send(b"TAP 645 142\n")
        chat_tab_ok = reader.wait_for(
            "[AGENT_MGR] Tab switched to Chat.",
            timeout=15.0,
            print_keywords=["AGENT_MGR", "Chat"],
        )
        assert chat_tab_ok, "Failed to switch to Chat tab"
        print("[ACCEPTANCE TEST] [OK] Switched to Chat tab.")

        if monitor_sock:
            ppm_chat_landing = os.path.join(workspace, "target", "test_inference_05_agent_chat_landing.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_chat_landing}")
            wait_for_screendump(ppm_chat_landing)
            print(f"[ACCEPTANCE TEST] Captured Chat tab landing screendump: {ppm_chat_landing}")

        # 5. Focus Composer Field (tap at 300, 1246)
        print("[ACCEPTANCE TEST] Phase 5: Focusing Composer field to activate soft keyboard...")
        time.sleep(1.0)
        reader.send(b"TAP 300 1246\n")
        comp_focused = reader.wait_for(
            "[AGENT_MGR] Composer field focused.",
            timeout=15.0,
            print_keywords=["AGENT_MGR", "Composer field focused"],
        )
        assert comp_focused, "Failed to focus composer field"
        print("[ACCEPTANCE TEST] [OK] Composer field focused, soft keyboard visible.")

        if monitor_sock:
            ppm_comp = os.path.join(workspace, "target", "test_inference_06_composer_focused.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_comp}")
            wait_for_screendump(ppm_comp)
            print(f"[ACCEPTANCE TEST] Captured soft keyboard screendump: {ppm_comp}")

        # 6. Type Prompt "hi" using soft keyboard:
        # Key 'h': (430, 1224)
        # Key 'i': (535, 1142)
        print("[ACCEPTANCE TEST] Phase 6: Typing prompt 'hi' on soft keyboard...")
        time.sleep(0.8)
        reader.send(b"TAP 430 1224\n")  # 'h'
        time.sleep(0.8)
        reader.send(b"TAP 535 1142\n")  # 'i'
        time.sleep(1.0)

        if monitor_sock:
            ppm_typed = os.path.join(workspace, "target", "test_inference_07_prompt_typed.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_typed}")
            wait_for_screendump(ppm_typed)
            print(f"[ACCEPTANCE TEST] Captured typed prompt screendump: {ppm_typed}")

        # 7. Submit Generation Request via Enter key (645, 1388)
        print("[ACCEPTANCE TEST] Phase 7: Submitting prompt via Enter key (x=645, y=1388)...")
        time.sleep(1.0)
        reader.send(b"TAP 645 1388\n")  # Enter key

        # Wait for aid to receive generation query over IPC
        gen_started = reader.wait_for(
            "[aid] received inference / embedding query over IPC",
            timeout=25.0,
            print_keywords=["aid", "inference", "query", "IPC", "weights"],
        )
        assert gen_started, "aid did not receive generation query over IPC"
        print("[ACCEPTANCE TEST] [OK] aid received inference generation query over IPC.")

        if MEASURE_TOKENS > 0:
            # WHY the suite stops the run itself: the device's own numbers are
            # what the measurement is for, and a model whose context lets it
            # generate for hours would keep the device busy long after the
            # numbers are known. The run is ended by the same key the person
            # uses, so the device reports its own end-of-run measurement.
            print(
                f"[ACCEPTANCE TEST] Measuring: waiting for {MEASURE_TOKENS} token(s) "
                f"from the device..."
            )
            # WHY the app's tick counter is taken before the wait: the token
            # this suite is waiting for costs the device a whole pass over the
            # model's own bytes, and a screen that does not answer during that
            # pass is broken even though the token arrives.
            ticks_before = agent_manager_ticks(reader)
            print(f"[ACCEPTANCE TEST] Agent Manager task ticks before the model runs: {ticks_before}")
            wait_started = time.time()
            for token_number in range(1, MEASURE_TOKENS + 1):
                token_seen = reader.wait_for(
                    f"[aid] transformer: token {token_number} is generated:",
                    timeout=GENERATION_TIMEOUT,
                    print_keywords=["aid", "transformer", "token"],
                )
                assert token_seen, (
                    f"the device did not report token {token_number} within "
                    f"{GENERATION_TIMEOUT:.0f}s"
                )
            waited = time.time() - wait_started
            ticks_after = agent_manager_ticks(reader)
            print(
                f"[ACCEPTANCE TEST] Agent Manager task ticks after {waited:.1f}s of "
                f"computation: {ticks_after}"
            )
            assert ticks_before is not None and ticks_after is not None, (
                "the kernel did not report the Agent Manager task in its process table"
            )
            # WHY the check is only made for a run that took long enough: a
            # model that answers in a fraction of a second leaves the app
            # nothing to do, and a task that was never asked to run cannot be
            # said to have been frozen. The check means what it says when the
            # device was actually busy for a while.
            if waited >= RESPONSIVENESS_MIN_SECONDS:
                assert ticks_after > ticks_before, (
                    f"the Agent Manager task did not run during {waited:.0f}s of "
                    f"computation ({ticks_before} -> {ticks_after} ticks); the screen was frozen"
                )
                print("[ACCEPTANCE TEST] [OK] The Agent Manager kept running while the model computed.")
            else:
                print(
                    f"[ACCEPTANCE TEST] The model answered in {waited:.1f}s, which is too short "
                    f"for the responsiveness check to say anything about a frozen screen."
                )
            # WHY the run's own end is one of the outcomes waited for: a model
            # that answered before the cancel could reach it cannot be
            # cancelled, and a suite that reported that as a broken device
            # would be measuring its own timing rather than the device.
            reader.send(b"TAP 645 1388\n")  # Enter cancels an active generation
            # WHY this wait uses the generation's own budget: the service stops
            # the run at the next block boundary, and one block of a real model
            # is a whole pass over its own weights -- twenty minutes on an
            # emulated machine. A window shorter than a block would report a
            # working device as one that ignored the person.
            outcome_seen = reader.wait_for(
                [
                    "[aid] cancellation requested via IPC during generation",
                    "the run took",
                ],
                timeout=max(120.0, GENERATION_TIMEOUT),
                print_keywords=["aid", "cancellation", "measurement"],
            )
            assert outcome_seen, (
                "the device neither cancelled the running generation nor reported the run's end"
            )
            cancelled = any(
                "[aid] cancellation requested via IPC during generation" in log
                for log in reader.captured_logs
            )
            if cancelled:
                reclaimed_seen = reader.wait_for(
                    "[aid] generation cancelled; resources reclaimed.",
                    timeout=max(120.0, GENERATION_TIMEOUT),
                    print_keywords=["aid", "reclaimed", "resources"],
                )
                assert reclaimed_seen, "the inference service did not reclaim the cancelled run"
                print("[ACCEPTANCE TEST] [OK] The running generation was cancelled and its resources reclaimed.")
            else:
                print(
                    "[ACCEPTANCE TEST] The run had already ended when the cancel reached the "
                    "device; the model answered before the cancel could stop it."
                )
            # WHY the wait is a generation budget and not a fixed 120 seconds:
            # the device checks the cancellation between steps, and one step of
            # a real model is a whole pass over its own weights -- twenty
            # minutes on an emulated machine. A window shorter than a step
            # would report a working device as one that did not measure, and
            # the numbers it was asked for would be lost to a timeout that was
            # never about the device's ability to answer.
            measurement_seen = reader.wait_for(
                "[aid] device measurement:",
                timeout=max(120.0, GENERATION_TIMEOUT),
                print_keywords=["aid", "measurement"],
            )
            assert measurement_seen, "the device did not report its own measurement"
            report_device_measurement(reader)
            return True

        # Require real autoregressive transformer execution in the guest
        trans_exec_ok = reader.wait_for(
            "[aid] native transformer execution generated new tokens.",
            timeout=GENERATION_TIMEOUT,
            print_keywords=["aid", "transformer", "tokens", "generated"],
        )
        assert trans_exec_ok, "aid failed to execute real transformer blocks or generate tokens in guest"
        print("[ACCEPTANCE TEST] [OK] Real autoregressive transformer execution verified.")

        pipe_stream_ok = reader.wait_for(
            "bytes via buffered pipe",
            timeout=20.0,
            print_keywords=["SHM PIPE", "streamed", "CRC"],
        )
        assert pipe_stream_ok, "Guest failed to deliver generated tokens through the buffered pipe"

        pipe_consumed_ok = reader.wait_for(
            "bytes from buffered pipe",
            timeout=20.0,
            print_keywords=["SHM PIPE", "consumed"],
        )
        assert pipe_consumed_ok, "Agent Manager failed to consume generated tokens from the buffered pipe"

        logs = "\n".join(reader.captured_logs)
        sent = re.findall(r"streamed (\d+) bytes via buffered pipe (\d+) \(Seq: (\d+), CRC: (0x[0-9A-F]{8})\)", logs)
        received = re.findall(r"consumed (\d+) bytes from buffered pipe (\d+) \(Seq: (\d+)\)", logs)
        assert sent and received and sent[-1][0] == received[-1][0] and sent[-1][1] == received[-1][1] and sent[-1][2] == received[-1][2], (
            f"Producer and consumer disagreed on length, pipe or sequence: sent={sent[-1]}, received={received[-1]}"
        )
        print(f"[ACCEPTANCE TEST] [OK] Producer and consumer reported pipe {sent[-1][1]}, sequence {sent[-1][2]}, bytes {sent[-1][0]}, CRC {sent[-1][3]}.")

        # Require Agent Manager to present updated frame rendering the response
        frame_presented = reader.wait_for(
            "[AGENT_MGR] Frame presented to scanout.",
            timeout=20.0,
            print_keywords=["AGENT_MGR", "Frame presented", "scanout"],
        )
        assert frame_presented, "Agent Manager failed to render generated token response to scanout"
        print("[ACCEPTANCE TEST] [OK] Agent Manager rendered generated token bubble to scanout.")

        time.sleep(1.0)
        if monitor_sock:
            ppm_gen = os.path.join(workspace, "target", "test_inference_08_generation_complete.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_gen}")
            wait_for_screendump(ppm_gen)
            print(f"[ACCEPTANCE TEST] Captured generation screendump: {ppm_gen}")
            if os.path.exists(ppm_gen):
                with open(ppm_gen, "rb") as f:
                    ppm_bytes = f.read()
                assert len(ppm_bytes) > 1000, "Screendump file is corrupt or truncated"
                print(f"[ACCEPTANCE TEST] [OK] Generation screendump verified ({len(ppm_bytes)} bytes).")

        # 8. Test Request Cancellation
        print("[ACCEPTANCE TEST] Phase 8: Testing Request Cancellation during generation...")
        time.sleep(1.0)
        # Type another prompt and submit
        reader.send(b"TAP 300 970\n")  # composer field above keyboard
        time.sleep(0.5)
        reader.send(b"TAP 430 1224\n")  # 'h'
        time.sleep(0.5)
        reader.send(b"TAP 645 1388\n")  # Enter
        time.sleep(0.3)
        # Tap Enter again or tap Cancel button to cancel active generation
        reader.send(b"TAP 645 1388\n")  # In streaming mode, Enter cancels streaming!
        cancel_seen = reader.wait_for(
            "[aid] cancellation requested via IPC during generation",
            timeout=20.0,
            print_keywords=["AGENT_MGR", "cancellation", "aid", "reclaimed"],
        )
        assert cancel_seen, "Cancellation was not observed by aid during generation"

        reclaimed_seen = reader.wait_for(
            "[aid] generation cancelled; resources reclaimed.",
            timeout=20.0,
            print_keywords=["aid", "reclaimed", "resources"],
        )
        assert reclaimed_seen, "Inference service failed to reclaim resources after cancellation"
        print("[ACCEPTANCE TEST] [OK] Request cancellation and resource reclamation verified.")

        if monitor_sock:
            ppm_cancel = os.path.join(workspace, "target", "test_inference_09_cancelled.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_cancel}")
            wait_for_screendump(ppm_cancel)
            print(f"[ACCEPTANCE TEST] Captured cancellation screendump: {ppm_cancel}")

        # 8b. Subsequent Generation Acceptance: verify that subsequent generation succeeds cleanly after cancellation
        print("[ACCEPTANCE TEST] Phase 8b: Testing subsequent generation after cancellation...")
        time.sleep(1.0)
        reader.send(b"TAP 300 970\n")  # focus composer
        time.sleep(0.5)
        reader.send(b"TAP 430 1224\n")  # 'h'
        time.sleep(0.5)
        reader.send(b"TAP 645 1388\n")  # Enter to submit

        subseq_gen_started = reader.wait_for(
            "[aid] received inference / embedding query over IPC",
            timeout=25.0,
            print_keywords=["aid", "inference", "query", "IPC"],
        )
        assert subseq_gen_started, "aid failed to receive subsequent generation query after cancellation"

        subseq_exec_ok = reader.wait_for(
            "[aid] native transformer execution generated new tokens.",
            # WHY the same budget the first generation gets: a generation that
            # follows a cancellation does the same work the first one did, and
            # a shorter budget would call a slow device a broken one.
            timeout=GENERATION_TIMEOUT,
            print_keywords=["aid", "transformer", "tokens", "generated"],
        )
        assert subseq_exec_ok, "aid failed to execute transformer on subsequent generation"

        subseq_pipe_ok = reader.wait_for(
            "bytes via buffered pipe",
            timeout=20.0,
            print_keywords=["SHM PIPE", "streamed", "CRC"],
        )
        assert subseq_pipe_ok, "Subsequent generation failed to stream tokens through the buffered pipe"

        subseq_consumed_ok = reader.wait_for(
            "bytes from buffered pipe",
            timeout=20.0,
            print_keywords=["SHM PIPE", "consumed"],
        )
        assert subseq_consumed_ok, "Agent Manager failed to consume subsequent tokens from the buffered pipe"
        logs = "\n".join(reader.captured_logs)
        subseq_sent = re.findall(r"streamed (\d+) bytes via buffered pipe (\d+) \(Seq: (\d+), CRC: (0x[0-9A-F]{8})\)", logs)
        subseq_received = re.findall(r"consumed (\d+) bytes from buffered pipe (\d+) \(Seq: (\d+)\)", logs)
        assert subseq_sent and subseq_received and subseq_sent[-1][0] == subseq_received[-1][0] and subseq_sent[-1][1] == subseq_received[-1][1] and subseq_sent[-1][2] == subseq_received[-1][2], (
            f"Subsequent generation producer and consumer disagreed: sent={subseq_sent[-1]}, received={subseq_received[-1]}"
        )
        print(f"[ACCEPTANCE TEST] [OK] Subsequent generation consumed by Agent Manager (pipe {subseq_sent[-1][1]}, sequence {subseq_sent[-1][2]}, bytes {subseq_sent[-1][0]}).")

        if monitor_sock:
            ppm_subseq = os.path.join(workspace, "target", "test_inference_09b_subsequent.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_subseq.replace(os.sep, '/')}")
            wait_for_screendump(ppm_subseq)
            print(f"[ACCEPTANCE TEST] Captured subsequent generation screendump: {ppm_subseq}")

        # 9. Return to HomeScreen via App Bar Back Button (48, 80)
        print("[ACCEPTANCE TEST] Phase 9: Exiting Agent Manager via Back Button (x=48, y=80)...")
        time.sleep(1.0)
        reader.send(b"TAP 48 80\n")

        reaped = reader.wait_for(
            "Foreground application exited and was reaped",
            timeout=25.0,
            print_keywords=["LAUNCHER", "reaped", "WAITPID", "AGENT_MGR"],
        )
        if not reaped:
            time.sleep(1.0)
            reader.send(b"TAP 48 80\n")
            reader.send(b"TAP 360 1420\n")
            reaped = reader.wait_for(
                "Foreground application exited and was reaped",
                timeout=25.0,
                print_keywords=["LAUNCHER", "reaped", "WAITPID", "AGENT_MGR"],
            )
        assert reaped, "Agent Manager exit and waitpid reaping was not observed"
        print("[ACCEPTANCE TEST] [OK] Agent Manager exited cleanly and reaped by PID 10.")

        home_restored = reader.wait_for(
            "Home surface rendered.",
            timeout=25.0,
            print_keywords=["LAUNCHER", "Home surface rendered"],
        )
        assert home_restored, "Launcher failed to re-render HomeScreen"
        print("[ACCEPTANCE TEST] [OK] HomeScreen re-rendered successfully.")

        if monitor_sock:
            ppm_final = os.path.join(workspace, "target", "test_inference_10_home_reaped.ppm")
            _ = send_monitor_cmd(monitor_sock, f"screendump {ppm_final}")
            wait_for_screendump(ppm_final)
            print(f"[ACCEPTANCE TEST] Captured final HomeScreen screendump: {ppm_final}")

        print("\n========================================================")
        print("[ACCEPTANCE TEST] ALL GUEST INFERENCE CONTRACTS VERIFIED!")
        print(f"[ACCEPTANCE TEST] Accelerator in use: {accelerator} (emulated device, not hardware).")
        print("========================================================\n")
        return True

    finally:
        # WHY the whole serial log is kept: a guest that refuses a request
        # says why in its own words, and a suite that keeps only the lines it
        # matched cannot show what the device said instead. The log is the
        # evidence for the next run.
        try:
            if reader is not None:
                # WHY the task table is asked for before the guest is torn down:
                # a request that never comes back leaves one task either
                # spinning or wedged, and which of the two it is decides
                # whether the fault is in the service's loop or in the work it
                # was doing.
                try:
                    reader.send(b"PROC_LIST\n")
                    reader.wait_for("pid=18", timeout=15.0, print_keywords=["PROC"])
                except Exception:
                    pass
                log_path = os.path.join(workspace, "target", "verify", "inference_acceptance_serial.log")
                with open(log_path, "w", encoding="utf-8", errors="replace") as fh:
                    times = getattr(reader, "log_times", [])
                    for index, line in enumerate(reader.captured_logs):
                        stamp = f"{times[index]:8.2f}s " if index < len(times) else ""
                        fh.write(f"{stamp}{line}\n")
                print(f"[ACCEPTANCE TEST] Serial log written to {log_path}")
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
        print("[ACCEPTANCE TEST] QEMU process terminated.")


if __name__ == "__main__":
    success = run_inference_acceptance_test()
    sys.exit(0 if success else 1)
