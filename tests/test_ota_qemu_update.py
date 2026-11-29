#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The A/B update path on a real virtual disk, with a real QEMU boot.

WHAT THIS SUITE PROVES, and what each proof is made of:

  1. AN UPDATE IS STAGED, IS DURABLE, AND IS THE IMAGE THAT BOOTS. The
     production image is staged into a slot and boots; the development image
     is staged into the other slot and boots; the selection is read again from
     the disk after the reboot and names the same slot, and the image that
     boots then is the same image. The proof is read from the GUEST, not from
     the host's bookkeeping: the production image compiles the console power
     verbs out and refuses them by name, while the development image carries
     them and answers. So one line on the console says which image is really
     running.

  2. AN INTERRUPTED UPDATE LEAVES THE DEVICE ON THE IMAGE IT WAS RUNNING. The
     update tool is killed in the middle of writing the payload -- a power
     loss at a sector boundary -- and the durable state must still name the
     previous generation. The device boots the previous image.

  3. A FAILED TRIAL BOOT ROLLS BACK. The trial slot's boot attempts are spent
     until the policy abandons it, and the next boot is the slot the device
     was running before the update -- the confirmed image, not the trial.

Each scenario runs on its own disk image, so one scenario's interrupted write
cannot damage another scenario's rollback target. The scenarios are kept apart
for that reason and not for tidiness: an interrupted write destroys the bytes
of the slot it was writing, and a rollback onto a destroyed slot is a device
with no bootable slot -- a real failure, and one this suite does not hide by
arranging for it not to happen.

  4. THE GUEST READS THE SAME MEDIA. The running kernel opens the OTA disk on
     the secondary channel, reads the durable metadata with the crate's own
     rules, reports which slot the media's policy selects, and re-hashes the
     selected slot's bytes against the digest in their own header. The guest
     says on its console that the host made the boot decision, because that
     is the truth: the kernel starts after the decision, so it can read and
     attest the media but cannot own the choice.

WHERE THE SELECTION HAPPENS: the boot path (tools/ota_qemu.py) asks the
repository's own durable A/B subsystem which slot may be booted, reads that
slot's bytes back from the disk and verifies them against the digest the media
names, and boots QEMU with exactly those bytes. The x86 BIOS image is produced
by the `bootloader` crate, which owns the MBR stage and does not read an A/B
region, so the slot choice is made by the boot path rather than inside the
guest kernel. That limitation is stated here rather than hidden: a guest
kernel that *chooses* the slot does not exist yet, and the guest's own console
says so on every boot.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "ota_update"
PRODUCTION_IMAGE = ROOT / "target" / "inter-os-bios.img"
DEVELOPMENT_IMAGE = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
DATA_DISK = ROOT / "target" / "inter-os-data-master.img"

BASE_LBA = 2048
SLOT_SECTORS = 32 * 1024

PRODUCTION_ANSWER = "err=REFUSED"
DEVELOPMENT_ANSWER = "System reboot requested"


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def tool(*args: str, expect_success: bool = True):
    return ota_qemu.run_tool(*args, expect_success=expect_success)


def stage(disk: Path, image: Path, version: int,
          crash_after_writes: int | None = None):
    args = [
        "stage", "--disk", str(disk), str(image), str(version),
        "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS),
    ]
    if crash_after_writes is not None:
        args.extend(["--crash-after-writes", str(crash_after_writes)])
    return tool(*args, expect_success=crash_after_writes is None)


def select(disk: Path, name: str) -> ota_qemu.SlotSelection:
    return ota_qemu.select_boot_slot(
        disk, WORK / name, base_lba=BASE_LBA, slot_sectors=SLOT_SECTORS)


def boot_ok(disk: Path) -> None:
    tool("boot-ok", "--disk", str(disk),
         "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS))


def boot_fail(disk: Path) -> str:
    result = tool("boot-fail", "--disk", str(disk),
                  "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS))
    values = ota_qemu.parse_tool_output(result.stdout)
    return values.get("active_slot_after_failure", "")


def boot(disk: Path, selection: ota_qemu.SlotSelection, label: str) -> ota_qemu.BootEvidence:
    log(f"  [BOOT] booting slot {selection.slot} (version {selection.version}, "
        f"status {selection.status})")
    evidence = ota_qemu.boot_slot_image(
        selection.image_path, data_disk=DATA_DISK, ota_disk=disk)
    require(evidence.booted, f"{label}: the guest never printed its boot marker")
    require(evidence.launcher, f"{label}: the guest never presented its launcher")
    log(f"  [BOOT] the guest answered the console: {evidence.probe_answer or 'NOTHING'}")
    return evidence


def expect_answer(evidence: ota_qemu.BootEvidence, expected: str, label: str) -> None:
    require(expected in evidence.probe_answer,
            f"{label}: the guest answered {evidence.probe_answer!r}, expected {expected!r}")


def scenario_update_is_durable(disk: Path) -> None:
    log("\n--- [SCENARIO 1: an update is staged, is durable, and is what boots] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s1_factory.img")
    log(f"  [STATE] boot_slot={factory.slot} version={factory.version} status={factory.status}")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 1 factory")
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 1 factory")
    log("  [OK] the device booted the factory image and the guest itself said so.")
    # The factory boot succeeded, so the slot is confirmed: a rollback target
    # has to be an image the device has seen boot.
    boot_ok(disk)

    stage(disk, DEVELOPMENT_IMAGE, 2)
    updated = select(disk, "s1_updated.img")
    log(f"  [STATE] boot_slot={updated.slot} version={updated.version} status={updated.status}")
    require(updated.version == 2, f"the device did not select the update (version {updated.version})")
    require(updated.slot != factory.slot, "the update was staged into the slot that was running")
    evidence = boot(disk, updated, "scenario 1 update")
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 1 update")
    log("  [OK] the device booted the updated image and the guest itself said so.")
    boot_ok(disk)

    # The next boot reads the selection back from the disk: the update has to
    # be there for the device that boots after this one.
    after_reboot = select(disk, "s1_after_reboot.img")
    log(f"  [STATE] after the reboot: boot_slot={after_reboot.slot} "
        f"version={after_reboot.version} status={after_reboot.status}")
    require(after_reboot.slot == updated.slot and after_reboot.version == 2,
            "the update did not survive the reboot on the disk")
    require(after_reboot.status == "valid",
            f"the successful trial boot was not confirmed on the disk (status {after_reboot.status})")
    evidence = boot(disk, after_reboot, "scenario 1 after reboot")
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 1 after reboot")
    log("  [OK] the update survived the reboot and was still the image that booted.")


def scenario_interrupted_update(disk: Path) -> None:
    log("\n--- [SCENARIO 2: an interrupted update changes nothing] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s2_factory.img")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 2 factory")
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 2 factory")
    boot_ok(disk)

    stage(disk, DEVELOPMENT_IMAGE, 2)
    updated = select(disk, "s2_updated.img")
    require(updated.version == 2, f"the device did not select the update (version {updated.version})")
    evidence = boot(disk, updated, "scenario 2 update")
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 2 update")
    log("  [OK] the update is running.")

    crashed = stage(disk, DEVELOPMENT_IMAGE, 3, crash_after_writes=64)
    log(f"  [CRASH] the update tool ended with exit code {crashed.returncode}: "
        f"{crashed.stderr.strip()}")
    require(crashed.returncode == 70,
            f"the update tool did not stop at the injected power loss: {crashed.returncode}")
    interrupted = select(disk, "s2_interrupted.img")
    log(f"  [STATE] boot_slot={interrupted.slot} version={interrupted.version} "
        f"status={interrupted.status}")
    require(interrupted.version == 2,
            f"an interrupted update changed the selection to version {interrupted.version}")
    require(interrupted.slot == updated.slot,
            "an interrupted update moved the device to another slot")
    evidence = boot(disk, interrupted, "scenario 2 interrupted")
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 2 interrupted")
    log("  [OK] the interrupted update left the device on the image it was running.")


def scenario_rollback(disk: Path) -> None:
    log("\n--- [SCENARIO 3: a failed trial boot rolls back] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s3_factory.img")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 3 factory")
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 3 factory")
    boot_ok(disk)

    stage(disk, DEVELOPMENT_IMAGE, 2)
    trial = select(disk, "s3_trial.img")
    log(f"  [STATE] boot_slot={trial.slot} version={trial.version} status={trial.status}")
    require(trial.version == 2, f"the device did not select the update (version {trial.version})")
    require(trial.status == "testing",
            f"the update did not go onto a trial boot (status {trial.status})")

    for attempt in range(1, 4):
        active = boot_fail(disk)
        log(f"  [FAIL {attempt}] the active slot after the failed boot: {active}")
    rolled_back = select(disk, "s3_rolled_back.img")
    log(f"  [STATE] boot_slot={rolled_back.slot} version={rolled_back.version} "
        f"status={rolled_back.status}")
    require(rolled_back.version == 1,
            f"the rollback did not return to the previous image (version {rolled_back.version})")
    require(rolled_back.slot != trial.slot, "the rollback did not move the device to the other slot")
    require(rolled_back.status == "valid",
            f"the rollback target is not a confirmed image (status {rolled_back.status})")
    evidence = boot(disk, rolled_back, "scenario 3 rollback")
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 3 rollback")
    log("  [OK] the failed trial boot rolled the device back to the previous image.")


def scenario_guest_reads_durable_media(disk: Path) -> None:
    """The running guest reads the A/B media itself, and says what it found.

    WHY THIS SCENARIO EXISTS: the other scenarios prove the host's side of the
    A/B contract -- that the media is durable, that an interrupted update
    changes nothing, that a failed trial rolls back. They prove it by reading
    the disk from the host. This one proves that the guest kernel, running on
    the device, opens the same media, reads the same durable metadata, asks
    the same policy which slot may boot, and re-hashes the selected slot's
    bytes against the digest in its own header.

    WHAT THE GUEST DOES NOT DO, and what its own console line says: it does
    not choose the slot. The boot decision was made before the kernel
    existed, by the host. A guest that claims otherwise would be claiming a
    capability the platform does not have.
    """
    log("\n--- [SCENARIO 4: the guest reads the durable A/B media] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    selection = select(disk, "s4_staged.img")
    require(selection.version == 1, "the device did not select the staged image")
    evidence = boot(disk, selection, "scenario 4 guest read")

    console = evidence.serial_log
    require("[ATA] staging channel:" in console,
            "the guest never found the OTA disk on the secondary channel")
    require("[OTA] durable media:" in console,
            "the guest never reported the durable media's state")
    require("[OTA] the media's policy selects slot" in console,
            "the guest never reported which slot the media's policy selects")
    require("[OTA] the selected slot's bytes match the digest in its own header" in console,
            "the guest did not verify the selected slot's bytes against its header digest")
    require("[OTA] the running image's digest matches the selected slot's digest" in console,
            "the guest did not attest that the image it is running is the image the slot names")
    require("[OTA] device-side slot selection is not implemented" in console,
            "the guest did not say that the host made the boot decision")
    log("  [OK] the guest read the durable media, checked the selected slot's bytes, "
        "attested the running image, and named whose decision booted the device.")


def main() -> int:
    log("=" * 74)
    log("  InterOS Core — A/B OTA update path on a real virtual disk")
    log("=" * 74)
    require(PRODUCTION_IMAGE.exists(),
            f"the production image is missing: {PRODUCTION_IMAGE} "
            f"(build it with `python tools/interos.py build demo`)")
    require(DEVELOPMENT_IMAGE.exists(),
            f"the development image is missing: {DEVELOPMENT_IMAGE} "
            f"(build it with `python tools/interos.py build acceptance-dev`)")
    require(ota_qemu.TOOL.exists(),
            f"the OTA tool is not built: {ota_qemu.TOOL} "
            f"(build it with `cargo build -p ota-qemu-tool`)")

    WORK.mkdir(parents=True, exist_ok=True)
    for stale in WORK.glob("*.img"):
        stale.unlink()

    scenario_update_is_durable(WORK / "update.img")
    scenario_interrupted_update(WORK / "interrupted.img")
    scenario_rollback(WORK / "rollback.img")
    scenario_guest_reads_durable_media(WORK / "guest_read.img")

    log("\n" + "=" * 74)
    log("  A/B OTA update path on a real virtual disk: ALL PASS")
    log("=" * 74)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)
    except ota_qemu.OtaError as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)
