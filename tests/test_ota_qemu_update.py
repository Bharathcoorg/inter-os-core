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

BASE_LBA = 2048
SLOT_SECTORS = 48 * 1024

PRODUCTION_ANSWER = "err=REFUSED"
DEVELOPMENT_ANSWER = "System reboot requested"

# The publisher's Ed25519 seed, and a second one that the device never
# trusts.
#
# WHY A FIXED SEED: the journey has to sign the same package on every run, so
# that the trust root the owner installs and the signature on the media are
# about the same publisher. The seed is a test value that belongs to no real
# publisher and grants nothing outside this suite.
PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
UNTRUSTED_SEED = "ffeeddccbbaa99887766554433221100f0e1d2c3b4a5968778695a4b3c2d1e0f"


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def tool(*args: str, expect_success: bool = True):
    return ota_qemu.run_tool(*args, expect_success=expect_success)


def stage(disk: Path, image: Path, version: int,
          crash_after_writes: int | None = None, seed: str = PUBLISHER_SEED):
    args = [
        "stage", "--disk", str(disk), str(image), str(version),
        "--sign-seed", seed,
        "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS),
    ]
    if crash_after_writes is not None:
        args.extend(["--crash-after-writes", str(crash_after_writes)])
    return tool(*args, expect_success=crash_after_writes is None)


class SlotSelection:
    def __init__(self, slot: str, version: int, status: str, image_path: Path) -> None:
        self.slot = slot
        self.version = version
        self.status = status
        self.image_path = image_path


def select(disk: Path, name: str) -> SlotSelection:
    out_img = WORK / name
    result = tool(
        "select",
        "--disk",
        str(disk),
        str(out_img),
        "--base",
        str(BASE_LBA),
        "--slot-sectors",
        str(SLOT_SECTORS),
    )
    values = ota_qemu.parse_tool_output(result.stdout)
    return SlotSelection(
        slot=values.get("boot_slot", values.get("selected_slot", "")),
        version=int(values.get("version", "0")),
        status=values.get("status", ""),
        image_path=out_img,
    )


def boot_ok(disk: Path) -> None:
    tool("boot-ok", "--disk", str(disk),
         "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS))


def boot_fail(disk: Path) -> str:
    result = tool("boot-fail", "--disk", str(disk),
                  "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS))
    values = ota_qemu.parse_tool_output(result.stdout)
    return values.get("active_slot_after_failure", "")


def boot(disk: Path, selection: SlotSelection, label: str,
         data_disk: Path | None = None, data_writable: bool = False,
         trust_update_key: str | None = None) -> ota_qemu.BootEvidence:
    log(f"  [BOOT] booting slot {selection.slot} (version {selection.version}, "
        f"status {selection.status})")
    evidence = ota_qemu.boot_guest(
        selection.image_path,
        ota_disk=disk,
        data_disk=data_disk,
        ota_writable=False,
        data_writable=data_writable,
        trust_update_key=trust_update_key,
        serial_commands=["REBOOT"],
    )
    require(evidence.booted, f"{label}: the guest never printed its boot marker")
    require(evidence.launcher, f"{label}: the guest never presented its launcher")
    for line in evidence.serial_log.splitlines():
        if PRODUCTION_ANSWER in line or DEVELOPMENT_ANSWER in line:
            evidence.probe_answer = line.strip()
    log(f"  [BOOT] the guest answered the console: {evidence.probe_answer or 'NOTHING'}")
    return evidence


def expect_answer(evidence: ota_qemu.BootEvidence, expected: str, label: str) -> None:
    require(expected in evidence.probe_answer,
            f"{label}: the guest answered {evidence.probe_answer!r}, expected {expected!r}")


def publisher_key(seed: str) -> str:
    """The public key a publisher seed signs with."""
    values = ota_qemu.parse_tool_output(
        tool("pubkey", "--sign-seed", seed).stdout)
    return values.get("publisher_key", "")


def create_data_disk(path: Path, size_mb: int = 64) -> None:
    """A blank disk for the device's own storage.

    WHY THE JOURNEY HAS ITS OWN DISK: the owner installs the update publisher
    key into the journal on the device's data disk, and a verification run
    must not write to the shared master image.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as handle:
        handle.seek(size_mb * 1024 * 1024 - 1)
        handle.write(b"\0")


def provision_update_trust_root(data_disk: Path, key_hex: str) -> None:
    """Installs the update publisher key on the device, as the owner would.

    WHY THE OWNER DOES THIS: the device decides whether an update package is
    acceptable, and that decision is against a trust root the owner
    installed. The console is the channel the owner holds, exactly as it is
    for the application publisher roots.
    """
    log("\n--- [PROVISIONING: the owner installs the update publisher key] ---")
    evidence = ota_qemu.boot_guest(
        DEVELOPMENT_IMAGE,
        data_disk=data_disk,
        data_writable=True,
        trust_update_key=key_hex,
    )
    require("[OTA_HOST] TRUSTED" in evidence.trust_answer,
            f"the device did not install the update publisher key: {evidence.trust_answer!r}")
    log("  [OK] the device installed the update publisher key.")


def scenario_update_is_durable(disk: Path, data_disk: Path) -> None:
    log("\n--- [SCENARIO 1: an update is staged, is durable, and is what boots] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s1_factory.img")
    log(f"  [STATE] boot_slot={factory.slot} version={factory.version} status={factory.status}")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 1 factory", data_disk=data_disk)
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
    evidence = boot(disk, updated, "scenario 1 update", data_disk=data_disk)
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
    evidence = boot(disk, after_reboot, "scenario 1 after reboot", data_disk=data_disk)
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 1 after reboot")
    log("  [OK] the update survived the reboot and was still the image that booted.")


def scenario_interrupted_update(disk: Path, data_disk: Path) -> None:
    log("\n--- [SCENARIO 2: an interrupted update changes nothing] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s2_factory.img")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 2 factory", data_disk=data_disk)
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 2 factory")
    boot_ok(disk)

    stage(disk, DEVELOPMENT_IMAGE, 2)
    updated = select(disk, "s2_updated.img")
    require(updated.version == 2, f"the device did not select the update (version {updated.version})")
    evidence = boot(disk, updated, "scenario 2 update", data_disk=data_disk)
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 2 update")
    log("  [OK] the update is running.")

    # WHY THE TRIAL IS RESOLVED HERE, ON THE HOST, BEFORE THE NEXT STAGE:
    # since the forward-only commit rule (16b0563a) the guest commits only
    # sealed (device-key) records, and on unsealed media the guest boot
    # stage runs in read-back mode and commits nothing -- so the v2 trial
    # booted above stays open on the media, and the staging engine preserves
    # the only rollback slot until the trial is resolved: it refuses the
    # next stage while one is open. The host tool holds no device key and
    # writes unsealed records by design, so the host is the writer that can
    # resolve the trial on this media: record the successful v2 boot now
    # (scenario 1 does the same after its trial boot). The scenario's intent
    # is preserved -- an interrupted update (the v3 stage below, killed
    # mid-write) still leaves the device on the image it was running (v2) --
    # and no assertion below is weakened: the crash must still stop the tool
    # at the injected power loss, the durable state must still name v2 on
    # the same slot, and the device must still boot the image it was
    # running.
    boot_ok(disk)
    log("  [OK] the running update is confirmed on the media (host-side trial resolution).")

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
    evidence = boot(disk, interrupted, "scenario 2 interrupted", data_disk=data_disk)
    expect_answer(evidence, DEVELOPMENT_ANSWER, "scenario 2 interrupted")
    log("  [OK] the interrupted update left the device on the image it was running.")


def scenario_rollback(disk: Path, data_disk: Path) -> None:
    log("\n--- [SCENARIO 3: a failed trial boot rolls back] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1)
    factory = select(disk, "s3_factory.img")
    require(factory.version == 1, "the device did not select the staged factory image")
    evidence = boot(disk, factory, "scenario 3 factory", data_disk=data_disk)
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
    evidence = boot(disk, rolled_back, "scenario 3 rollback", data_disk=data_disk)
    expect_answer(evidence, PRODUCTION_ANSWER, "scenario 3 rollback")
    log("  [OK] the failed trial boot rolled the device back to the previous image.")


def ota_lines(console: str) -> str:
    """The lines the guest printed about the update media."""
    return "\n".join(line for line in console.splitlines()
                     if "[OTA]" in line or "[ATA]" in line or "[TRUST]" in line)


def scenario_guest_reads_durable_media(disk: Path, data_disk: Path) -> None:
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
    evidence = boot(disk, selection, "scenario 4 guest read", data_disk=data_disk)

    console = evidence.serial_log
    require("[ATA] staging channel:" in console,
            "the guest never found the OTA disk on the secondary channel")
    require("[OTA] selected_slot=" in console,
            "the guest never reported which slot its policy selected:\n" + ota_lines(console))
    require(evidence.ota.selected_slot in ("A", "B"),
            f"the guest did not select a valid boot slot: {evidence.ota.selected_slot!r}")
    require(evidence.ota.running_image_matches == "true",
            "the guest did not attest that the running image digest matches the signed package:\n"
            + ota_lines(console))
    require("[OTA] bios_mbr_stage=bootloader_0_11_single_elf guest_boot_stage=active" in console,
            "the guest did not report the honest boot stage boundary:\n" + ota_lines(console))
    log("  [OK] the guest read the durable media, selected and verified the signed slot, "
        "attested the running image, and reported the boot stage boundary.")


def scenario_untrusted_publisher_is_refused(disk: Path, data_disk: Path) -> None:
    """A package from a publisher the device does not trust is refused.

    WHY THIS SCENARIO EXISTS: the signature on a package says who wrote it,
    but a signature alone is not trust. The device accepts an update package
    only when its publisher is a root the owner installed. So this scenario
    stages a correctly signed package from a publisher nobody installed, and
    the guest has to refuse it in its own words.
    """
    log("\n--- [SCENARIO 5: an update from an untrusted publisher is refused] ---")
    log(f"[SETUP] disk: {disk}")
    stage(disk, PRODUCTION_IMAGE, 1, seed=UNTRUSTED_SEED)
    selection = select(disk, "s5_untrusted.img")
    require(selection.version == 1, "the device did not select the staged image")

    # The host side refuses it too, when the owner pins a publisher: the tool
    # is not a second authority, but it must not hand the device an image
    # whose publisher is not the one the owner named.
    pinned = tool(
        "select", "--disk", str(disk), str(WORK / "s5_pinned.img"),
        "--base", str(BASE_LBA), "--slot-sectors", str(SLOT_SECTORS),
        "--publisher-key", publisher_key(PUBLISHER_SEED),
        expect_success=False)
    require(pinned.returncode != 0,
            "the tool handed over an image from a publisher the owner did not name")
    log(f"  [OK] the tool refused the package: {pinned.stderr.strip()}")

    evidence = boot(disk, selection, "scenario 5 untrusted publisher",
                    data_disk=data_disk)

    console = evidence.serial_log
    require(
        "status=no_bootable_slot" in console
        or "[OTA] refused_slot=" in console
        or "does not trust that publisher for updates" in console,
        "the guest accepted an update package from an untrusted publisher:\n"
        + ota_lines(console),
    )
    log("  [OK] the guest refused the package from the untrusted publisher.")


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

    # The device's own data disk, and the update publisher root the owner
    # installs on it before any update is considered.
    data_disk = WORK / "device_data.img"
    create_data_disk(data_disk)
    trusted_publisher = publisher_key(PUBLISHER_SEED)
    require(trusted_publisher, "the OTA tool did not report the publisher key")
    log(f"[SETUP] the device's data disk: {data_disk}")
    log(f"[SETUP] the trusted update publisher key: {trusted_publisher}")
    provision_update_trust_root(data_disk, trusted_publisher)

    scenario_update_is_durable(WORK / "update.img", data_disk)
    scenario_interrupted_update(WORK / "interrupted.img", data_disk)
    scenario_rollback(WORK / "rollback.img", data_disk)
    scenario_guest_reads_durable_media(WORK / "guest_read.img", data_disk)
    scenario_untrusted_publisher_is_refused(WORK / "untrusted.img", data_disk)

    # WHY THE TWO CATALOGUED EVIDENCE IMAGES STAY, AND THE REST IS PRUNED:
    # the acceptance lane's catalogue entry for this journey names
    # target/ota_update/update.img and target/ota_update/device_data.img as
    # the journey's evidence, and the lane fails a journey that exits 0
    # without the artifacts it is catalogued to produce -- an exit code is a
    # claim, the artifacts are the evidence. update.img is scenario 1's
    # durable media (the update that was staged, confirmed, and survived the
    # reboot), and device_data.img is the device's data disk carrying the
    # owner-installed update publisher root; both are regenerated by this
    # run and both are evidence of it. Everything else in WORK is this run's
    # scratch -- the extracted boot images and the other scenarios' disks --
    # and pruning it is what this cleanup was always for: a passed journey
    # must not accumulate temporary images (c253c2e3).
    evidence = {WORK / "update.img", WORK / "device_data.img"}
    for disposable in WORK.glob("*.img"):
        if disposable in evidence:
            continue
        try:
            disposable.unlink()
        except OSError:
            pass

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
