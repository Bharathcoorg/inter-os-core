#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification for guest-owned durable A/B OTA journeys.

Runs serially (one QEMU guest at a time) and never runs `build demo`
concurrently. The host (`tools/ota_qemu.py`) acts strictly as a reference and
media writer; the guest kernel owns slot selection, verification, attempt
accounting, trial confirmation, automatic rollback, and anti-rollback floor
enforcement.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "ota_qemu_verify"
BOOT_IMAGE = Path(os.environ.get("INTEROS_KERNEL_IMAGE", str(ROOT / "target" / "inter-os-bios.img")))
PROVISION_IMAGE = Path(
    os.environ.get(
        "INTEROS_PROVISION_IMAGE",
        str(ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"),
    )
)

# Deterministic test publisher seed (never used for production signing).
PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
UNTRUSTED_SEED = "ffeeddccbbaa99887766554433221100f0e1d2c3b4a5968778695a4b3c2d1e0f"

USER_DATA_SENTINEL = b"INTEROS_USER_DATA_PRESERVED_SENTINEL_V1\x00"


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _ota_region_end_lba() -> int:
    # metadata A (1) + metadata B (1) + 2 * (slot header (1) + slot payload)
    return ota_qemu.OTA_BASE_LBA + 2 + 2 * (1 + ota_qemu.OTA_SLOT_SECTORS)


def _write_sector(disk: Path, lba: int, data: bytes) -> None:
    sector = (data + b"\x00" * 512)[:512]
    with open(disk, "r+b") as fh:
        fh.seek(lba * 512)
        fh.write(sector)
        fh.flush()


def _read_sector(disk: Path, lba: int) -> bytes:
    with open(disk, "rb") as fh:
        fh.seek(lba * 512)
        return fh.read(512)


def _make_payload(path: Path, tag: bytes, size: int = 64 * 1024) -> Path:
    data = (tag * ((size // len(tag)) + 1))[:size]
    path.write_bytes(data)
    return path


def _provision_trust_root(data_disk: Path, key_hex: str) -> None:
    log("\n--- [SETUP] Provisioning update publisher trust root on data disk ---")
    prov_img = PROVISION_IMAGE if PROVISION_IMAGE.exists() else BOOT_IMAGE
    log(f"  [PROVISION] using image: {prov_img}")
    evidence = ota_qemu.boot_guest(
        prov_img,
        data_disk=data_disk,
        data_writable=True,
        trust_update_key=key_hex,
    )
    require(evidence.booted, "provisioning boot never reached COM1 online")
    require(
        "[OTA_HOST] TRUSTED" in evidence.trust_answer,
        f"guest did not install update publisher key ({evidence.trust_answer!r}); "
        "provisioning requires a debug-control-plane image "
        "(build with `python tools/interos.py build acceptance-dev`)",
    )
    log("  [OK] Update publisher trust root installed.")


def journey_update_and_reboot(work: Path, data_disk: Path) -> None:
    """1. Update -> reboot -> guest boots the new slot (logs slot, version, digest)."""
    log("\n--- [JOURNEY 1] Update -> reboot -> guest boots the new slot ---")
    ota_disk = ota_qemu.create_raw_disk(work / "j1_ota.img", size_mb=64)
    v1_payload = _make_payload(work / "j1_v1.bin", b"INTEROS_OTA_V1_")
    v2_payload = _make_payload(work / "j1_v2.bin", b"INTEROS_OTA_V2_")

    ota_qemu.stage_image(ota_disk, v1_payload, 1, PUBLISHER_SEED)
    ev1 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev1.booted and ev1.launcher, "v1 boot did not reach launcher")
    require(ev1.ota.selected_slot in ("A", "B"), f"guest did not log selected_slot: {ev1.ota.raw_lines}")
    require(ev1.ota.version == 1, f"expected guest version=1, got {ev1.ota.version}")
    require(bool(ev1.ota.digest), "guest did not log slot digest")
    slot_v1 = ev1.ota.selected_slot

    ota_qemu.stage_image(ota_disk, v2_payload, 2, PUBLISHER_SEED)
    ev2 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev2.booted and ev2.launcher, "v2 trial boot did not reach launcher")
    require(
        ev2.ota.selected_slot in ("A", "B") and ev2.ota.selected_slot != slot_v1,
        f"guest did not switch to inactive slot (v1={slot_v1}, v2={ev2.ota.selected_slot})",
    )
    require(ev2.ota.version == 2, f"expected guest version=2, got {ev2.ota.version}")
    require(bool(ev2.ota.digest), "guest did not log v2 digest")

    # Reboot again and confirm the new slot persists across reboot.
    ev3 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev3.booted and ev3.launcher, "v2 post-reboot boot did not reach launcher")
    require(ev3.ota.selected_slot == ev2.ota.selected_slot, "slot selection did not persist across reboot")
    require(ev3.ota.version == 2, f"expected v2 after reboot, got {ev3.ota.version}")
    log(f"  [OK] Guest booted slot={ev3.ota.selected_slot} version={ev3.ota.version} digest={ev3.ota.digest}")


def journey_failed_trial_automatic_rollback(work: Path, data_disk: Path) -> None:
    """2. Failed / unconfirmed trial update -> automatic rollback to previous slot on next boot."""
    log("\n--- [JOURNEY 2] Failed / unconfirmed trial -> automatic rollback ---")
    ota_disk = ota_qemu.create_raw_disk(work / "j2_ota.img", size_mb=64)
    v1_payload = _make_payload(work / "j2_v1.bin", b"INTEROS_OTA_V1_")
    v2_payload = _make_payload(work / "j2_v2.bin", b"INTEROS_OTA_V2_")

    ota_qemu.stage_image(ota_disk, v1_payload, 1, PUBLISHER_SEED)
    ev1 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev1.booted and ev1.launcher, "v1 baseline boot did not reach launcher")
    slot_v1 = ev1.ota.selected_slot

    ota_qemu.stage_image(ota_disk, v2_payload, 2, PUBLISHER_SEED)
    # Boot without waiting for launcher confirmation milestone (stop_on_boot_only via wait_for_launcher=False)
    # so trial attempts decrement without confirmation until automatic rollback occurs.
    rolled_back = False
    for attempt in range(1, 5):
        ev = ota_qemu.boot_guest(
            BOOT_IMAGE,
            ota_disk=ota_disk,
            data_disk=data_disk,
            wait_for_launcher=False,
        )
        require(ev.booted, f"attempt {attempt} did not reach COM1 online")
        log(f"  [TRIAL {attempt}] selected_slot={ev.ota.selected_slot} version={ev.ota.version} status={ev.ota.status}")
        if ev.ota.selected_slot == slot_v1 and ev.ota.version == 1:
            rolled_back = True
            break

    require(rolled_back, "unconfirmed trial did not automatically roll back to v1 slot")
    log(f"  [OK] Guest automatically rolled back to slot={slot_v1} version=1.")


def journey_interrupted_update_preserves_slot(work: Path, data_disk: Path) -> None:
    """3. Interrupted update -> previous slot preserved and booted."""
    log("\n--- [JOURNEY 3] Interrupted update -> previous slot preserved ---")
    ota_disk = ota_qemu.create_raw_disk(work / "j3_ota.img", size_mb=64)
    v1_payload = _make_payload(work / "j3_v1.bin", b"INTEROS_OTA_V1_")
    v2_payload = _make_payload(work / "j3_v2.bin", b"INTEROS_OTA_V2_", size=128 * 1024)

    ota_qemu.stage_image(ota_disk, v1_payload, 1, PUBLISHER_SEED)
    ev1 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev1.booted and ev1.launcher, "v1 baseline boot did not reach launcher")
    slot_v1 = ev1.ota.selected_slot

    crashed = ota_qemu.stage_image(
        ota_disk, v2_payload, 2, PUBLISHER_SEED, crash_after_writes=64
    )
    require(
        crashed.returncode == 70,
        f"expected simulated power loss exit code 70, got {crashed.returncode}",
    )

    ev_after = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev_after.booted and ev_after.launcher, "boot after interrupted update failed")
    require(ev_after.ota.selected_slot == slot_v1, "interrupted update changed active slot")
    require(ev_after.ota.version == 1, f"expected v1 preserved, got {ev_after.ota.version}")
    log(f"  [OK] Interrupted update preserved slot={slot_v1} version=1.")


def journey_user_data_preserved(work: Path, data_disk: Path) -> None:
    """4. User data preserved across update, rollback, and recovery."""
    log("\n--- [JOURNEY 4] User data preserved across update, rollback, and recovery ---")
    ota_disk = ota_qemu.create_raw_disk(work / "j4_ota.img", size_mb=64)
    v1_payload = _make_payload(work / "j4_v1.bin", b"INTEROS_OTA_V1_")
    v2_payload = _make_payload(work / "j4_v2.bin", b"INTEROS_OTA_V2_")
    v3_payload = _make_payload(work / "j4_v3.bin", b"INTEROS_OTA_V3_", size=128 * 1024)
    sentinel_before_lba = 100
    sentinel_after_lba = _ota_region_end_lba() + 16
    _write_sector(ota_disk, sentinel_before_lba, USER_DATA_SENTINEL)
    _write_sector(ota_disk, sentinel_after_lba, USER_DATA_SENTINEL)

    ota_qemu.stage_image(ota_disk, v1_payload, 1, PUBLISHER_SEED)
    ev1 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev1.booted and ev1.launcher, "v1 boot failed")

    ota_qemu.stage_image(ota_disk, v2_payload, 2, PUBLISHER_SEED)
    ev2 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev2.booted and ev2.launcher, "v2 boot failed")

    crashed = ota_qemu.stage_image(
        ota_disk, v3_payload, 3, PUBLISHER_SEED, crash_after_writes=64
    )
    require(crashed.returncode == 70, "simulated power loss did not trigger")

    ev3 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev3.booted and ev3.launcher, "recovery boot failed")

    before_bytes = _read_sector(ota_disk, sentinel_before_lba)
    after_bytes = _read_sector(ota_disk, sentinel_after_lba)
    require(before_bytes.startswith(USER_DATA_SENTINEL), "user-data region before OTA base was modified")
    require(after_bytes.startswith(USER_DATA_SENTINEL), "user-data region after OTA region was modified")
    log("  [OK] User data preserved byte-for-byte across update, rollback, and recovery.")


def journey_anti_rollback_floor_rejected(work: Path, data_disk: Path) -> None:
    """5. Anti-rollback version floor rejection."""
    log("\n--- [JOURNEY 5] Anti-rollback version floor rejection ---")
    ota_disk = ota_qemu.create_raw_disk(work / "j5_ota.img", size_mb=64)
    v2_payload = _make_payload(work / "j5_v2.bin", b"INTEROS_OTA_V2_")
    v1_payload = _make_payload(work / "j5_v1.bin", b"INTEROS_OTA_V1_")

    ota_qemu.stage_image(ota_disk, v2_payload, 2, PUBLISHER_SEED)
    ev2 = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev2.booted and ev2.launcher, "v2 boot failed")
    require(ev2.ota.version == 2, f"expected version=2, got {ev2.ota.version}")

    # Attempt downgrade to v1: must be rejected.
    downgrade_rejected = False
    try:
        ota_qemu.stage_image(ota_disk, v1_payload, 1, PUBLISHER_SEED)
    except ota_qemu.OtaError:
        downgrade_rejected = True
    require(downgrade_rejected, "anti-rollback floor failed to reject downgrade from v2 to v1")

    ev_after = ota_qemu.boot_guest(BOOT_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(ev_after.booted and ev_after.launcher, "post-rejection boot failed")
    require(ev_after.ota.version == 2, f"version changed after rejected downgrade: {ev_after.ota.version}")
    log("  [OK] Downgrade below version floor was rejected and v2 remained active.")


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU Guest-Owned A/B OTA Verification")
    log("=" * 72)

    if not BOOT_IMAGE.exists():
        log(f"[FAIL] Boot image missing: {BOOT_IMAGE} (build with `python tools/interos.py build demo`)")
        return 1
    if not ota_qemu.TOOL.exists():
        log(f"[FAIL] OTA tool missing: {ota_qemu.TOOL} (build with `cargo build -p ota-qemu-tool`)")
        return 1
    try:
        qemu_bin = ota_qemu.find_qemu()
    except ota_qemu.OtaError as exc:
        log(f"[BLOCKED] {exc}")
        return 2

    log(f"QEMU:       {qemu_bin}")
    log(f"Boot image: {BOOT_IMAGE}")

    WORK.mkdir(parents=True, exist_ok=True)
    for stale in WORK.glob("*.img"):
        stale.unlink()

    data_disk = ota_qemu.create_raw_disk(WORK / "device_data.img", size_mb=64)
    key_hex = ota_qemu.publisher_key(PUBLISHER_SEED)
    _provision_trust_root(data_disk, key_hex)

    journey_update_and_reboot(WORK, data_disk)
    journey_failed_trial_automatic_rollback(WORK, data_disk)
    journey_interrupted_update_preserves_slot(WORK, data_disk)
    journey_user_data_preserved(WORK, data_disk)
    journey_anti_rollback_floor_rejected(WORK, data_disk)

    log("\n" + "=" * 72)
    log("  Live QEMU Guest-Owned A/B OTA Verification: ALL PASS")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)
