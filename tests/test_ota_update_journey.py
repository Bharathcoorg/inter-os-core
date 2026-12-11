#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""OTA update journey verification (deterministic disk/host-reference + live QEMU CLI).

When executed under pytest (`python tests/run_all_contracts.py` or `pytest`),
this suite exercises all 5 OTA journeys against real temporary virtual disk
images using `tools/ota_qemu.py` (as reference & media writer only) and
`ota-qemu-tool`, without spawning concurrent QEMU processes.

When invoked directly with `--live` (`python tests/test_ota_update_journey.py --live`),
it delegates to `tests/verify_ota_qemu.py` to execute the full serial live-QEMU
guest-owned OTA journeys.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
BASE_LBA = ota_qemu.OTA_BASE_LBA
SLOT_SECTORS = ota_qemu.OTA_SLOT_SECTORS
USER_DATA_SENTINEL = b"INTEROS_USER_DATA_SENTINEL_V1\x00"


def _ensure_ota_tool() -> None:
    if ota_qemu.TOOL.exists():
        return
    res = subprocess.run(
        ["cargo", "build", "-p", "ota-qemu-tool"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert res.returncode == 0, f"failed to build ota-qemu-tool: {res.stderr}"


def _make_payload(path: Path, tag: bytes, size: int = 8192) -> Path:
    data = (tag * ((size // len(tag)) + 1))[:size]
    path.write_bytes(data)
    return path


def _boot_ok(disk: Path) -> None:
    ota_qemu.run_tool(
        "boot-ok",
        "--disk", str(disk),
        "--base", str(BASE_LBA),
        "--slot-sectors", str(SLOT_SECTORS),
    )


def _boot_fail(disk: Path) -> str:
    res = ota_qemu.run_tool(
        "boot-fail",
        "--disk", str(disk),
        "--base", str(BASE_LBA),
        "--slot-sectors", str(SLOT_SECTORS),
    )
    vals = ota_qemu.parse_tool_output(res.stdout)
    return vals.get("active_slot_after_failure", "")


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


def test_host_helper_is_reference_and_media_writer_only():
    """Host helper never selects a boot slot and parses guest [OTA] logs accurately."""
    src = (ROOT / "tools" / "ota_qemu.py").read_text(encoding="utf-8")
    assert "def select_boot_slot(" not in src, "host helper must not select boot slots"
    assert "def boot_slot_image(" not in src, "host helper must not boot host-selected slot images"
    assert '"select"' not in src, "host helper must not invoke ota-qemu-tool select"
    assert "OTA_BASE_LBA = 2048" in src
    assert "OTA_SLOT_SECTORS = 48 * 1024" in src

    sample_log = "\n".join([
        "[OTA] selected_slot=B version=2 digest=" + ("a" * 64) + " status=testing tries_left=2",
        "[OTA] rollback from_slot=B to_slot=A reason=attempts_exhausted",
        "[OTA] refused_slot=B refusal=version below floor",
        "[OTA] confirmed_slot=A version=1 digest=" + ("b" * 64) + " status=valid",
        "[OTA] running_image_matches=true",
    ])
    obs = ota_qemu.parse_guest_ota_log(sample_log)
    assert obs.selected_slot == "B"
    assert obs.version == 2
    assert obs.digest == "a" * 64
    assert obs.status == "valid"
    assert obs.attempts_left == 2
    assert obs.rolled_back is True
    assert obs.rollback_from == "B"
    assert obs.rollback_to == "A"
    assert obs.rollback_reason == "attempts_exhausted"
    assert obs.confirmed is True
    assert obs.confirmed_slot == "A"
    assert obs.running_image_matches == "true"
    assert len(obs.refused_reasons) == 1

    verify_src = (ROOT / "tests" / "verify_ota_qemu.py").read_text(encoding="utf-8")
    for fn_name in (
        "journey_update_and_reboot",
        "journey_failed_trial_automatic_rollback",
        "journey_interrupted_update_preserves_slot",
        "journey_user_data_preserved",
        "journey_anti_rollback_floor_rejected",
    ):
        assert f"def {fn_name}(" in verify_src, f"missing {fn_name} in verify_ota_qemu.py"


def test_journey_1_update_reboot_boots_new_slot(tmp_path: Path):
    """1. Update -> reboot -> new slot is active with new version and digest."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_j1.img", size_mb=64)
    img_v1 = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")
    img_v2 = _make_payload(tmp_path / "v2.bin", b"INTEROS_V2_")

    res1 = ota_qemu.stage_image(disk, img_v1, 1, PUBLISHER_SEED)
    vals1 = ota_qemu.parse_tool_output(res1.stdout)
    slot1 = vals1["staged_slot"]
    _boot_ok(disk)

    res2 = ota_qemu.stage_image(disk, img_v2, 2, PUBLISHER_SEED)
    vals2 = ota_qemu.parse_tool_output(res2.stdout)
    slot2 = vals2["staged_slot"]
    pkg_digest2 = vals2["package_digest"]
    assert slot2 != slot1, "update must stage into the inactive slot"
    assert vals2["digest"] == hashlib.sha256(img_v2.read_bytes()).hexdigest()

    ref = ota_qemu.read_reference_state(disk)
    assert ref.active_slot == slot2
    meta2 = ref.slot(slot2)
    assert meta2 is not None
    assert meta2.version == 2
    assert meta2.status == "testing"
    assert meta2.boot_tries_left > 0
    assert meta2.digest == pkg_digest2

    _boot_ok(disk)
    ref_after = ota_qemu.read_reference_state(disk)
    assert ref_after.active_slot == slot2
    assert ref_after.slot(slot2).status == "valid"


def test_journey_2_failed_trial_rolls_back_to_previous_slot(tmp_path: Path):
    """2. Failed / unconfirmed trial update -> automatic rollback to previous slot."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_j2.img", size_mb=64)
    img_v1 = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")
    img_v2 = _make_payload(tmp_path / "v2.bin", b"INTEROS_V2_")

    res1 = ota_qemu.stage_image(disk, img_v1, 1, PUBLISHER_SEED)
    slot1 = ota_qemu.parse_tool_output(res1.stdout)["staged_slot"]
    _boot_ok(disk)

    res2 = ota_qemu.stage_image(disk, img_v2, 2, PUBLISHER_SEED)
    slot2 = ota_qemu.parse_tool_output(res2.stdout)["staged_slot"]
    assert slot2 != slot1

    for _ in range(3):
        _boot_fail(disk)

    ref = ota_qemu.read_reference_state(disk)
    assert ref.active_slot == slot1, f"expected rollback to {slot1}, got {ref.active_slot}"
    assert ref.slot(slot1).version == 1
    assert ref.slot(slot1).status == "valid"


def test_journey_3_interrupted_update_preserves_previous_slot(tmp_path: Path):
    """3. Interrupted update -> previous slot preserved and remains bootable."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_j3.img", size_mb=64)
    img_v1 = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")
    img_v2 = _make_payload(tmp_path / "v2.bin", b"INTEROS_V2_")
    img_v3 = _make_payload(tmp_path / "v3.bin", b"INTEROS_V3_", size=128 * 1024)

    ota_qemu.stage_image(disk, img_v1, 1, PUBLISHER_SEED)
    _boot_ok(disk)

    res2 = ota_qemu.stage_image(disk, img_v2, 2, PUBLISHER_SEED)
    slot2 = ota_qemu.parse_tool_output(res2.stdout)["staged_slot"]
    _boot_ok(disk)

    crashed = ota_qemu.stage_image(disk, img_v3, 3, PUBLISHER_SEED, crash_after_writes=64)
    assert crashed.returncode == 70, f"expected exit 70 on simulated crash, got {crashed.returncode}"

    ref = ota_qemu.read_reference_state(disk)
    assert ref.active_slot == slot2
    assert ref.slot(slot2).version == 2
    assert ref.slot(slot2).status == "valid"


def test_journey_4_user_data_preserved_across_update_rollback_and_recovery(tmp_path: Path):
    """4. User data outside OTA region is preserved across update, rollback, and recovery."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_j4.img", size_mb=64)
    ota_end_lba = BASE_LBA + 2 + 2 * (1 + SLOT_SECTORS)
    sentinel_lbas = [0, 100, BASE_LBA - 1, ota_end_lba, ota_end_lba + 16]
    for lba in sentinel_lbas:
        _write_sector(disk, lba, USER_DATA_SENTINEL + f"_LBA_{lba}".encode())

    img_v1 = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")
    img_v2 = _make_payload(tmp_path / "v2.bin", b"INTEROS_V2_")
    img_v3 = _make_payload(tmp_path / "v3.bin", b"INTEROS_V3_", size=128 * 1024)

    ota_qemu.stage_image(disk, img_v1, 1, PUBLISHER_SEED)
    _boot_ok(disk)
    ota_qemu.stage_image(disk, img_v2, 2, PUBLISHER_SEED)
    for _ in range(3):
        _boot_fail(disk)
    crashed = ota_qemu.stage_image(disk, img_v3, 3, PUBLISHER_SEED, crash_after_writes=64)
    assert crashed.returncode == 70

    for lba in sentinel_lbas:
        expected_prefix = USER_DATA_SENTINEL + f"_LBA_{lba}".encode()
        observed = _read_sector(disk, lba)
        assert observed.startswith(expected_prefix), f"user-data sector LBA {lba} was modified"


def test_journey_5_anti_rollback_version_floor_rejected(tmp_path: Path):
    """5. Anti-rollback version floor rejects downgrade below accepted version."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_j5.img", size_mb=64)
    img_v2 = _make_payload(tmp_path / "v2.bin", b"INTEROS_V2_")
    img_v1 = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")

    res2 = ota_qemu.stage_image(disk, img_v2, 2, PUBLISHER_SEED)
    slot2 = ota_qemu.parse_tool_output(res2.stdout)["staged_slot"]
    _boot_ok(disk)

    res_downgrade = ota_qemu.run_tool(
        "stage",
        "--disk", str(disk),
        str(img_v1),
        "1",
        "--sign-seed", PUBLISHER_SEED,
        "--base", str(BASE_LBA),
        "--slot-sectors", str(SLOT_SECTORS),
        expect_success=False,
    )
    assert res_downgrade.returncode != 0, "downgrade below version floor must be rejected"

    ref = ota_qemu.read_reference_state(disk)
    assert ref.active_slot == slot2
    assert ref.slot(slot2).version == 2
    assert ref.slot(slot2).status == "valid"


def test_unsigned_update_rejected(tmp_path: Path):
    """Unsigned update packages are refused by the media writer."""
    _ensure_ota_tool()
    disk = ota_qemu.create_raw_disk(tmp_path / "ota_unsigned.img", size_mb=64)
    img = _make_payload(tmp_path / "v1.bin", b"INTEROS_V1_")
    res = ota_qemu.run_tool(
        "stage",
        "--disk", str(disk),
        str(img),
        "1",
        "--base", str(BASE_LBA),
        "--slot-sectors", str(SLOT_SECTORS),
        expect_success=False,
    )
    assert res.returncode != 0


if __name__ == "__main__":
    if "--live" in sys.argv:
        import verify_ota_qemu
        sys.exit(verify_ota_qemu.main())
    import pytest
    sys.exit(pytest.main([__file__, "-v"]))
