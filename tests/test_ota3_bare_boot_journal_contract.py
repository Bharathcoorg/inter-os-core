#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""OTA3 bare-boot contract: the self-test gates on journal capacity, not device binding.

WHY this file exists: the OTA3 boot self-test (kernel-aarch64/src/main.rs) used
to equate "a block device is bound" with "the journal can accept commits". On
QEMU `virt` without a data disk `bind_journal_device` binds the unpopulated
SDHCI stub, which reports zero sectors — the documented expected state
(kernel-aarch64/src/storage.rs) — so the durable arm ran, the commit answered
`Unavailable` (the journal's tail reservation cannot fit on a 0-sector device),
and the kernel PANICKED on every bare QEMU boot (~4 s in, at the self-test's
first durable commit), killing the guest before the lock screen. Two
acceptance lanes failed on it; the commit's own QEMU verification used real
media (`-drive virtio-blk`), so the bare-boot environment was never covered.

The fix: kernel-core's persistent.rs answers what the bound device can do for
the journal — `journal_commit_capacity` / `journal_committable`, the threshold
derived from the pinned layout constants (SLOT_SECTORS * TOTAL_SLOT_COUNT, plus
the one sector `slot_base` requires above the region) — and the self-test gates
every durable arm (provision, journey, withdrawal) on it. A device that cannot
hold a journal takes the RAM-only arm with an honest line; a device that can
still fails closed (the fail-closed panic is kept, now gated on capacity).

These contracts are static on purpose (the style of
tests/test_compositor_focus_occlusion_arch_contract.py): they are the gate that
holds when nobody has a device in front of them, and they pin the shape whose
conflation caused the regression. The OTA3 self-test logic itself is not
unit-testable in kernel-aarch64 (it is the boot flow), so the behaviour lives
in kernel-core's own suite (the bound-but-empty verdict, executed by cargo
test) and in the journeys: the bare-boot serial capture (no PANIC; the boot
reaches "Boot presentation complete; lock screen is now guest-owned"; the
RAM-only line is on the console) and tests/verify_aarch64_ota_qemu.py's
durable-arm journey on a real 64 MiB scratch disk.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MAIN = ROOT / "kernel-aarch64" / "src" / "main.rs"
PERSISTENT = ROOT / "kernel-aarch64" / "kernel-core" / "src" / "storage" / "persistent.rs"

# The OTA3 section of the boot self-test, bounded by its console banner and
# the next numbered section.
OTA3_START = "--- [Testing Ring-3 OTA Admission & Staging (interos-ota path)] ---"
OTA3_END = "// 27. Sovereign Audio Architecture"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _ota3_section() -> str:
    text = _read(MAIN)
    start = text.index(OTA3_START)
    end = text.index(OTA3_END, start)
    return text[start:end]


def _item_slice(text: str, header: str) -> str:
    """Returns the source of one top-level item, up to the next top-level
    item boundary (the extraction tests/test_compositor_focus_occlusion_arch_contract.py
    does for methods, at module level)."""
    start = text.index(header)
    rest = text[start + len(header) :]
    match = re.search(r"\n(?:pub )?(?:fn |enum |struct |const |static |impl |mod )", rest)
    assert match, f"{header!r} has no closing item boundary"
    return rest[: match.start()]


def test_the_kernel_core_answers_what_the_bound_device_can_do_for_the_journal():
    """The capacity verdict lives beside `is_block_device_bound` in the module
    that owns the journal layout, and the predicate is the boolean answer to
    "can the journal accept commits on the bound device"."""
    text = _read(PERSISTENT)
    assert "pub fn is_block_device_bound" in text
    assert "pub fn journal_committable" in text, (
        "persistent.rs lost the journal_committable() predicate; the OTA3 "
        "self-test gates its durable arm on the capacity verdict"
    )
    assert "pub fn journal_commit_capacity" in text
    verdict = _item_slice(text, "pub enum JournalCommitCapacity")
    for variant in ("NoDevice", "TooSmall", "Committable"):
        assert variant in verdict, f"JournalCommitCapacity lost its {variant} variant"
    committable = _item_slice(text, "pub fn journal_committable")
    assert "JournalCommitCapacity::Committable" in committable, (
        "journal_committable() no longer answers the Committable verdict"
    )


def test_the_committability_threshold_is_derived_not_restated():
    """The gate's threshold cites the journal's own reservation; neither the
    gate nor the self-test section invents the sector count. A number
    restated outside persistent.rs is how a bare-boot gate drifts from the
    layout it describes — the conflation this regression turned on."""
    text = _read(PERSISTENT)
    capacity = _item_slice(text, "fn journal_capacity_on")
    assert "journal_reserved()" in capacity, (
        "journal_capacity_on no longer derives the threshold from the "
        "journal's reservation"
    )
    assert "sector_count()" in capacity
    section = _ota3_section()
    for literal in ("3328", "3329"):
        assert literal not in section, (
            f"the OTA3 section restates the journal reservation as {literal}; "
            "the threshold must come from kernel-core's derived verdict"
        )


def test_the_self_test_gates_every_durable_arm_on_capacity_not_binding():
    """The regression's shape, pinned: the OTA3 section no longer gates on
    bare `journal_bound` (a device IS bound on a bare QEMU boot — the
    unpopulated 0-sector SDHCI stub), and every durable arm — the registry
    commit, the PQ-root commit inside the journey, the withdrawal — is gated
    on the capacity verdict. The fail-closed panic stays for devices that can
    hold a journal, and the RAM-only fallback with its honest bound-but-too-
    small line exists for devices that cannot."""
    section = _ota3_section()
    assert "if journal_bound" not in section and "!journal_bound" not in section, (
        "the OTA3 section gates on bare device binding again; on a bare QEMU "
        "boot a device IS bound (the 0-sector SDHCI stub) and the durable arm "
        "panics the boot"
    )
    assert "journal_commit_capacity" in section
    assert "JournalCommitCapacity::Committable" in section
    # The verdict is queried before the first durable use of it.
    assert section.index("journal_commit_capacity") < section.index(
        "provision_update_key_durable"
    )
    # The fail-closed premise on real media is kept: both durable panics still
    # exist (they only run on a device that can hold a journal).
    assert "the journal refused the self-test registry commit" in section
    assert "the self-test post-quantum root must provision" in section
    # The journey's unavailable answer is gated on the same verdict.
    assert "if !journal_committable" in section
    # The RAM-only fallback arms exist, with the honest bound-but-too-small
    # line carrying the device's real size.
    assert "provision_update_key(&ring3_pubkey)" in section
    assert "too small to hold a journal region" in section
    assert "withdraw_update_key_durable" in section
    assert "trust registry withdrawn after self-test (RAM-only" in section


def test_the_kernel_unit_pins_exist():
    """The bound-but-empty verdict is pinned in kernel-core's own suite
    (executed by cargo test); keep the names."""
    text = _read(PERSISTENT)
    assert "fn a_bound_but_empty_device_is_not_journal_committable" in text
    assert (
        "fn the_journal_committability_threshold_is_the_reservation_plus_one" in text
    )


def main() -> None:
    test_the_kernel_core_answers_what_the_bound_device_can_do_for_the_journal()
    test_the_committability_threshold_is_derived_not_restated()
    test_the_self_test_gates_every_durable_arm_on_capacity_not_binding()
    test_the_kernel_unit_pins_exist()
    print("OTA3 bare-boot journal-capacity contract: PASS")


if __name__ == "__main__":
    main()