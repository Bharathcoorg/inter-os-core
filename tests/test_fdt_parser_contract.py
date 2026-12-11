#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract tests for single-source FDT parser consolidation and hardening."""

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent
KERNEL_SRC = REPO_ROOT / "kernel" / "src"
HAL_FDT = KERNEL_SRC / "hal" / "fdt.rs"
DRIVERS_FDT = KERNEL_SRC / "drivers" / "fdt.rs"
DRIVERS_MOD = KERNEL_SRC / "drivers" / "mod.rs"


def _find_fdt_parser_structs(kernel_src: Path) -> list[Path]:
    """Return all .rs files under `kernel_src` defining `pub struct FdtParser`."""
    pattern = re.compile(r"\bpub\s+struct\s+FdtParser\b")
    matches: list[Path] = []
    for path in sorted(kernel_src.rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        if pattern.search(text):
            matches.append(path)
    return matches


def _has_bounds_and_overflow_hardening(source: str) -> bool:
    """Verify `source` uses checked arithmetic and explicit bounds/alignment checks."""
    required_markers = (
        "checked_add",
        "OutOfBoundsOffset",
        "MalformedStructure",
        "align_up_4",
        "#[cfg(test)]",
        "fdt_bounds_oversized_property_refused_without_slice_panic",
    )
    return all(marker in source for marker in required_markers)


def test_single_fdt_parser_definition_in_kernel() -> None:
    """WHY: Duplicate FDT parsers previously existed in hal/ and drivers/; only hal/fdt.rs must define FdtParser."""
    matches = _find_fdt_parser_structs(KERNEL_SRC)
    assert matches == [HAL_FDT], (
        f"Expected exactly one `pub struct FdtParser` at {HAL_FDT}, found: {matches}"
    )


def test_duplicate_drivers_fdt_removed() -> None:
    """WHY: Removing kernel/src/drivers/fdt.rs prevents divergent bounds-check fixes across two parsers."""
    assert not DRIVERS_FDT.exists(), f"Duplicate FDT parser must be deleted: {DRIVERS_FDT}"

    drivers_mod_src = DRIVERS_MOD.read_text(encoding="utf-8")
    for forbidden in ("fdt", "DiscoveredDevice", "test_fdt_parser"):
        assert forbidden not in drivers_mod_src, (
            f"kernel/src/drivers/mod.rs must not reference `{forbidden}` after FDT consolidation"
        )


def test_hal_fdt_has_hardened_bounds_checks_and_unit_tests() -> None:
    """WHY: Untrusted DTB headers, offsets, and property lengths must fail closed without overflow or panics."""
    hal_fdt_src = HAL_FDT.read_text(encoding="utf-8")
    shared_fdt_src = (HAL_FDT.parents[3] / "crates" / "interos-fdt" / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "interos_fdt::FdtParser" in hal_fdt_src, (
        "kernel/src/hal/fdt.rs must delegate parsing to shared crates/interos-fdt"
    )
    assert _has_bounds_and_overflow_hardening(hal_fdt_src + "\n" + shared_fdt_src), (
        "kernel/src/hal/fdt.rs + crates/interos-fdt/src/lib.rs is missing required bounds/overflow hardening or unit tests"
    )
    assert "pub struct DiscoveredDevice" in hal_fdt_src, (
        "kernel/src/hal/fdt.rs must preserve DiscoveredDevice functionality"
    )
    assert "pub fn discover_devices(" in hal_fdt_src, (
        "kernel/src/hal/fdt.rs must preserve discover_devices functionality"
    )


def test_contract_helpers_reject_unhardened_and_duplicate_inputs(tmp_path: Path) -> None:
    """WHY: Negative control proving our contract checks catch regressions (duplicate parsers or missing checks)."""
    fake_src = tmp_path / "kernel" / "src"
    (fake_src / "hal").mkdir(parents=True)
    (fake_src / "drivers").mkdir(parents=True)
    (fake_src / "hal" / "fdt.rs").write_text("pub struct FdtParser<'a> { data: &'a [u8] }\n", encoding="utf-8")
    (fake_src / "drivers" / "fdt.rs").write_text("pub struct FdtParser<'a> { data: &'a [u8] }\n", encoding="utf-8")

    dup_matches = _find_fdt_parser_structs(fake_src)
    assert len(dup_matches) == 2, "Negative check must detect duplicate FdtParser definitions"
    assert not _has_bounds_and_overflow_hardening((fake_src / "hal" / "fdt.rs").read_text(encoding="utf-8")), (
        "Negative check must reject an unhardened parser without checked_add or bounds tests"
    )
