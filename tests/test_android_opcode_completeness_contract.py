# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Dalvik VM Bytecode Matrix Completeness & Mark-and-Sweep GC Contract Tests.

Verifies:
1. Dalvik opcode additions in the DEX specification (lit8, lit16, moves,
   switches, throw) as declared by the LIVE parser
   crates/interos-android-format/src/dex.rs.

REMOVED PINS (ACR-05 audit remediation): the runtime execution-branch pins
(`OP_ADD_INT_LIT8 | OP_RSUB_INT_LIT8 | ...`, `OP_MOVE_FROM16 =>`,
`OP_THROW =>`, ...) and the mark-and-sweep garbage-collector pins
(`gc_mark_and_sweep`, `gc_cycles`, `gc_reclaimed_objects`,
`gc_total_pause_ticks`) tracked the kernel Ring-0
`compat::android/runtime.rs` copy. That copy was unreachable -- no kernel
path ever called into it -- and was removed as dead code; the kernel keeps
only the APK signing verifier (see test_android_ring3_acceptance.py).
Their live subject is the bounded interpreter in
crates/interos-acr/src/runtime.rs, which carries uncommitted
work-in-progress changes and is therefore off-limits for new pins in this
change; the interpreter is covered by that crate's own 293-test suite.

Note on the opcode matrix (ACR-05 observation, adjudicated): the removed
Ring-0 `dex.rs` and the live Ring-3 parser were independent declarations
of the same matrix. Every constant pinned below matches in both; one
constant did NOT (`OP_INT_TO_FLOAT`: the dead Ring-0 copy declared 0x84,
the live parser declares 0x82 at crates/interos-android-format/src/dex.rs).
Adjudicated against the Android DEX bytecode specification's "Summary of
bytecode set" table, `7b..8f 12x` row (the companion document referenced
by source.android.com/docs/core/runtime/dex-format): `82: int-to-float`,
`84: long-to-int`. The live parser matches the spec for every value in
0x7B..=0x8F; the dead copy had swapped the two names (and misnamed 0x7D
as neg-float -- spec: neg-long). The dead copy is deleted, so nothing in
the crate changes; the adjudicated values are re-pinned in
test_android_runtime_contract.py's
test_android_dalvik_vm_static_fields_and_conversions.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_dex_opcode_matrix_completeness():
    dex = read_source("crates/interos-android-format/src/dex.rs")
    assert "pub const OP_MOVE_FROM16: u8 = 0x02;" in dex
    assert "pub const OP_MOVE_16: u8 = 0x03;" in dex
    assert "pub const OP_MOVE_WIDE: u8 = 0x04;" in dex
    assert "pub const OP_MOVE_OBJECT: u8 = 0x07;" in dex
    assert "pub const OP_MOVE_RESULT_WIDE: u8 = 0x0B;" in dex
    assert "pub const OP_MOVE_RESULT_OBJECT: u8 = 0x0C;" in dex
    assert "pub const OP_PACKED_SWITCH: u8 = 0x2B;" in dex
    assert "pub const OP_SPARSE_SWITCH: u8 = 0x2C;" in dex
    assert "pub const OP_THROW: u8 = 0x27;" in dex
    assert "pub const OP_FILL_ARRAY_DATA: u8 = 0x26;" in dex
    assert "pub const OP_ADD_INT_LIT8: u8 = 0xD8;" in dex
    assert "pub const OP_RSUB_INT_LIT8: u8 = 0xD9;" in dex
    assert "pub const OP_MUL_INT_LIT8: u8 = 0xDA;" in dex
    assert "pub const OP_DIV_INT_LIT8: u8 = 0xDB;" in dex
    assert "pub const OP_REM_INT_LIT8: u8 = 0xDC;" in dex
    assert "pub const OP_AND_INT_LIT8: u8 = 0xDD;" in dex
    assert "pub const OP_OR_INT_LIT8: u8 = 0xDE;" in dex
    assert "pub const OP_XOR_INT_LIT8: u8 = 0xDF;" in dex
    assert "pub const OP_SHL_INT_LIT8: u8 = 0xE0;" in dex
    assert "pub const OP_SHR_INT_LIT8: u8 = 0xE1;" in dex
    assert "pub const OP_USHR_INT_LIT8: u8 = 0xE2;" in dex
    assert "pub const OP_ADD_INT_LIT16: u8 = 0xD0;" in dex
    assert "pub const OP_RSUB_INT: u8 = 0xD1;" in dex
    assert "pub const OP_MUL_INT_LIT16: u8 = 0xD2;" in dex
    assert "pub const OP_DIV_INT_LIT16: u8 = 0xD3;" in dex
    assert "pub const OP_REM_INT_LIT16: u8 = 0xD4;" in dex
    assert "pub const OP_AND_INT_LIT16: u8 = 0xD5;" in dex
    assert "pub const OP_OR_INT_LIT16: u8 = 0xD6;" in dex
    assert "pub const OP_XOR_INT_LIT16: u8 = 0xD7;" in dex