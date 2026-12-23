# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Android compatibility runtime contract tests.

WHY this file changed so much (ACR-05): every pin here used to track a copy
inside the kernel's Ring-0 `compat::android` tree. That tree was unreachable
-- no kernel path ever called into it -- and was removed as dead code; the
kernel keeps only the APK signing verifier (see
test_android_ring3_acceptance.py, which now guards the deletion). The live
implementations are the Ring-3 crates:

  * crates/interos-android-format (apk, dex, inflate, resources, signing)
  * crates/interos-acr (binder, bridge, draw, vfs, framework, runtime,
    manager, view, ...)

REMOVED PINS (subject ceases to exist; the live subject is covered by the
crate's own 293-test suite, and crates/interos-acr/src/{manager,runtime,
view}.rs carry uncommitted work-in-progress changes, so they are
off-limits for new pins):

  * test_android_runtime_has_real_method_dispatch_and_framework_boundary --
    the kernel runtime dispatch pin is dead; the framework truth
    (UnsupportedApi, android/util/Log) is pinned by the repointed
    test_android_compat_contract.py, and the DEX parser shape by
    test_android_parser_bounds.py.
  * test_android_runtime_has_audited_launch_and_real_surface_ownership --
    the live launch/surface owner is crates/interos-acr/src/manager.rs
    (WIP).
  * test_android_vm_rejects_oversized_register_files_and_unbounded_recursion
    -- the live interpreter is crates/interos-acr/src/runtime.rs (WIP).
  * The Dalvik execution-branch / static-field-dispatch / interpret_insns /
    get_static_field / set_static_field assertions inside the two opcode
    matrix tests -- live subject crates/interos-acr/src/runtime.rs (WIP).
  * The draw-runtime pins `clip_rect`, `write_surface_pixels` and the
    kernel `pub mod draw;` / `pub use draw::{...}` re-export -- the live
    Ring-3 renderer answers with `render_draw_list_to_buffer` instead; the
    bounded-emission ceiling itself is pinned below and in
    test_android_view_hierarchy_contract.py.

ADJUDICATED (formerly FLAGGED, NOT REPOINTED): `OP_INT_TO_FLOAT` -- the
removed Ring-0 dex.rs declared 0x84 while the live Ring-3 parser declares
0x82 (crates/interos-android-format/src/dex.rs). The two implementations
never agreed. Adjudicated against the Android DEX bytecode specification's
"Summary of bytecode set" table, `7b..8f 12x` row (the companion document
referenced by source.android.com/docs/core/runtime/dex-format):
`81: int-to-long 82: int-to-float 83: int-to-double 84: long-to-int`. The
live parser matches the spec for every value in 0x7B..=0x8F; the dead
Ring-0 copy had swapped long-to-int and int-to-float (0x82/0x84) and
misnamed 0x7D as neg-float (spec: neg-long), with neg-long/not-long/
neg-double absent. The dead code is deleted, so no kernel change applies;
the adjudicated values are re-pinned below now that they are reviewed.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_android_package_parser_fails_closed_on_unverified_or_unsupported_content():
    apk = read("crates/interos-android-format/src/apk.rs")
    assert "zip.validate_compression()?" in apk
    assert "UnsupportedCompression" in apk
    assert "AttestationFailed" in apk


def test_android_runtime_has_bounded_validated_drawing_runtime():
    draw = read("crates/interos-acr/src/draw.rs")
    assert "pub enum DrawOp" in draw
    assert "pub struct DrawList" in draw
    assert "pub enum DrawError" in draw
    assert "pub const MAX_DRAW_OPS_PER_LIST: usize = 256" in draw
    assert "pub const MAX_FRAME_AREA_PIXELS: u64" in draw
    # The live renderer entry point is render_draw_list_to_buffer; the
    # removed kernel copy's clip_rect/write_surface_pixels and its mod.rs
    # re-exports died with the module (see the module docstring).
    assert "pub fn render_draw_list" in draw


def test_android_microg_parcel_and_binder_engine():
    binder = read("crates/interos-acr/src/binder.rs")
    framework = read("crates/interos-acr/src/framework.rs")
    assert "pub struct ParcelReader<'a>" in binder
    assert "pub struct ParcelWriter<'a>" in binder
    assert "HANDLE_MICROG_GMS_BROKER: u32 = 0x1001" in binder
    assert "HANDLE_MICROG_LOCATION: u32 = 0x1002" in binder
    assert "HANDLE_MICROG_GCM_PUSH: u32 = 0x1003" in binder
    assert "HANDLE_MICROG_ADS_ID: u32 = 0x1004" in binder
    assert "pub fn handle_microg_transaction" in binder
    # WHY repointed: the removed kernel framework.rs declared an
    # `AndroidFrameworkService::Location` enum variant; the live framework
    # answers the location surface through its dispatch arm instead.
    assert "android/location/LocationManager" in framework


def test_android_apk_deflate_and_vfs_sandbox_isolation():
    inflate = read("crates/interos-android-format/src/inflate.rs")
    vfs = read("crates/interos-acr/src/vfs.rs")
    bridge = read("crates/interos-acr/src/bridge.rs")
    apk = read("crates/interos-android-format/src/apk.rs")
    assert "pub fn inflate_raw" in inflate
    assert "extract_file" in apk
    assert "AndroidSandboxFs" in vfs
    assert "SecurityViolation" in vfs
    assert "security_violations" in vfs
    assert "AndroidIntentBridge" in bridge
    assert "INTENT_PAY" in bridge
    assert "INTENT_BROWSER_URL" in bridge
    assert "INTENT_TELEPHONY_DIAL" in bridge


def test_android_dalvik_vm_opcode_matrix():
    dex = read("crates/interos-android-format/src/dex.rs")
    # Verify opcode definitions in the DEX specification (live parser).
    # The execution-branch pins that lived here tracked the removed kernel
    # runtime.rs; their live subject is crates/interos-acr/src/runtime.rs
    # (WIP, off-limits for new pins -- see the module docstring).
    assert "pub const OP_DIV_INT_2ADDR: u8 = 0xB3;" in dex
    assert "pub const OP_REM_INT_2ADDR: u8 = 0xB4;" in dex
    assert "pub const OP_AND_INT_2ADDR: u8 = 0xB5;" in dex
    assert "pub const OP_OR_INT_2ADDR: u8 = 0xB6;" in dex
    assert "pub const OP_XOR_INT_2ADDR: u8 = 0xB7;" in dex
    assert "pub const OP_SHL_INT_2ADDR: u8 = 0xB8;" in dex
    assert "pub const OP_SHR_INT_2ADDR: u8 = 0xB9;" in dex
    assert "pub const OP_USHR_INT_2ADDR: u8 = 0xBA;" in dex
    assert "pub const OP_ARRAY_LENGTH: u8 = 0x21;" in dex
    assert "pub const OP_NEW_ARRAY: u8 = 0x23;" in dex
    assert "pub const OP_AGET: u8 = 0x44;" in dex
    assert "pub const OP_APUT: u8 = 0x4B;" in dex
    assert "pub const OP_IGET: u8 = 0x52;" in dex
    assert "pub const OP_IPUT: u8 = 0x59;" in dex
    assert "pub const OP_ADD_INT: u8 = 0x90;" in dex
    assert "pub const OP_SUB_INT: u8 = 0x91;" in dex
    assert "pub const OP_MUL_INT: u8 = 0x92;" in dex
    assert "pub const OP_DIV_INT: u8 = 0x93;" in dex
    assert "pub const OP_REM_INT: u8 = 0x94;" in dex
    assert "pub const OP_IF_LT: u8 = 0x34;" in dex
    assert "pub const OP_IF_GE: u8 = 0x35;" in dex
    assert "pub const OP_IF_GT: u8 = 0x36;" in dex
    assert "pub const OP_IF_LE: u8 = 0x37;" in dex
    assert "pub const OP_IF_LTZ: u8 = 0x3A;" in dex
    assert "pub const OP_IF_GEZ: u8 = 0x3B;" in dex
    assert "pub const OP_IF_GTZ: u8 = 0x3C;" in dex
    assert "pub const OP_IF_LEZ: u8 = 0x3D;" in dex


def test_android_dalvik_vm_static_fields_and_conversions():
    dex = read("crates/interos-android-format/src/dex.rs")
    assert "pub const OP_SGET: u8 = 0x60;" in dex
    assert "pub const OP_SPUT: u8 = 0x67;" in dex
    # OP_INT_TO_FLOAT adjudicated (module docstring): the Android DEX
    # bytecode spec's `7b..8f 12x` row says `82: int-to-float` and
    # `84: long-to-int`; the dead Ring-0 copy had swapped the two names.
    # Re-pinned now that the values are reviewed -- both directions of
    # the swap are asserted so a re-shift cannot pass silently.
    assert "pub const OP_INT_TO_FLOAT: u8 = 0x82;" in dex
    assert "pub const OP_LONG_TO_INT: u8 = 0x84;" in dex
    assert "pub const OP_FLOAT_TO_INT: u8 = 0x87;" in dex
    assert "pub const OP_INT_TO_BYTE: u8 = 0x8D;" in dex
    assert "pub const OP_INT_TO_CHAR: u8 = 0x8E;" in dex
    assert "pub const OP_INT_TO_SHORT: u8 = 0x8F;" in dex
    assert "pub const OP_CMPL_FLOAT: u8 = 0x2D;" in dex
    assert "pub const OP_CMPG_FLOAT: u8 = 0x2E;" in dex
    # The static-field access / conversion dispatch pins that lived here
    # tracked the removed kernel runtime.rs; their live subject is
    # crates/interos-acr/src/runtime.rs (WIP -- see the module docstring).