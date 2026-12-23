# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Android View System, Hierarchy & MotionEvent Traversal Contract Tests.

Verifies the LIVE Ring-3 rendering surface:
1. Sovereign typography stack: the view hierarchy emits bounded
   `DrawOp::DrawText` operations (crates/interos-acr/src/view.rs).
2. Deterministic draw-list rasterization and glyph bitmaps
   (crates/interos-acr/src/draw.rs), including the bounded draw-op ceiling.

REMOVED PINS (ACR-05 audit remediation): the View hierarchy types
(ViewVisibility, LayoutDimension, MeasureMode/MeasureSpec, MotionAction/
MotionEvent, ViewType/ViewGroupKind), the measure/layout/draw/touch
traversal methods, and the kernel draw-list emission caps were pinned
against copies inside the kernel's Ring-0 `compat::android` tree
(`view.rs` / `draw.rs`). That tree was unreachable -- no kernel path ever
called into it -- and was removed as dead code; the kernel keeps only the
APK signing verifier (see test_android_ring3_acceptance.py). Their live
implementation is crates/interos-acr/src/view.rs, which carries
uncommitted work-in-progress changes and is therefore off-limits for new
pins in this change; the live view system is covered by the crate's own
293-test suite. The bounded-emission ceiling (`MAX_DRAW_OPS_PER_LIST`) is
not lost: crates/interos-acr/src/draw.rs is not WIP, and the pin below
moves to the live source.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_ring3_view_draw_list_bounded_emission_and_typography():
    # Bounded draw-op ceiling (moved from the removed kernel draw.rs;
    # the live Ring-3 draw list carries the same cap).
    acr_draw = read_source("crates/interos-acr/src/draw.rs")
    assert "pub const MAX_DRAW_OPS_PER_LIST: usize = 256" in acr_draw

    # Sovereign typography stack in Ring-3 ACR (pre-existing pin, kept).
    acr_view = read_source("crates/interos-acr/src/view.rs")
    assert "DrawOp::DrawText" in acr_view
    assert "render_draw_list_to_buffer" in acr_draw
    assert "get_glyph_bitmap" in acr_draw