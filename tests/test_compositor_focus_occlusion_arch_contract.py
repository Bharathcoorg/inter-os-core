#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""H-01 contracts: the aarch64/riscv64 compositor must not leak background surfaces.

WHY this file exists: on x86_64 the DRM/KMS compositor is hardened -- surfaces
behind the focused owner (lower z, different owner) are skipped in BOTH the
occlusion pass and blending, only FULLY OPAQUE surfaces commit occlusion tiles
(so a translucent top does not cull the layers beneath), no-frame surfaces are
never blended, and the full-cover clear is not decided by a single pixel's
alpha (pinned by kernel/src/drivers/display_kms.rs unit tests and
tests/verify_compositor_occlusion_x86_64.py). On aarch64 and riscv64 the
compositor used to LEAK by construction: `SurfaceManager::flip` blended EVERY
visible surface in z-order with alpha != 0, with no focus filter and no
occlusion cull, so a translucent foreground app composited over -- and
revealed -- whatever was beneath (a backgrounded sensitive app), readable on
scanout AND in screendumps. The full-cover clear was decided by the FIRST
pixel's alpha, which let a translucent frame suppress the clear and keep the
previous flip's scanout content readable through the new foreground app.
riscv64 additionally ignored each surface's x/y offset and always blitted at
(0, 0).

The fix ports x86's discipline to both arches:
  * a focus anchor derived per flip (topmost drawn, non-status-line surface),
  * the focus filter -- a surface of a different owner strictly below the
    anchor is skipped in BOTH the occlusion pass and the blend pass,
  * front-to-back 64x64 tile occlusion where ONLY fully opaque surfaces
    commit tiles (a translucent surface never culls the layers beneath),
  * no-frame surfaces are never blended,
  * the frame latch is truthful at the write boundary -- the SurfaceWrite
    syscall handler latches it where the pixels land -- and is additionally
    repaired from the pixels' own state at every flip as defence-in-depth,
    so a drawn surface is never gated out by the latch (see
    test_the_syscall_surface_write_handler_latches_the_frame_at_write_time
    and test_flip_repairs_the_frame_latch_from_the_pixels_before_gating),
  * the full-cover clear is skipped only when a fully opaque surface at the
    origin provably covers the whole scanout (the blend replaces every pixel
    it touches, so nothing stale can survive under it),
  * riscv64 blits at the surface's real (x, y) offset, clipped.

These contracts are static on purpose: they are the gate that has to hold
when nobody has a device in front of them (the aarch64/riscv64 kernel unit
tests cannot execute on a host toolchain). The behavioural proof lives in the
journeys tests/verify_compositor_occlusion_aarch64.py and
tests/verify_compositor_occlusion_riscv64.py. Their FIRST REAL RUN on this
host exposed a defect no static contract could see: the arch SurfaceWrite
syscall handlers never latch the frame latch, so every drawn surface was
gated out of the anchor, the occlusion pass and the blend pass, and the
scanout froze at the platform clear on both arches (0 px of app frame vs the
launcher baseline) while the helper-latched unit pins passed. flip() now
repairs the latch from the pixels themselves; the journeys' green runs are
the behavioural proof of the fixed shape, together with the kernel unit
suites pinned at the bottom of this file. The follow-up increment latched
the frame at the WRITE boundary inside both syscall handlers -- the latch
is truthful when written, and the flip-time repair stays as
defence-in-depth for any other unlatched pixel-writing path; the journeys
re-prove the composite on real QEMU against the write-time latch.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

AARCH64 = ROOT / "kernel-aarch64" / "src" / "display.rs"
RISCV64 = ROOT / "kernel-riscv64" / "src" / "display.rs"
AARCH64_SYSCALL = ROOT / "kernel-aarch64" / "src" / "syscall.rs"
RISCV64_SYSCALL = ROOT / "kernel-riscv64" / "src" / "syscall.rs"

# The first-pixel-alpha full-cover rule that the fix removed. It must not
# come back: it is the stale-scanout half of the H-01 leak.
FIRST_PIXEL_CLEAR_RULE = "s.pixels.first().map_or(false, |&p| (p >> 24) == 255)"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _fn_body(text: str, signature: str) -> str:
    """Returns the body of a method/free function, up to the next same-indent
    `fn` boundary (the same extraction tests/test_surface_composite_contract.py
    uses for x86's `composite`)."""
    start = text.index(signature)
    rest = text[start:]
    match = re.search(r"\n    (?:pub )?fn ", rest)
    assert match, f"{signature} has no closing method boundary"
    return rest[: match.start()]


def _flip_body(text: str) -> str:
    return _fn_body(text, "pub fn flip(&mut self)")


def _syscall_arm_body(text: str, arm: str, nxt: str) -> str:
    """Returns the body of a sys_dispatch match arm, from the `arm` marker up
    to the next arm marker `nxt`. The SYS_SURFACE_WRITE handler is a match
    arm of the dispatch function, not a free fn, so `_fn_body` cannot reach
    it; the arm markers ("SYS_SURFACE_WRITE =>", "SYS_SURFACE_DESTROY =>")
    only occur at the handler arms themselves (the const declaration and the
    capability allow-list entry carry no "=>")."""
    start = text.index(arm)
    rest = text[start:]
    end = rest.index(nxt)
    return rest[:end]


# ---------------------------------------------------------------------------
# The focus filter: anchor derivation + the x86 rule, in both arches.
# ---------------------------------------------------------------------------

def test_both_arches_derive_a_focus_anchor_per_flip():
    """The anchor is recomputed every flip, so no shell flip can steal it
    (x86 needs an explicit re-anchor for its stored `focused_surface`; these
    arches have no stored focus to steal)."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        flip = _flip_body(text)
        assert "focused_composite_owner" in flip, (
            f"{path.name}: flip() no longer derives the composite focus anchor; "
            "a background surface can blend under a translucent foreground again"
        )
        anchor = _fn_body(text, "fn focused_composite_owner(&self)")
        # The anchor requires a drawn frame and skips the thin system status
        # line (the platform-wide 720x96 system-line shape): were the band
        # allowed to anchor focus, it would cull every app beneath it on the
        # home screen.
        assert "s.has_frame" in anchor, f"{path.name}: the focus anchor does not require a drawn frame"
        assert "!(s.width >= 720 && s.height <= 128)" in anchor, (
            f"{path.name}: the focus anchor no longer excludes the thin system status line"
        )


def test_both_arches_apply_the_x86_focus_filter_rule():
    """The rule itself, verbatim from x86: skip a surface of a different
    owner that sits strictly below the focused z -- in BOTH passes."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        rule = _fn_body(text, "fn is_focus_background(")
        assert "s.owner_task != focused_owner && s.z_order < focused_z" in rule, (
            f"{path.name}: the focus-filter rule diverged from x86's "
            "'different owner AND strictly lower z' rule"
        )
        flip = _flip_body(text)
        plan = _fn_body(text, "fn occlusion_plan(")
        # Both passes must consult the rule: the occlusion pass (so a
        # background surface commits no tiles) and the blend pass (so a
        # background surface is never rasterized under the foreground).
        assert "is_focus_background" in plan, (
            f"{path.name}: the occlusion pass no longer applies the focus filter"
        )
        assert "is_focus_background" in flip, (
            f"{path.name}: the blend pass no longer applies the focus filter; "
            "a backgrounded surface bleeds through a translucent foreground"
        )


# ---------------------------------------------------------------------------
# The tile occlusion discipline: only fully opaque surfaces commit tiles.
# ---------------------------------------------------------------------------

def test_both_arches_run_a_front_to_back_tile_occlusion_pass():
    for path in (AARCH64, RISCV64):
        text = _read(path)
        assert "struct TileOcclusionMap" in text, f"{path.name}: the tile occlusion grid is gone"
        assert "fn commit_opaque_rect" in text and "fn is_region_occluded" in text, (
            f"{path.name}: the tile occlusion pass lost its commit/query semantics"
        )
        flip = _flip_body(text)
        assert "occlusion_plan" in flip, f"{path.name}: flip() no longer runs the occlusion pass"
        plan = _fn_body(text, "fn occlusion_plan(")
        assert ".rev()" in plan, (
            f"{path.name}: the occlusion pass no longer walks front-to-back "
            "(highest z first), so opaque surfaces cannot commit over the "
            "layers beneath"
        )


def test_only_fully_opaque_surfaces_commit_tiles():
    """A translucent foreground must NOT cull the layers beneath it (x86:
    "Semi-transparent surface must NOT cull lower surface!"): the tile commit
    is gated on the fully-opaque test, in an else-branch of the occlusion
    query, exactly as x86's pass does it."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        plan = _fn_body(text, "fn occlusion_plan(")
        assert "surface_is_fully_opaque" in plan, (
            f"{path.name}: the tile commit is no longer gated on full opacity"
        )
        commit_gate = re.search(
            r"else if surface_is_fully_opaque\(s\)\s*\{\s*"
            r"tile_map\.commit_opaque_rect\(x0, y0, x1, y1\);",
            plan,
        )
        assert commit_gate, (
            f"{path.name}: commit_opaque_rect is no longer taken only when the "
            "surface is fully opaque and not already occluded"
        )
        # The occlusion pass must skip no-frame, invisible and fully
        # transparent surfaces before anything commits (x86 parity).
        assert "!s.has_frame" in plan, f"{path.name}: the occlusion pass blends no-frame surfaces"


def test_the_blend_pass_never_blends_a_no_frame_surface():
    """The allocator's fill is not content (x86 parity: the compositor
    refuses the same surface the capture path refuses)."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        flip = _flip_body(text)
        assert "!surface.has_frame" in flip, (
            f"{path.name}: flip() would blend a surface the owner never drew into"
        )
        assert "if occluded[i]" in flip, (
            f"{path.name}: flip() would rasterize a surface the occlusion pass culled"
        )


# ---------------------------------------------------------------------------
# The frame latch: truthful at the write boundary (the syscall handler
# latches it where the pixels land) and repaired from the pixels at every
# flip as defence-in-depth. The repair was found by the FIRST REAL RUN of
# both occlusion journeys; the write-boundary latch closes the cause.
# ---------------------------------------------------------------------------

def test_flip_repairs_the_frame_latch_from_the_pixels_before_gating():
    """The arch SurfaceWrite syscall handlers (kernel-aarch64/src/syscall.rs
    and kernel-riscv64/src/syscall.rs, SYS_SURFACE_WRITE) copy pixels
    straight into Surface.pixels; only the SurfaceManager::write_surface
    helper latches has_frame, and the real guest's apps draw through the
    syscall. A flip that gates the focus anchor, the occlusion pass and the
    blend pass on the raw latch therefore skips EVERY drawn surface on a real
    guest -- the scanout freezes at the platform clear and the focus filter
    (the leak fix itself) is inert. Measured on real QEMU: the first run of
    both occlusion journeys showed 0 px of app frame vs the launcher baseline
    on both arches while the helper-latched unit pins passed.

    flip() must therefore repair the latch from the pixels' own state first:
    any surface carrying a non-transparent pixel is a drawn surface, whatever
    path wrote it. The pin keeps the repair ahead of every gate that reads
    the latch; it does NOT touch the gates -- an undrawn surface (allocator
    fill, every pixel alpha 0) stays unlatched and is skipped exactly as
    before, and the blend loop's per-pixel alpha gate remains the backstop
    that never lets an undrawn pixel reach the scanout."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        flip = _flip_body(text)
        assert "self.repair_frame_latches()" in flip, (
            f"{path.name}: flip() no longer repairs the frame latch from the "
            "pixels; the SurfaceWrite syscall path never latches has_frame, so "
            "every drawn surface would be gated out of the anchor, the "
            "occlusion pass and the blend pass (frozen scanout, inert focus "
            "filter)"
        )
        assert (
            flip.index("self.repair_frame_latches()")
            < flip.index("focused_composite_owner")
        ), (
            f"{path.name}: the frame-latch repair must run before the focus "
            "anchor is derived"
        )
        repair = _fn_body(text, "fn repair_frame_latches(&mut self)")
        assert "!s.has_frame" in repair and "(p >> 24) != 0" in repair, (
            f"{path.name}: the frame-latch repair no longer latches exactly the "
            "surfaces carrying a non-transparent pixel"
        )


def test_the_syscall_surface_write_handler_latches_the_frame_at_write_time():
    """Truth at the WRITE boundary: each SYS_SURFACE_WRITE handler latches
    has_frame where the pixels land, so the latch is truthful when flip()
    reads it instead of relying on the flip-time repair alone.

    WHY this pin exists: the first real QEMU run of both occlusion journeys
    exposed the original defect -- the handlers copied pixels straight into
    Surface.pixels while only the write_surface helper latched, so every
    syscall-drawn surface was gated out of the anchor, the occlusion pass
    and the blend pass (frozen scanout, inert focus filter) on both arches.
    The flip-time repair (pinned above) fixed the read side; this pin fixes
    the write side: the handler's arm must set `s.has_frame = true` AFTER
    the per-chunk owner check and the pixel copy, under the same
    surface-lock acquisition as the copy. The validated user-copy path is
    pinned unchanged (range validation, chunked copy_from_user, per-chunk
    owner check) so the latch cannot smuggle in a different write path
    (e.g. a write_surface call whose bounds/error semantics differ from
    this handler's partial-write contract). Scope is guaranteed by the
    borrow checker: `s` only exists inside the handler's `if let Some(s)`
    block, so the latch cannot outlive the owned-surface scope. The
    flip-time repair remains as defence-in-depth for any other unlatched
    pixel-writing path."""
    for path in (AARCH64_SYSCALL, RISCV64_SYSCALL):
        text = _read(path)
        body = _syscall_arm_body(
            text, "SYS_SURFACE_WRITE =>", "SYS_SURFACE_DESTROY =>"
        )
        assert "s.has_frame = true" in body, (
            f"{path.name}: the SYS_SURFACE_WRITE handler no longer latches "
            "has_frame at the write boundary; every syscall-drawn surface "
            "would depend on the flip-time repair alone"
        )
        owner_at = body.find("s.owner_task != caller_pid")
        copy_at = body.find("u32::from_ne_bytes")
        latch_at = body.find("s.has_frame = true")
        assert (
            owner_at != -1 and copy_at != -1 and owner_at < copy_at < latch_at
        ), (
            f"{path.name}: the frame latch must be set after the per-chunk "
            f"owner check and the pixel copy (truth at the write boundary, "
            f"under the same lock acquisition); found owner@{owner_at}, "
            f"copy@{copy_at}, latch@{latch_at}"
        )
        assert "validate_user_range" in body and "copy_from_user" in body, (
            f"{path.name}: the SYS_SURFACE_WRITE handler's validated, "
            "chunked user-copy path changed shape"
        )


# ---------------------------------------------------------------------------
# The full-cover clear decision: no longer the first pixel's alpha.
# ---------------------------------------------------------------------------

def test_the_full_cover_clear_is_not_decided_by_the_first_pixels_alpha():
    """The first-pixel rule let a frame with translucent pixels anywhere
    suppress the clear, keeping the previous flip's scanout content --
    potentially a backgrounded sensitive app -- readable through the new
    foreground app's translucent pixels."""
    for path in (AARCH64, RISCV64):
        text = _read(path)
        assert FIRST_PIXEL_CLEAR_RULE not in text, (
            f"{path.name}: the first-pixel-alpha full-cover rule is back; it is "
            "the stale-scanout half of the H-01 leak"
        )
        flip = _flip_body(text)
        assert "opaque_commit[i]" in flip, (
            f"{path.name}: the full-cover clear decision no longer requires a "
            "fully opaque surface that provably replaces every scanout pixel"
        )
        assert "if !has_full_cover" in flip, (
            f"{path.name}: the clear is no longer gated on the full-cover decision"
        )


# ---------------------------------------------------------------------------
# riscv64: composite at the surface's real position.
# ---------------------------------------------------------------------------

def test_riscv64_blits_at_the_surfaces_real_offset():
    """riscv64 used to ignore each surface's x/y and always blit at (0, 0).
    The blit must honour the offset, clipped to the framebuffer -- aarch64
    parity."""
    text = _read(RISCV64)
    flip = _flip_body(text)
    assert "surface.x.saturating_add(sx as i32)" in flip, (
        "kernel-riscv64: the blit no longer honours the surface x offset"
    )
    assert "surface.y.saturating_add(sy as i32)" in flip, (
        "kernel-riscv64: the blit no longer honours the surface y offset"
    )
    assert "fb.write_pixel_argb(dx as u32, dy as u32, argb)" in flip, (
        "kernel-riscv64: the blit no longer writes at the offset destination"
    )
    # The always-(0,0) blit shape must not come back.
    assert "fb.write_pixel_argb(x, y, argb)" not in flip, (
        "kernel-riscv64: the always-(0,0) blit is back"
    )
    # The surface model carries the offset and the frame latch.
    struct = text[text.index("pub struct Surface") :]
    struct = struct[: struct.index("}")]
    assert "pub x: i32" in struct and "pub y: i32" in struct, (
        "kernel-riscv64: Surface lost its x/y offset fields"
    )
    assert "pub has_frame: bool" in struct, (
        "kernel-riscv64: Surface lost its has_frame latch"
    )
    write = _fn_body(text, "pub fn write_surface(")
    assert "s.has_frame = true" in write, (
        "kernel-riscv64: write_surface no longer latches that the owner drew a frame"
    )


def test_aarch64_keeps_its_offset_honouring_blit():
    """aarch64 already honoured x/y; the hardening must not have regressed it."""
    text = _read(AARCH64)
    flip = _flip_body(text)
    assert "surface.x.saturating_add(sx as i32)" in flip
    assert "surface.y.saturating_add(sy as i32)" in flip


# ---------------------------------------------------------------------------
# Scanout geometry and the present path are untouched.
# ---------------------------------------------------------------------------

def test_scanout_geometry_and_present_path_are_untouched():
    """The fix changes WHICH surfaces composite, never the scanout geometry,
    the clear colour, or the virtio-gpu present handoff."""
    for path in (AARCH64, RISCV64):
        flip = _flip_body(_read(path))
        assert "fb.clear(16, 21, 32)" in flip, f"{path.name}: the platform clear colour changed"
    a64 = _flip_body(_read(AARCH64))
    assert "crate::virtio_gpu::present_rows(0, flush_height)" in a64, (
        "kernel-aarch64: the virtio-gpu present handoff changed"
    )
    assert "flush_height > 0 && crate::virtio_gpu::is_active()" in a64, (
        "kernel-aarch64: the virtio-gpu present guard changed"
    )


# ---------------------------------------------------------------------------
# The behavioural proof lives in the kernel unit suites; keep their names.
# ---------------------------------------------------------------------------

def test_the_kernel_unit_suites_pin_the_behaviour():
    shared = (
        "fn flip_repairs_the_frame_latch_from_unlatched_pixels()",
        "fn focus_anchor_is_the_topmost_drawn_non_bar_surface()",
        "fn background_surface_below_the_focus_is_never_blended()",
        "fn opaque_foreground_culls_the_background_in_the_occlusion_plan()",
        "fn translucent_foreground_does_not_cull_the_layer_beneath()",
        "fn focus_filtered_surfaces_do_not_commit_tiles_in_the_occlusion_pass()",
        "fn only_fully_opaque_surfaces_are_fully_opaque()",
        "fn tile_occlusion_map_boundary_semantics()",
    )
    for path in (AARCH64, RISCV64):
        text = _read(path)
        for name in shared:
            assert name in text, f"{path.name} lost its unit test {name}"
    riscv = _read(RISCV64)
    assert (
        "fn surfaces_composite_at_their_real_offset_not_always_at_the_origin()" in riscv
    ), "kernel-riscv64 lost its real-offset blit unit test"


def main() -> None:
    test_both_arches_derive_a_focus_anchor_per_flip()
    test_both_arches_apply_the_x86_focus_filter_rule()
    test_both_arches_run_a_front_to_back_tile_occlusion_pass()
    test_only_fully_opaque_surfaces_commit_tiles()
    test_the_blend_pass_never_blends_a_no_frame_surface()
    test_flip_repairs_the_frame_latch_from_the_pixels_before_gating()
    test_the_syscall_surface_write_handler_latches_the_frame_at_write_time()
    test_the_full_cover_clear_is_not_decided_by_the_first_pixels_alpha()
    test_riscv64_blits_at_the_surfaces_real_offset()
    test_aarch64_keeps_its_offset_honouring_blit()
    test_scanout_geometry_and_present_path_are_untouched()
    test_the_kernel_unit_suites_pin_the_behaviour()
    print("aarch64/riscv64 compositor focus+occlusion contract: PASS")


if __name__ == "__main__":
    main()