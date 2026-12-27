#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Deterministic INTERRUPTED-ROLLBACK journey on RISC-V 64: the riscv64
sibling of tests/verify_rollback_seam_aarch64.py, driving the IDENTICAL
scenario (imported from that module, not a copy) against the riscv64 kernel.

WHY the same scenario transfers: the riscv64 kernel consumes the SAME
kernel-core blob store and journal geometry as aarch64, so the trigger
arithmetic is identical (alpha's 50000-byte container commits alone inside
the 65024-byte PKG1 record; alpha+beta overflows it at 70068, beta's PKG2
inline arm overflows at 70070, and the block-backed fallback is refused
because RISC-V -- like AArch64 -- has no InterFS mount and its store backend
answers `Unavailable`). The lifecycle transaction, the `rollback_install`
seam placement (between `apply_rollback` and `persist`) and every console
marker are the verified twins of the aarch64 ones; the halt parks on `wfi`
under a cleared SIE instead of `wfi` under masked DAIF, and the journey's
frozen-guest assertions are marker-based, so they hold unchanged.

IMAGE POLICY
    Consumes the debug-control-plane ELF AS BUILT at
    target/verify_rollback_seam_riscv64/kernel-riscv64 (this journey's own
    OUT_DIR copy; the shared kernel-riscv64-debugcp intermediate is never
    touched). Build (repo root, PowerShell):
      $env:CARGO_TARGET_DIR = "$PWD\\target\\kernel-riscv64-rollback-seam"
      cargo build --locked --manifest-path kernel-riscv64/Cargo.toml --target riscv64gc-unknown-none-elf --features debug-control-plane
      Copy-Item target\\kernel-riscv64-rollback-seam\\riscv64gc-unknown-none-elf\\debug\\kernel-riscv64 target\\verify_rollback_seam_riscv64\\kernel-riscv64
    The data drive is a FRESH scratch file under OUT_DIR (cache=directsync);
    the canonical master data disk is never attached.

RUN
    python tests/verify_rollback_seam_riscv64.py
    Exit codes: 0 = passed, 1 = failed, 2 = blocked (missing ELF/QEMU).

WHAT THIS DOES NOT PROVE: identical to the aarch64 sibling -- see its
docstring (simulated kill, not hardware power-cut; lock-held halt, hard kill
the only exit; the rollback's own persist path is not exercised; boot 2's
recovery is the documented reconcile demotion, not a completed rollback).
"""

import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from storage_attack_lib import (  # noqa: E402
    RISCV64_PROFILE,
    Battery,
    GuestProfile,
    LayoutMismatchError,
    sha256_file,
    sign_rapp,
)
from verify_rollback_seam_aarch64 import (  # noqa: E402
    ID_A,
    ID_B,
    ID_C,
    PUB,
    PAYLOAD_A,
    PAYLOAD_B,
    PAYLOAD_C,
    run_scenario,
    trigger_arithmetic,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.abspath(os.path.join("target", "verify_rollback_seam_riscv64"))

#: This journey's own ELF copy (never the shared debugcp intermediate).
PROFILE = GuestProfile(
    name="riscv64",
    arch_field=RISCV64_PROFILE.arch_field,
    kernel_relpath=os.path.join("target", "verify_rollback_seam_riscv64", "kernel-riscv64"),
    qemu_env=RISCV64_PROFILE.qemu_env,
    qemu_names=RISCV64_PROFILE.qemu_names,
    machine_args=RISCV64_PROFILE.machine_args,
    tag="RBSEAMRV",
)
TAG = PROFILE.tag


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print(f"[{TAG}] === deterministic interrupted-rollback journey (riscv64) ===", flush=True)

    if not os.path.isfile(PROFILE.kernel_path):
        print(f"[{TAG}] BLOCKED: debug ELF missing: {PROFILE.kernel_path}")
        print(f"[{TAG}] Build it with the documented command in the module docstring.")
        return 2
    img_sha = sha256_file(PROFILE.kernel_path)
    img_size = os.path.getsize(PROFILE.kernel_path)
    print(f"[{TAG}] image: {os.path.relpath(PROFILE.kernel_path, ROOT)} "
          f"size={img_size} sha256={img_sha}", flush=True)

    key = ed25519.Ed25519PrivateKey.generate()
    ctx = {
        "key": key,
        "pkg_a": sign_rapp(ID_A, (1, 0, 0), key, PROFILE, payload=PAYLOAD_A),
        "pkg_b": sign_rapp(ID_B, (1, 0, 0), key, PROFILE, payload=PAYLOAD_B),
        "pkg_c": sign_rapp(ID_C, (1, 0, 0), key, PROFILE, payload=PAYLOAD_C),
    }
    ok_arith, arith_note = trigger_arithmetic(ctx)
    print(f"[{TAG}] {arith_note}", flush=True)

    bat = Battery(TAG)
    status, note = "FAIL", "not run"
    try:
        if not ok_arith:
            status, note = "BLOCKED", f"host-side trigger arithmetic self-check failed ({arith_note})"
        else:
            status, note = run_scenario(bat, ctx, PROFILE, OUT_DIR)
            if bat.failures:
                status = "FAIL"
    except (AssertionError, LayoutMismatchError) as exc:
        status, note = "FAIL", str(exc)
        bat.failures.append(str(exc))
    except SystemExit as exc:  # Guest.start() exits 2 when QEMU is missing
        status, note = "BLOCKED", f"QEMU/image unavailable: {exc}"
    except Exception:
        status, note = "FAIL", "unexpected error:\n" + traceback.format_exc()
        bat.failures.append(note)

    print(f"\n[{TAG}] ================= SUMMARY =================", flush=True)
    print(f"[{TAG}] {status:8s} interrupted-rollback seam journey (riscv64)", flush=True)
    print(f"[{TAG}]          {note}", flush=True)
    for f in bat.failures:
        print(f"[{TAG}]          failure: {f}", flush=True)
    print(f"[{TAG}] image sha256 at run start: {img_sha}", flush=True)
    print(
        f"[{TAG}] COVERAGE NOTES (honest): identical to the aarch64 sibling --\n"
        f"[{TAG}]   proven: seam-pinned interrupted-rollback landing, frozen guest,\n"
        f"[{TAG}]   fail-closed boot-2 recovery (reconcile demotion), RAM-only seams,\n"
        f"[{TAG}]   fresh-install convergence. NOT proven: hardware power-cut, lock\n"
        f"[{TAG}]   recovery, the rollback's own persist path, concurrency.",
        flush=True)
    if status == "FAIL":
        print(f"[{TAG}] FAILED", flush=True)
        return 1
    if status == "BLOCKED":
        print(f"[{TAG}] BLOCKED", flush=True)
        return 2
    print(f"[{TAG}] PASSED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())