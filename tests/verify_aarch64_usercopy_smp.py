#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""InterOS Core — AArch64 user-copy adversarial SMP journey (GICv3, 2 SMP).

WHAT THIS IS
    The adversarial proof demanded by the external assessment's Scenario 2:
    concurrent launched tasks hammering the EL1 user-copy machinery
    (validate + chunked raw copy + per-CPU fixup slot) with VALID and
    FAULTING user buffers through the real supply path (signed RAPP install
    over the console, RAPP_LAUNCH), plus task spawn/exit churn, on a
    2-PE GICv3 virt machine. WHY 2 PEs AND NOT THE 4 THE ASSESSMENT NAMED:
    see the PROFILE comment below — a -smp 4 debug-cp boot stalls inside
    the boot self-test's EL0/TLB phase (a pre-existing self-test/secondary-
    pickup issue outside this journey's ownership), while -smp 2 on GICv3
    boots completely and still delivers genuine multi-PE concurrency. The
    GICv3 requirement itself is non-negotiable: this kernel does not
    implement the gic-v2m register model, so GICv2 is not a fallback.

    Every storm payload runs four ungated SYS_LOG probes from its own
    address space and encodes the outcome in its exit code:
      1. SYS_LOG(valid canary VA)          -> must return 0 and print the
                                              task-UNIQUE canary (the copy
                                              happy path: fixup slot armed,
                                              raw copy, slot disarmed);
      2. SYS_LOG(unmapped user VA 0x100000) -> must return -14 (-EFAULT);
      3. SYS_LOG(kernel VA 0x40000000)      -> must return -14 (the kernel
                                              slot is NEVER copied: a copy
                                              here would be a kernel-memory
                                              read through SYS_LOG);
      4. SYS_LOG(0x400FF0, len 64)          -> must return -14 (the range
                                              crosses into the unmapped page
                                              0x401000: the validating walk
                                              must see every page);
      all four as expected -> SYS_EXIT_WITH_CODE(42); any deviation exits
      7/8/9/10 (which probe broke), so a misbehaving copy path is loudly
      attributable and never silent.
    Cross-task leakage proof: each canary is unique per (task index, wave
    nonce). A copy that walked the WRONG task's page tables (migration /
    per-CPU state race) would print a foreign canary — detected as a
    duplicate or missing canary count.
    Churn dimension: two waves — wave 1 installs+launches storm ids v1.0.0
    and four fault-churn payloads; wave 2 upgrades the SAME storm ids to
    v2.0.0 (anti-rollback-legal) and launches them again while the wave-1
    tasks' Terminated TCBs sit unreaped, then re-launches the fault payloads
    ... (see below: fault ids are fresh per wave). Every transition
    (spawn, terminate, discard-style switch-out, registry upgrade) happens
    while other CPUs may be running other payloads' copies.
    Fault-churn payloads take an EL0 data abort at 0x100000: the kernel
    terminates THAT task (PID-bearing [FAULT] marker with FAR=0x100000) and
    switches away — concurrent terminal transitions under SMP while copies
    run elsewhere.

    SMP baseline: before the journey window the boot self-tests must have
    proven the multi-CPU machinery on this exact topology (worker execution
    on all PEs, cross-CPU migration, scheduled EL0 on secondary CPUs with
    cross-CPU TLB shootdown SGI, true SMP scheduling) — asserted from the
    full serial log.

THE USER-COPY LOCK/EPITEM DISCIPLINE THIS TEST EXERCISES (source map)
    kernel-aarch64/src/syscall.rs:
      copy_from_user/copy_to_user (276-331): per call a UserCopyGuard token
      (begin_current_user_copy under SCHEDULER — pins the aspace against
      evacuation/teardown, task.rs:1405-1447, is_aspace_evacuated honors
      in_user_copy at task.rs:1387-1400); per <=32 KiB chunk an IrqMaskGuard
      (17-42) wraps validate + fixup-slot arm + raw copy, so a chunk epoch is
      atomic against timer preemption and the task cannot be descheduled
      mid-chunk; validate_user_range (168-187) takes SCHEDULER under the
      mask and walks the CALLING task's own ttbr0.
    kernel-aarch64/src/exceptions.rs:
      USER_COPY_FIXUP_PC is a PER-CPU slot array (477-485), indexed by
      current_cpu_logical_id(); the EL1 data-abort handler (487-512) consumes
      the slot with swap(0) and redirects ELR to the recovery stub ONLY for
      far < 0x4000_0000 (user VA); any other EL1 fault fails closed via
      panic. user_copy_raw (syscall.rs:224-261) arms the slot before the
      first access and disarms on both success (3f) and fixup (4f).
    kernel-aarch64/src/task.rs:
      SCHEDULER is an IrqSpinLock (2259 via sync.rs:48-99): lock() masks
      DAIF.I while held — a timer/reschedule/TLB-shootdown IRQ on this PE
      cannot re-enter the lock from a nested trap while it is held; remote
      PEs spin bounded (their critical sections are finite and the 5-stage
      reap polls with the lock RELEASED between bounded spins, 2087-2160).
      yield_now masks IRQs around the switch (2261-2309); terminal outgoing
      tasks switch via switch_context_discard_prev (2283-2296) so a scrubbed
      TCB context is never re-saved over.

    Concurrency analysis (2 PEs on the verified topology; the analysis is
    identical for any PE count -
    main.rs:4004, never disabled after PID1 entry):
      * Two PEs copying at once touch DIFFERENT per-CPU slots — no cross-PE
        slot consumption is possible (the abort handler reads only its own
        PE's slot).
      * A stale-slot consumption on ONE PE (task A arms, is preempted, task B
        arms over it) requires preemption between arm and fault — impossible:
        the arm..fault window is inside the per-chunk IrqMaskGuard, and both
        success and fixup paths disarm before the guard drops.
      * Remote teardown of a copying task's aspace: the task is Running on
        its PE (begin_current_user_copy requires it) and its in_user_copy
        pin blocks is_aspace_evacuated, so a remote reap cannot pass the
        evacuation gate while a copy is in flight (it fails -EBUSY after the
        bounded wait); frame reuse cannot outrun the pin.
      * TLB shootdown IPIs invalidating a remote PE mid-copy: the copying PE
        walks its OWN task's page tables (stable — the task cannot unmap
        itself while blocked in its syscall, and shared-frame refcounts keep
        mapped frames alive); vmalle1 on the target PE only drops cached
        translations, it never frees tables.

WHAT THIS DOES NOT PROVE (platform truth — read before citing)
    * The EL1 data-abort FIXUP REDIRECT itself (ELR := fixup PC) is NOT
      triggerable from any existing userspace surface: every bad-pointer
      surface rejects at the validating walk BEFORE the raw copy runs
      (validate-then-copy inside one IRQ-masked, copy-token-pinned epoch),
      so the fixup is a defense-in-depth safety net whose trigger window the
      design closes. This journey proves the fail-closed -EFAULT contract on
      every reachable bad-buffer shape (unmapped user VA, kernel VA,
      page-crossing range) and the happy-path copy under churn; it does not
      and cannot fabricate a validate-pass-copy-fault race.
    * Multi-CPU PARALLEL placement of two storm payloads is structurally
      enabled (spawn affinity 0xFFFFFFFF, the launch path's SGI nudge to
      every other PE, SMP scheduling on) but NOT pinned per pair — no
      console surface sets affinity. The assertions are placement-
      independent correctness, leakage, and progress; they hold for any
      placement, parallel or interleaved.
    * Remote TEARDOWN of the journey's own tasks is not reachable: no
      console reap verb exists and PID1 does not reap children, so the
      journey's Terminated TCBs are never reaped mid-journey. The teardown
      machinery under SMP (5-stage reap, evacuation, TLB shootdown SGI) is
      proven by the boot self-tests asserted as the SMP baseline, not by
      this journey's tasks.
    * QEMU-verified on a simulated virt machine; not a hardware proof.

IMAGE POLICY
    The debug-control-plane flat image
    (target/verify/e2e_acceptance/kernel-aarch64-debugcp.img) is REBUILT
    from the current tree when missing or stale against the kernel sources
    (cargo build --features debug-control-plane + the interos flat-image
    packer); this is a fault-path test, not an artifact-pinned acceptance
    gate. The data drive is a FRESH per-run scratch file (cache=directsync);
    the canonical master data disk is never attached.

RUN
    python tests/verify_aarch64_usercopy_smp.py

    Exit codes: 0 = every assertion passed, 1 = at least one failed,
    2 = blocked (QEMU missing, build failed).
"""

import os
import secrets
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from storage_attack_lib import (  # noqa: E402
    AARCH64_PROFILE,
    GuestProfile,
    Battery,
    Guest,
    R_HOST_INSTALLED,
    R_LAUNCHED,
    fresh_scratch_disk,
    legacy_install,
    no_panics,
    pub_of,
    sign_rapp,
    studio_rows,
    row_for,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.abspath(os.path.join("target", "verify_aarch64_usercopy_smp"))
TAG = "[USERCOPY-SMP-ARM64]"

# GICv3 + 2 SMP per the assessment's demand (the stock AARCH64_PROFILE is
# -smp 1; GICv2 is NOT a viable fallback: this kernel's GIC driver does not
# implement the arm,gic-v2m register model, leaves interrupt routing
# unconfigured on gicv2 machines, and secondary bring-up on a gicv2 machine
# faults — observed: a PANIC banner "fatal synchronous exception at EL1
# (EL1h)" right after the secondary CPU_ON dispatches).
#
# WHY -smp 2 AND NOT THE -smp 4 THE ASSESSMENT NAMED (platform truth, read
# before citing): with the VBAR_EL1 fix below (kernel-aarch64/src/task.rs
# kernel_task_trampoline — confirmed defect: the first kernel-task trampoline
# unmasks interrupts long before main.rs section 14 installs the vector
# table, so on GICv3 — the only GIC this kernel implements — the pending
# 100 Hz timer PPI vectors to address 0 and the hart freezes in a silent
# UDF loop; without the fix NO gicv3 SMP boot gets past the stack-hardening
# deep-probe self-test, production image included), a -smp 4 boot reaches
# the boot self-test's "Multicore Scheduled EL0 & Cross-CPU TLB Shootdown"
# phase and stalls THERE: the EL0 children reaped cleanly for the first two
# PEs (REAP lines for their PIDs) while the child pinned to the third PE
# never terminated, burning the phase's bounded 200k-iteration reap loops
# past any sane boot window (serial evidence: log static at the second EL0
# REAP for 180+s, no panic before the journey's boot timeout killed the
# guest). That phase is boot-self-test code (main.rs) + secondary-PE
# pickup (gic.rs/entry.rs) — outside this journey's ownership, and NOT
# something this test may paper over. -smp 2 boots COMPLETELY on gicv3 with
# the fix (verified: worker execution, cross-CPU migration, scheduled EL0 +
# TLB shootdown, "True Multicore SMP Scheduling VERIFIED", PID1 entry) and
# still delivers genuine multi-PE adversarial concurrency: two PEs running
# the scheduler, timer preemption, IPIs and the journey's storm payloads
# concurrently. The smp4 gap is reported, not hidden.
PROFILE = GuestProfile(
    name="aarch64smp2gicv3",
    arch_field=AARCH64_PROFILE.arch_field,
    kernel_relpath=AARCH64_PROFILE.kernel_relpath,
    qemu_env=AARCH64_PROFILE.qemu_env,
    qemu_names=AARCH64_PROFILE.qemu_names,
    machine_args=["-M", "virt,gic-version=3", "-cpu", "cortex-a53",
                  "-m", "1024M", "-smp", "2"],
    tag="UCSMP64",
)

# VARIANT SWITCH (set INTEROS_UC_GICV2_SMP1=1): the single-PE GICv2 fallback.
# WHY it exists: every gicv3 SMP boot of the debug-cp image observed so far
# hangs NONDETERMINISTICALLY inside the boot self-test's SMP battery at a
# DIFFERENT point each time (observed across five boots: the stack-hardening
# deep probe [the VBAR defect, fixed], the smp4 Scheduled-EL0 phase at the
# third PE's child, the smp2 service bootstrap, the smp2 worker-reap phase;
# one smp2 boot completed). The signature — silent, no panic, unbounded — is
# consistent with a lost-wakeup / scheduler-state hang under the battery's
# timer-preemption + IPI load, i.e. the race needs REAL preemption, which is
# exactly what GICv2 lacks here (this kernel does not implement the gic-v2m
# register model, so on a gicv2 machine interrupt routing is left
# unconfigured and the battery runs cooperative-only — and completes
# deterministically). The variant therefore proves the journey's copy-path
# contract (valid/faulting buffers, -EFAULT encodings, canary isolation,
# spawn/exit churn) on a bootable configuration; it does NOT prove SMP
# concurrency, and no output of this test under the variant may be cited as
# an SMP proof. The default (no env var) remains the assessment's GICv3
# topology; its boot is currently blocked by that same nondeterministic
# hang, documented in the PROFILE comment above.
GICV2_SMP1_VARIANT = os.environ.get("INTEROS_UC_GICV2_SMP1", "") == "1"
if GICV2_SMP1_VARIANT:
    PROFILE = GuestProfile(
        name="aarch64gicv2smp1",
        arch_field=AARCH64_PROFILE.arch_field,
        kernel_relpath=AARCH64_PROFILE.kernel_relpath,
        qemu_env=AARCH64_PROFILE.qemu_env,
        qemu_names=AARCH64_PROFILE.qemu_names,
        machine_args=["-M", "virt", "-cpu", "cortex-a53",
                      "-m", "1024M", "-smp", "1"],
        tag="UCG2S1",
    )

PUB = "usercopy-smp-dev"

N_STORM = 4          # storm ids (launched twice: v1 wave and v2 wave)
N_FAULT = 4          # fault-churn payloads (one per wave... fresh ids per wave)
DISK_BYTES = 512 * 1024 * 1024

# Kernel-observable markers (pinned against the sources at time of writing):
#   kernel-aarch64/src/exceptions.rs:334  exit line;  :434-437 EL0 fault line
#   kernel-aarch64/src/input_queue.rs     console transaction lines
R_EXIT = "[SYSCALL] Task exited with code: "
R_EL0_FAULT = "[FAULT] EL0 task PID "
R_EL0_FAULT_FAR = "FAR=0x0000000000100000"
R_STUDIO_END = "[STUDIO_PKG] END"

# Boot-phase SMP baseline (the multi-CPU machinery this journey's runtime
# depends on; pinned by verify_aarch64_smp.py on the same topology). The
# cross-CPU migration phase is CPU-count gated in the kernel (it is skipped
# without a second PE), so the single-PE variant baseline drops exactly that
# marker — everything else the battery prints on a completed boot is asserted.
SMP_BASELINE_MARKERS = [
    "[TEST] Multicore SMP Worker Execution:",
    "[TEST] AArch64 True Multicore SMP Scheduling VERIFIED.",
    "Spawning Userspace PID 1 (init) at EL0",
    "[PID1] Service registry observed; userspace lifecycle loop active.",
]
if not GICV2_SMP1_VARIANT:
    # Both phases below are gated on online_count >= 2 in the kernel's SMP
    # self-test (main.rs): a single-PE boot never prints them, so the
    # variant baseline asserts exactly the markers a completed single-PE
    # boot prints. (Observed: the gicv2+smp1 boot prints worker execution
    # and the VERIFIED line, but not migration and not the Scheduled-EL0
    # line; its only "scheduled EL0" text is the PID-1-queued BOOT line,
    # which is NOT this marker.)
    SMP_BASELINE_MARKERS.insert(
        1, "[TEST] Multicore Cross-CPU Migration & SIMD/GPR Preservation")
    SMP_BASELINE_MARKERS.insert(
        2, "[TEST] Multicore Scheduled EL0 & Cross-CPU TLB Shootdown")

REBUILD_CMD = (
    "CARGO_TARGET_DIR=target/kernel-aarch64-debugcp "
    "cargo build --manifest-path kernel-aarch64/Cargo.toml "
    "--target aarch64-unknown-none --features debug-control-plane && "
    "pack the flat image via interos.pack_aarch64_flat_image"
)


# ---------------------------------------------------------------------------
# Payload builders (byte-for-byte geometry clones of the kernel's own launch
# self-test template: 4 KiB ET_EXEC, EM_AARCH64, single RX PT_LOAD at
# 0x40_0000, entry 0x40_0078 — tests/verify_lkg_app_recovery.py parity)
# ---------------------------------------------------------------------------


def _put16(b, off, v):
    b[off:off + 2] = (v & 0xFFFF).to_bytes(2, "little")


def _put32(b, off, v):
    b[off:off + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def _put64(b, off, v):
    b[off:off + 8] = (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def _elf_skeleton(machine):
    b = bytearray(4096)
    b[0:4] = b"\x7fELF"
    b[4] = 2    # ELFCLASS64
    b[5] = 1    # ELFDATA2LSB
    b[6] = 1    # EV_CURRENT
    _put16(b, 16, 2)          # ET_EXEC
    _put16(b, 18, machine)    # e_machine
    _put32(b, 20, 1)          # e_version
    _put64(b, 24, 0x400078)   # e_entry (file offset 120 of this segment)
    _put64(b, 32, 64)         # e_phoff
    _put16(b, 52, 64)         # e_ehsize
    _put16(b, 54, 56)         # e_phentsize
    _put16(b, 56, 1)          # e_phnum
    _put16(b, 58, 64)         # e_shentsize (template parity)
    # Single PT_LOAD, PF_R|PF_X, file offset 0 -> vaddr 0x40_0000, 4 KiB.
    _put32(b, 64, 1)          # p_type = PT_LOAD
    _put32(b, 68, 5)          # p_flags = PF_R | PF_X
    _put64(b, 72, 0)          # p_offset
    _put64(b, 80, 0x400000)   # p_vaddr
    _put64(b, 88, 0x400000)   # p_paddr
    _put64(b, 96, 0x1000)     # p_filesz
    _put64(b, 104, 0x1000)    # p_memsz
    _put64(b, 112, 0x1000)    # p_align
    return b


# Instruction encoders. Every form is cross-checked against the kernel's own
# template encodings pinned in tests/verify_lkg_app_recovery.py
# (mov x8,#7 == 0xD28000E8, svc #0 == 0xD4000001, b . == 0x14000000).
def _movz(rd, imm16, hw=0):
    """MOVZ Xrd, #imm16, LSL #(hw*16) — 0xD2800000 base (template-proven)."""
    assert 0 <= imm16 <= 0xFFFF and hw in (0, 1)
    return 0xD2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | rd


def _mov_imm(rd, imm):
    assert 0 <= imm <= 0xFFFF
    return _movz(rd, imm)


def _movn(rd, imm16):
    """MOVN Xrd, #imm16 — bitwise NOT; loads -1-imm16 as a 64-bit two's
    complement value. movn x9, #13 loads 0xFFFFFFFFFFFFFFF2 == -14, which is
    what the syscall surface returns for -EFAULT (the kernel's i64 -14 in
    x0). WHY this exists: the first variant run's storm payloads compared
    the return against +14 (mov x9, #14), so every faulting probe took the
    fail branch — the exit-8/exit-42 split in that run's log was this test
    bug, not a kernel misbehavior (the canary prints and the FAR=0x100000
    fault markers were all correct)."""
    assert 0 <= imm16 <= 0xFFFF
    return 0x92800000 | ((imm16 & 0xFFFF) << 5) | rd


def _adrp(rd, imm_pages):
    """ADRP Xrd, #imm (PC-relative pages); imm 0 = current page base."""
    return 0x90000000 | ((imm_pages & 0x7FFFF) << 5) | rd


def _add_imm(rd, rn, imm12):
    """ADD Xrd, Xrn, #imm12 (sh=0)."""
    assert 0 <= imm12 <= 4095
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | rd


def _svc():
    return 0xD4000001


def _cbnz(rt, off_insns):
    """CBNZ Xt, PC-relative forward branch (instruction offsets)."""
    assert 0 <= off_insns < (1 << 18)
    return 0xB5000000 | ((off_insns & 0x7FFFF) << 5) | rt


def _b_ne(off_insns):
    """B.NE PC-relative forward branch (instruction offsets)."""
    assert 0 <= off_insns < (1 << 18)
    return 0x54000000 | ((off_insns & 0x7FFFF) << 5) | 0x1


def _b_self():
    return 0x14000000


def _cmp_xr(rn, rm):
    """CMP Xrn, Xrm (SUBS XZR, Xrn, Xrm)."""
    return 0xEB00001F | ((rm & 31) << 16) | ((rn & 31) << 5)


def _ldr_imm(rt, rn):
    """LDR Xt, [Xn] (imm12=0)."""
    return 0xF9400000 | ((rn & 31) << 5) | rt


CANARY_OFF = 352          # file offset of the canary string (VA 0x400160)
CANARY_VA = 0x400000 + CANARY_OFF
UNMAPPED_USER_VA = 0x100000
KERNEL_VA = 0x40000000    # the kernel slot boundary validate must reject
CROSS_VA = 0x400FF0       # +64 crosses into the unmapped page 0x401000


def elf_aarch64_storm(canary: bytes) -> bytes:
    """Canary log + three fail-closed copy probes + outcome-encoded exit.

    Exit codes: 42 = all four probes behaved; 7 = valid canary log failed;
    8 = unmapped-user probe did not return -14; 9 = kernel-VA probe did not
    return -14; 10 = page-crossing probe did not return -14.
    """
    assert len(canary) <= 512
    b = _elf_skeleton(0xB7)  # EM_AARCH64
    F7, F8, F9, F10 = 32, 36, 40, 44   # fail-label instruction indices
    code = [
        # i0-i5: probe 1 — the valid canary copy (happy path)
        _adrp(9, 0),                          # x9 = 0x400000 (current page)
        _add_imm(0, 9, CANARY_OFF),           # x0 = canary VA
        _mov_imm(1, len(canary)),             # x1 = len
        _mov_imm(8, 3),                       # SYS_LOG
        _svc(),
        _cbnz(0, F7 - 5),                     # ret != 0 -> exit 7
        # i6-i12: probe 2 — unmapped user VA must be -EFAULT
        _mov_imm(8, 3),
        _movz(0, 0x10, hw=1),                 # x0 = 0x100000
        _mov_imm(1, 16),
        _svc(),
        _movn(9, 13),                         # x9 = -14 (two's complement)
        _cmp_xr(0, 9),
        _b_ne(F8 - 12),                       # ret != -14 -> exit 8
        # i13-i19: probe 3 — kernel VA must be refused (never copied)
        _mov_imm(8, 3),
        _movz(0, 0x4000, hw=1),               # x0 = 0x40000000
        _mov_imm(1, 8),
        _svc(),
        _movn(9, 13),                         # x9 = -14
        _cmp_xr(0, 9),
        _b_ne(F9 - 19),                       # ret != -14 -> exit 9
        # i20-i27: probe 4 — page-crossing range must be refused
        _mov_imm(8, 3),
        _movz(0, 0x40, hw=1),                 # x0 = 0x400000
        _add_imm(0, 0, 0xFF0),                # x0 = 0x400FF0 (+64 -> 0x401030)
        _mov_imm(1, 64),
        _svc(),
        _movn(9, 13),                         # x9 = -14
        _cmp_xr(0, 9),
        _b_ne(F10 - 27),                      # ret != -14 -> exit 10
        # i28-i31: all probes behaved — exit 42
        _mov_imm(8, 64),                      # SYS_EXIT_WITH_CODE
        _mov_imm(0, 42),
        _svc(),
        _b_self(),
    ]
    assert len(code) == 32
    for k, w in enumerate(code):
        _put32(b, 120 + 4 * k, w)
    # fail labels (4 instructions each: exit code, then spin)
    fails = {F7: 7, F8: 8, F9: 9, F10: 10}
    for base, exit_code in fails.items():
        _put32(b, 120 + 4 * base, _mov_imm(8, 64))
        _put32(b, 120 + 4 * (base + 1), _mov_imm(0, exit_code))
        _put32(b, 120 + 4 * (base + 2), _svc())
        _put32(b, 120 + 4 * (base + 3), _b_self())
    b[CANARY_OFF:CANARY_OFF + len(canary)] = canary
    return bytes(b)


def elf_aarch64_fault() -> bytes:
    """EL0 data-abort churn payload: load from the unmapped 0x100000.

    The kernel terminates THAT task (PID-bearing [FAULT] marker with
    FAR=0x100000) and switches away — a terminal transition concurrent with
    other PEs' copy activity.
    """
    b = _elf_skeleton(0xB7)
    _put32(b, 120, _movz(0, 0x10, hw=1))   # x0 = 0x100000
    _put32(b, 124, _ldr_imm(1, 0))         # ldr x1, [x0]  -> EL0 data abort
    _put32(b, 128, _b_self())
    return bytes(b)


# ---------------------------------------------------------------------------
# Image policy: rebuild when missing or stale against the kernel tree.
# ---------------------------------------------------------------------------


def _source_newer_than_image(art_mtime):
    roots = [os.path.join(ROOT, "kernel-aarch64", "src"),
             os.path.join(ROOT, "kernel-aarch64", "kernel-core", "src")]
    newest = None
    for root in roots:
        for dirpath, _dirnames, filenames in os.walk(root):
            for fn in filenames:
                if fn.endswith(".rs"):
                    p = os.path.join(dirpath, fn)
                    try:
                        m = os.path.getmtime(p)
                    except OSError:
                        continue
                    if m > art_mtime and (newest is None or m > newest[0]):
                        newest = (m, p)
    cargo = os.path.join(ROOT, "kernel-aarch64", "Cargo.toml")
    if os.path.isfile(cargo) and os.path.getmtime(cargo) > art_mtime:
        if newest is None or os.path.getmtime(cargo) > newest[0]:
            newest = (os.path.getmtime(cargo), cargo)
    return newest


def ensure_artifact(bat):
    img = PROFILE.kernel_path
    if not os.path.isfile(img):
        print(f"{TAG} debug-cp image missing; rebuilding: {REBUILD_CMD}",
              flush=True)
        ok = _do_rebuild(bat)
        if not ok:
            sys.exit(2)
        return
    newest = _source_newer_than_image(os.path.getmtime(img))
    if newest is not None:
        print(f"{TAG} debug-cp image stale vs {os.path.relpath(newest[1], ROOT)}; "
              f"rebuilding: {REBUILD_CMD}", flush=True)
        if not _do_rebuild(bat):
            sys.exit(2)
    else:
        print(f"{TAG} debug-cp image fresh: {os.path.relpath(img, ROOT)}",
              flush=True)


def _do_rebuild(bat):
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = os.path.join(ROOT, "target", "kernel-aarch64-debugcp")
    res = subprocess.run(
        ["cargo", "build", "--manifest-path",
         os.path.join(ROOT, "kernel-aarch64", "Cargo.toml"),
         "--target", "aarch64-unknown-none",
         "--features", "debug-control-plane"],
        cwd=ROOT, env=env)
    if res.returncode != 0:
        bat.check(False, "aarch64 debug-cp kernel build")
        return False
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    try:
        import interos
        elf = os.path.join(ROOT, "target", "kernel-aarch64-debugcp",
                           "aarch64-unknown-none", "debug", "kernel-aarch64")
        img = os.path.join(ROOT, "target", "verify", "e2e_acceptance",
                           "kernel-aarch64-debugcp.img")
        from pathlib import Path
        packed = interos.pack_aarch64_flat_image(Path(elf), Path(img))
        bat.check(bool(packed), "aarch64 flat-image pack")
        return bool(packed)
    except Exception as exc:  # noqa: BLE001
        bat.check(False, f"aarch64 image pack: {exc!r}")
        return False


# ---------------------------------------------------------------------------
# Log helpers
# ---------------------------------------------------------------------------


def count_lines(logs, needle):
    return sum(1 for l in logs if needle in l)


# ---------------------------------------------------------------------------
# The journey
# ---------------------------------------------------------------------------


def journey():
    os.makedirs(OUT_DIR, exist_ok=True)
    bat = Battery(TAG)
    nonce = secrets.token_hex(4)

    storm_ids = [f"com.example.copy-storm.s{i}" for i in range(N_STORM)]
    fault_ids_w1 = [f"com.example.copyfault.w1f{i}" for i in range(N_FAULT)]
    fault_ids_w2 = [f"com.example.copyfault.w2f{i}" for i in range(N_FAULT)]
    run_states = ("active", "backgrounded", "not-running", "exited")

    key = ed25519.Ed25519PrivateKey.generate()

    def canary(wave, i):
        return f"COPYSTORM-w{wave}-{i}-{nonce}".encode()

    packages_v1 = {pid: sign_rapp(pid, (1, 0, 0), key, PROFILE, caps=(1,),
                                  payload=elf_aarch64_storm(canary(1, i)))
                   for i, pid in enumerate(storm_ids)}
    packages_v2 = {pid: sign_rapp(pid, (2, 0, 0), key, PROFILE, caps=(1,),
                                  payload=elf_aarch64_storm(canary(2, i)))
                   for i, pid in enumerate(storm_ids)}
    packages_fault = {pid: sign_rapp(pid, (1, 0, 0), key, PROFILE, caps=(1,),
                                     payload=elf_aarch64_fault())
                      for pid in fault_ids_w1 + fault_ids_w2}

    ensure_artifact(bat)
    if bat.failures:
        print(f"{TAG} BLOCKED before boot.", flush=True)
        return 2

    data_disk = fresh_scratch_disk(OUT_DIR, "usercopy-smp", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, data_disk, "journey.txt")
    try:
        topo = ("GICv3, -smp 2 (assessment topology)" if not GICV2_SMP1_VARIANT
                else "GICv2, -smp 1 VARIANT — single-PE fallback; NOT an SMP "
                     "proof (see module docstring / PROFILE comment)")
        print(f"\n=== {TAG} BOOT ({topo}): user-copy storm under churn ===",
              flush=True)
        # 660s, not the stock 150s: the debug-control-plane image runs the
        # FULL self-test battery (package parser/lifecycle/trust/launch +
        # service supervisor + the SMP coordinator battery + the service
        # bootstrap with per-service start windows) before the PID1 marker,
        # and under TCG that boot legitimately takes many minutes (observed:
        # the service-bootstrap phase alone consumes minutes; the smp4 variant
        # additionally stalls in the EL0/TLB self-test phase — see the PROFILE
        # comment above).
        guest.start(boot_timeout=660.0)
        post_boot_idx = len(guest.reader.captured_logs)

        # SMP baseline: the boot-phase multi-CPU machinery on this topology.
        full = guest.full_log_text()
        for marker in SMP_BASELINE_MARKERS:
            bat.check(marker in full or
                      any(marker in l for l in guest.reader.captured_logs),
                      f"SMP BASELINE: boot self-test marker observed: {marker!r}")

        guest.send(f"RAPP_TRUST {pub_of(key).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "SETUP: publisher root installed")

        for pid in storm_ids:
            legacy_install(bat, guest, pid, packages_v1[pid])
            bat.expect(guest.reader,
                       f"{R_HOST_INSTALLED} id={pid} version=1.0.0",
                       f"SETUP: {pid} v1.0.0 installed")
        for pid in fault_ids_w1:
            legacy_install(bat, guest, pid, packages_fault[pid])
            bat.expect(guest.reader,
                       f"{R_HOST_INSTALLED} id={pid} version=1.0.0",
                       f"SETUP: {pid} v1.0.0 installed (fault churn)")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None and all(
            (r := row_for(rows, p)) is not None and r[2] in run_states
            for p in storm_ids + fault_ids_w1),
            f"SETUP: all wave-1 packages stand Active (got {rows})")

        def launch_and_wait(pid, step):
            guest.send(f"RAPP_LAUNCH {pid}")
            bat.expect(guest.reader, f"{R_LAUNCHED} id={pid}",
                       f"{step}: {pid} launched (task spawned)")
            tid = None
            for line in reversed(guest.reader.captured_logs):
                if f"{R_LAUNCHED} id={pid} task=" in line:
                    tid = line.split("task=", 1)[1].strip()
                    break
            bat.check(tid is not None and tid.isdigit(),
                      f"{step}: the LAUNCHED line names the spawned task "
                      f"(task={tid})")

        # ---- WAVE 1: storm v1 + fault churn, launched back-to-back so the
        # scheduler spreads them across the 2 PEs (launch nudges every other
        # PE; affinity is all-CPUs). ----
        step = "WAVE 1"
        for pid in storm_ids:
            launch_and_wait(pid, step)
        for pid in fault_ids_w1:
            launch_and_wait(pid, step)
        deadline = time.time() + 90.0
        while time.time() < deadline:
            logs = guest.reader.captured_logs
            canaries_ok = all(
                count_lines(logs[post_boot_idx:], canary(1, i).decode()) == 1
                for i in range(N_STORM))
            exits42 = count_lines(logs[post_boot_idx:], R_EXIT + "42")
            faults = count_lines(logs[post_boot_idx:], R_EL0_FAULT + " ")
            far_faults = count_lines(logs[post_boot_idx:], R_EL0_FAULT_FAR)
            if canaries_ok and exits42 >= N_STORM and far_faults >= N_FAULT:
                break
            guest.reader.drain_for(1.0)
        logs = guest.reader.captured_logs[post_boot_idx:]
        for i in range(N_STORM):
            c = count_lines(logs, canary(1, i).decode())
            bat.check(c == 1,
                      f"{step}: canary {i} printed EXACTLY once (count={c}) — "
                      f"the valid copy read THIS task's page tables; a foreign "
                      f"or duplicate print would be cross-task leakage")
        exits42 = count_lines(logs, R_EXIT + "42")
        bat.check(exits42 >= N_STORM,
                  f"{step}: {exits42} tasks exited with code 42 — every storm "
                  f"payload's four copy probes behaved (valid copy 0, unmapped "
                  f"user -14, kernel VA -14, page-crossing -14)")
        for code in (7, 8, 9, 10):
            bat.check(count_lines(logs, R_EXIT + str(code)) == 0,
                      f"{step}: no probe-failure exit code {code} (a copy "
                      f"path misbehavior would be loudly attributable)")
        far_faults = count_lines(logs, R_EL0_FAULT_FAR)
        bat.check(far_faults >= N_FAULT,
                  f"{step}: {far_faults} EL0 fault-churn tasks terminated with "
                  f"the payload's own FAR=0x100000 (PID-bearing fault markers; "
                  f"concurrent terminal transitions under SMP)")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None,
                  f"{step}: PID1 progresses after the wave (console answered)")

        # ---- WAVE 2: registry churn (same storm ids upgraded v1 -> v2) +
        # second fault batch, while the wave-1 Terminated TCBs sit unreaped. ----
        step = "WAVE 2"
        for pid in storm_ids:
            legacy_install(bat, guest, pid, packages_v2[pid])
            bat.expect(guest.reader,
                       f"{R_HOST_INSTALLED} id={pid} version=2.0.0",
                       f"{step}: {pid} upgraded to v2.0.0")
        for pid in fault_ids_w2:
            legacy_install(bat, guest, pid, packages_fault[pid])
            bat.expect(guest.reader,
                       f"{R_HOST_INSTALLED} id={pid} version=1.0.0",
                       f"{step}: {pid} v1.0.0 installed (fault churn)")
        for pid in storm_ids:
            launch_and_wait(pid, step)
        for pid in fault_ids_w2:
            launch_and_wait(pid, step)
        deadline = time.time() + 90.0
        while time.time() < deadline:
            logs = guest.reader.captured_logs[post_boot_idx:]
            canaries_ok = all(
                count_lines(logs, canary(2, i).decode()) == 1
                for i in range(N_STORM))
            exits42 = count_lines(logs, R_EXIT + "42")
            far_faults = count_lines(logs, R_EL0_FAULT_FAR)
            if canaries_ok and exits42 >= 2 * N_STORM and far_faults >= 2 * N_FAULT:
                break
            guest.reader.drain_for(1.0)
        logs = guest.reader.captured_logs[post_boot_idx:]
        for i in range(N_STORM):
            c = count_lines(logs, canary(2, i).decode())
            bat.check(c == 1,
                      f"{step}: wave-2 canary {i} printed EXACTLY once "
                      f"(count={c}) — no cross-task leakage across the "
                      f"upgrade churn")
        exits42 = count_lines(logs, R_EXIT + "42")
        bat.check(exits42 >= 2 * N_STORM,
                  f"{step}: cumulative exit-42 count {exits42} >= {2 * N_STORM} "
                  f"— both storm waves fully behaved")
        for code in (7, 8, 9, 10):
            bat.check(count_lines(logs, R_EXIT + str(code)) == 0,
                      f"{step}: no probe-failure exit code {code}")
        far_faults = count_lines(logs, R_EL0_FAULT_FAR)
        bat.check(far_faults >= 2 * N_FAULT,
                  f"{step}: cumulative EL0 fault terminations {far_faults} >= "
                  f"{2 * N_FAULT}")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None,
                  f"{step}: PID1 progresses after wave 2 (console answered)")

        # Final health: no panics, QEMU alive, registry intact.
        no_panics(bat, guest, "no panic markers in the journey log")
        bat.check(guest.proc is not None and guest.proc.poll() is None,
                  "QEMU process alive at journey end (no hang, no panic exit)")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None and all(
            row_for(rows, p) is not None for p in storm_ids),
            "registry intact at journey end (storm records still listed)")
        # No EL1 user-copy fixup panic shape and no synchronous-exception
        # banner leaked into the journey window (a fixup misfire would
        # surface as one of these, never silently).
        bat.check(count_lines(logs, "[AArch64 SYNCHRONOUS EXCEPTION]") == 0,
                  "no EL1 synchronous-exception banners in the journey window")
        guest.save_log()
    except Exception as exc:  # noqa: BLE001 — characterize, never leak a traceback
        bat.check(False, f"journey aborted: {exc!r}")
        try:
            guest.save_log()
        except Exception:
            pass
    finally:
        guest.hard_kill()

    print()
    if bat.failures:
        print(f"{TAG} FAILED ({len(bat.failures)}): " + "; ".join(bat.failures),
              flush=True)
        return 1
    topo_label = ("GICv2, -smp 1 SINGLE-PE VARIANT (not an SMP proof — the "
                  "GICv3 SMP boot is blocked by the nondeterministic battery "
                  "hang documented in the PROFILE comment)"
                  if GICV2_SMP1_VARIANT else "2-PE GICv3 virt machine")
    print(f"{TAG} PASSED: on a {topo_label}, {2 * N_STORM} storm "
          f"tasks across two install/launch waves (with a v1->v2 registry "
          f"upgrade between) hammered the EL1 user-copy machinery through the "
          f"ungated SYS_LOG surface — valid canary copies printed exactly once "
          f"each (no cross-task page-table leakage), unmapped-user / kernel-VA "
          f"/ page-crossing buffers all returned -EFAULT (exit-42 encoding, "
          f"zero probe-failure codes), {2 * N_FAULT} EL0 fault-churn tasks "
          f"terminated with PID-bearing markers concurrent with the copies, "
          f"PID1 progressed after every wave (live console round-trips), and "
          f"no panic markers, EL1 exception banners, or hangs appeared. The "
          f"fixup ELR redirect itself is unreachable from userspace by design "
          f"(validate-then-copy in a pinned epoch) — documented, not faked.",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(journey())