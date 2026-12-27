#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""InterOS Core — RISC-V 64 fault-path adversarial contention journey.

WHAT THIS IS
    The adversarial proof demanded by the external assessment's Scenario 1:
    userspace payloads that fault REPEATEDLY under scheduler-lock pressure,
    driven through the REAL supply path (signed RAPP install over the console,
    RAPP_LAUNCH, the trap fault path), asserting for every fault:

      * THAT task terminates (per-task correlation: each payload logs a unique
        canary through the ungated SYS_LOG, then faults at a UNIQUE unmapped
        VA; the [TRAP:PAGE_FAULT] line carries that exact addr, and the
        termination marker lands on the very next line of the same handler
        invocation);
      * PID1/kernel keeps making progress (a live STUDIO_PKG_LIST round-trip
        answers after every fault batch — the console poll runs in PID1's
        syscall context, so an answer proves PID1 resumed);
      * no task re-faults (the cumulative termination-marker count equals the
        cumulative U-mode page-fault count exactly: a faulted task is never
        scheduled again, so a re-fault storm would show up as excess markers);
      * no hang (every wait is bounded; the QEMU process is checked alive and
        the console responsive at the end);
      * no panic markers anywhere;
      * the clean-exit path still works AFTER the fault storm (two clean
        packages exit with code 0 post-storm — the scheduler is not degraded).

THE LOCK-DISCIPLINE PROOF THIS TEST EXERCISES (source map at time of writing)
    Single-hart riscv64 (QEMU virt, -smp 1). Every U-mode fault path in
    kernel-riscv64/src/trap.rs funnels into ONE terminator:

      trap.rs:495-509   page fault (12/13/15): S-mode -> panic (fail closed);
                        U-mode -> terminate_and_park_user_task(-11, ...)
      trap.rs:511-523   illegal instruction (2): same shape, code -4
      trap.rs:524-537   any other U-mode exception: same shape, code -1
      trap.rs:314-376   terminate_and_park_user_task:
                          - SCHEDULER.lock() (BLOCKING) for the exit + context
                            scrub   (trap.rs:316, 340)
                          - aspace deactivate / kernel satp under the lock
                          - park loop: yield_now + wfi(SIE on)

    SCHEDULER is an IrqSpinLock (task.rs:1647): lock() masks sstatus.SIE
    BEFORE spinning and restores it on drop (task.rs:1599-1620). Therefore:
      * a nested trap on this hart while the lock is held is impossible from
        an interrupt (SIE masked; hardware also clears SIE at trap entry, so
        trap_handler itself runs with SIE clear until the park loop's wfi
        window);
      * the only possible blocker of the blocking lock() in the fault path is
        ANOTHER hart holding the lock — and this configuration runs one hart,
        so lock() cannot block at all: termination always completes;
      * the try_lock() sites (stack_guard_on_trap_entry task.rs:349,
        record_stack_high_water task.rs:283, try_yield_from_irq task.rs:1682)
        are sampling/instrumentation and the IRQ yield hook: a contended lock
        skips the SAMPLE, never a termination. (The assessment's claim that
        the fault paths use try_lock and leave `exited` false is stale: it
        described the pre-F3 shape; HEAD uses the blocking lock at
        trap.rs:316/340.)
    The faulting task parks AFTER being marked Exited; its first park-loop
    yield_now() switches to PID1 via prepare_switch + switch_context_discard_prev
    (task.rs:1649-1675, discard contract task.rs:765-862), so the hart returns
    to PID1 immediately — the park loop is a tail, not a blocker.

    Contention vectors concretely analyzed (single hart):
      * fault-inside-handler-while-lock-held: an interrupt cannot fire while
        the lock is held (SIE masked); a synchronous S-mode fault while the
        lock is held would be a kernel bug and fails closed via panic — it is
        NOT a userspace-reachable path (the riscv64 copy paths validate the
        page-table walk BEFORE the raw copy under SUM, syscall.rs:100-163, so
        a bad user pointer in a syscall returns -EFAULT without trapping).
      * interrupt-nested yield: the park loop's wfi window has SIE on; the
        only unmasked external source is UART0 (main.rs:960), whose PLIC
        handler takes no locks (plic.rs:187); the supervisor timer is never
        armed at runtime (enable_timer_interrupts is opt-in and not called),
        so try_yield_from_irq cannot run against a held lock.
      * malicious repeated faulting: a faulted task is Exited and never
        scheduled again (prepare_switch picks Ready only), so "repeated
        faulting" can only mean repeated SPAWN-and-fault — exactly what this
        journey drives: 9 sequential fault tasks in batches of 3 pending
        Ready tasks, each terminated once, zero excess markers.

WHAT THIS DOES NOT PROVE (platform truth)
    * QEMU-verified on a simulated single-hart virt machine. Multi-hart
      contention (two harts spinning on SCHEDULER simultaneously) is NOT
      exercised: this kernel configuration boots one hart and the secondary
      harts are never brought up, so the blocking lock() in the fault path is
      proven non-blocking BY CONFIGURATION, not by SMP stress.
    * The park loop's wfi wake path under a UART interrupt storm is exercised
      only incidentally (the journey's own console traffic wakes it).
    * Reaping of the faulted tasks is NOT driven (no console reap verb exists;
      PID1 does not reap children): the journey proves termination + progress,
      not teardown of the faulted TCBs.

IMAGE POLICY
    The debug-control-plane ELF (target/kernel-riscv64-debugcp/...) is
    REBUILT from the current tree when missing or stale against the kernel
    sources under test (this is a fault-path test, not an artifact-pinned
    acceptance gate); the build command is printed. The data drive is a FRESH
    per-run scratch file (cache=directsync, no snapshot); the canonical master
    data disk is never attached.

RUN
    python tests/verify_riscv_fault_contention.py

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
    RISCV64_PROFILE,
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
OUT_DIR = os.path.abspath(os.path.join("target", "verify_riscv_fault_contention"))
PROFILE = RISCV64_PROFILE
TAG = PROFILE.tag

PUB = "fault-contention-dev"

BATCH_SIZE = 3
# f00..f08: two fault batches of 3 before the storm, then the clean exits,
# then f06..f08 as the post-clean fault batch. WHY only 9 fault ids + 2 clean
# (11 installs): the device's package journal/blob store has a capacity
# boundary between 12 and 16 unique records (observed: the 16th unique
# install was refused fail-closed with "[RAPP_HOST] REJECT registry
# activation failed" while the 15th installed cleanly; the aarch64 sibling
# journey installs 12 without incident). The refusal is CORRECT kernel
# behavior -- the journey stays at or below 11 installs so it tests the
# fault path, not the capacity gate.
N_FAULT = 9
N_CLEAN = 2                                # clean-exit tasks after the storm
DISK_BYTES = 512 * 1024 * 1024

# Kernel-observable markers (pinned against the sources at time of writing):
#   kernel-riscv64/src/trap.rs:497-508  fault + termination lines
#   kernel-riscv64/src/syscall.rs:421   clean exit line
#   kernel-riscv64/src/input_queue.rs   console transaction lines
R_FAULT_TERM = "[TRAP] Faulted userspace task marked exited: true"
R_PF_PREFIX = "[TRAP:PAGE_FAULT] mode=U"
R_EXIT0 = "[SYSCALL:EXIT] Task exited with code 0"
R_STUDIO_END = "[STUDIO_PKG] END"

REBUILD_CMD = (
    "CARGO_TARGET_DIR=target/kernel-riscv64-debugcp "
    "cargo build --manifest-path kernel-riscv64/Cargo.toml "
    "--target riscv64gc-unknown-none-elf --features debug-control-plane"
)

# Sources whose mtime gates image freshness (the kernel-riscv64 units the
# journey drives: trap/task fault path, syscall surface, console verbs, ELF
# loader, MMU, boot sequence).
FRESHNESS_SOURCES = [
    os.path.join(ROOT, "kernel-riscv64", "src", name)
    for name in ("trap.rs", "task.rs", "syscall.rs", "input_queue.rs",
                 "elf.rs", "mmu.rs", "main.rs")
] + [os.path.join(ROOT, "kernel-riscv64", "Cargo.toml")]


# ---------------------------------------------------------------------------
# Payload builders (byte-for-byte geometry clones of the kernel's own launch
# self-test template: 4 KiB ET_EXEC, EM_RISCV, single RX PT_LOAD at 0x40_0000,
# entry 0x40_0078 — the same skeleton tests/verify_lkg_app_recovery.py uses)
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


def _li(rd, imm):
    """addi rd, x0, imm (li pseudo) — small non-negative immediates only."""
    assert 0 <= imm < 2048
    return (imm << 20) | (rd << 7) | 0x13


def _lui(rd, imm20):
    """LUI: U-type — the 20-bit immediate lives in instruction bits [31:12]
    and the loaded value is imm << 12. Cross-check: the kernel's own fault
    containment payload encodes 'lui a0, 0x10' (VA 0x10000) as 0x00010537
    (kernel-riscv64/src/main.rs), i.e. (0x10 << 12) | (10 << 7) | 0x37."""
    assert 0 <= imm20 < (1 << 20)
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x37


CANARY_OFF = 200   # file offset of the canary string (VA 0x4000C8)

# ELF header sanity: offsets 48..64 carry e_flags/e_ehsize/e_phentsize/
# e_phnum/e_shentsize, and the kernel loader validates e_ehsize == 64
# (kernel-riscv64/src/elf.rs:32-37); the program header table sits at
# e_phoff = 64..120. The canary must live clear of all of those.
assert CANARY_OFF >= 152, "canary must clear the header, phdr and code regions"


def elf_riscv_fault(canary: bytes, fault_page_hi: int) -> bytes:
    """A payload that logs its canary through the ungated SYS_LOG, then takes
    a U-mode LOAD page fault at the unique unmapped VA fault_page_hi << 12.

    Code at file offset 120 (VA 0x40_0078):
      li a7, 3            SYS_LOG (ungated; empty-cap launched task reachable)
      lui a0, 0x400       0x400000
      addi a0, a0, 0xC8   canary VA 0x40_00C8 (file offset 200, same RX seg)
      li a1, len
      ecall               prints the canary
      lui a0, fault_page_hi
      ld a1, 0(a0)        LOAD PAGE FAULT (cause 13) at VA fault_page_hi<<12
      j .                 unreachable
    """
    assert len(canary) <= 72, "canary must fit at offset 200 inside the segment"
    b = _elf_skeleton(0xF3)  # EM_RISCV
    canary_lo = CANARY_OFF & 0xFFF
    words = [
        _li(17, 3),                                   # li a7, 3 (SYS_LOG)
        _lui(10, 0x400),                              # lui a0, 0x400
        (canary_lo << 20) | (10 << 15) | (10 << 7) | 0x13,  # addi a0, a0, lo
        _li(11, len(canary)),                         # li a1, len
        0x00000073,                                   # ecall
        _lui(10, fault_page_hi),                      # lui a0, 0x20+i
        0x00053583,                                   # ld a1, 0(a0)  (the fault)
        0x0000006F,                                   # j .
    ]
    for k, w in enumerate(words):
        _put32(b, 120 + 4 * k, w)
    b[CANARY_OFF:CANARY_OFF + len(canary)] = canary
    return bytes(b)


def elf_riscv_exit0() -> bytes:
    """Clone of the kernel-riscv64 launch self-test template: SYS_GET_TASK_ID
    then SYS_EXIT(0), then spin (tests/verify_lkg_app_recovery.py parity)."""
    b = _elf_skeleton(0xF3)
    b[120:124] = _li(17, 7).to_bytes(4, "little")          # li a7, 7
    b[124:128] = (0x00000073).to_bytes(4, "little")        # ecall
    b[128:132] = _li(17, 2).to_bytes(4, "little")          # li a7, 2
    b[132:136] = _li(10, 0).to_bytes(4, "little")          # li a0, 0
    b[136:140] = (0x00000073).to_bytes(4, "little")        # ecall
    b[140:144] = (0x0000006F).to_bytes(4, "little")        # j .
    return bytes(b)


def fault_va(index: int) -> int:
    """The unique unmapped fault VA of fault task `index` (0x20000 + i*0x1000;
    the kernel's own fault-containment self-test proves the 0x10000-page range
    is unmapped in a launched payload's Sv39 space: code at 0x40_0000, stack
    at 0x0400_0000). The pages start at 0x20000 — deliberately clear of the
    boot self-test's own 0x10000 containment fault so every journey marker is
    unique to this journey."""
    return (0x20 + index) << 12


# ---------------------------------------------------------------------------
# Image policy: rebuild when missing or stale (fault-path test, not an
# artifact-pinned acceptance gate).
# ---------------------------------------------------------------------------


def _rebuild(bat, why):
    print(f"{TAG} debug-cp ELF {why}; rebuilding: {REBUILD_CMD}", flush=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = os.path.join(ROOT, "target", "kernel-riscv64-debugcp")
    res = subprocess.run(
        ["cargo", "build", "--manifest-path",
         os.path.join(ROOT, "kernel-riscv64", "Cargo.toml"),
         "--target", "riscv64gc-unknown-none-elf",
         "--features", "debug-control-plane"],
        cwd=ROOT, env=env)
    bat.check(res.returncode == 0, f"debug-cp ELF rebuilt ({why})")
    if res.returncode != 0 or not os.path.isfile(PROFILE.kernel_path):
        sys.exit(2)


def ensure_artifact(bat):
    path = PROFILE.kernel_path
    if not os.path.isfile(path):
        _rebuild(bat, "missing")
        return
    art_mtime = os.path.getmtime(path)
    newer = sorted((os.path.getmtime(s), s) for s in FRESHNESS_SOURCES
                   if os.path.isfile(s) and os.path.getmtime(s) > art_mtime)
    if newer:
        _rebuild(bat, f"stale vs {len(newer)} source(s), newest "
                      f"{os.path.relpath(newer[-1][1], ROOT)}")
    else:
        print(f"{TAG} debug-cp ELF fresh: {os.path.relpath(path, ROOT)}",
              flush=True)


# ---------------------------------------------------------------------------
# Log helpers
# ---------------------------------------------------------------------------


def count_lines(logs, needle):
    return sum(1 for l in logs if needle in l)


def find_line(logs, needle, start=0):
    for i in range(start, len(logs)):
        if needle in logs[i]:
            return i
    return None


# ---------------------------------------------------------------------------
# The journey
# ---------------------------------------------------------------------------


def journey():
    os.makedirs(OUT_DIR, exist_ok=True)
    bat = Battery(TAG)
    nonce = secrets.token_hex(4)

    fault_ids = [f"com.example.faultstorm.f{i:02d}" for i in range(N_FAULT)]
    clean_ids = [f"com.example.faultclean.c{i}" for i in range(N_CLEAN)]
    canaries = [f"FAULTSTORM-{i}-{nonce}".encode() for i in range(N_FAULT)]

    key = ed25519.Ed25519PrivateKey.generate()
    packages = {}
    for i, pid in enumerate(fault_ids):
        packages[pid] = sign_rapp(
            pid, (1, 0, 0), key, PROFILE,
            caps=(1,), payload=elf_riscv_fault(canaries[i], 0x20 + i))
    for pid in clean_ids:
        packages[pid] = sign_rapp(
            pid, (1, 0, 0), key, PROFILE, caps=(1,), payload=elf_riscv_exit0())

    ensure_artifact(bat)
    if bat.failures:
        print(f"{TAG} BLOCKED before boot.", flush=True)
        return 2

    data_disk = fresh_scratch_disk(OUT_DIR, "faultcontention", DISK_BYTES)
    guest = Guest(PROFILE, OUT_DIR, data_disk, "journey.txt")
    try:
        print(f"\n=== {TAG} BOOT: repeated U-mode fault tasks under the real "
              f"launch path ===", flush=True)
        guest.start(boot_timeout=150.0)
        post_boot_idx = len(guest.reader.captured_logs)

        # Trust the publisher, install the fault storm + clean-exit packages.
        guest.send(f"RAPP_TRUST {pub_of(key).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "SETUP: publisher root installed")
        for pid in fault_ids + clean_ids:
            installed = False
            for attempt in (1, 2):
                # One retry: under host contention a console chunk-ack can
                # stall past the transfer library's 45s bound (observed once
                # on the 16th package of a loaded run); a fresh RAPP_BEGIN
                # restarts the transfer cleanly.
                if legacy_install(bat, guest, pid, packages[pid]):
                    installed = guest.reader.wait_for(
                        f"{R_HOST_INSTALLED} id={pid} version=1.0.0",
                        timeout=120.0)
                    if installed:
                        break
                    print(f"{TAG} install of {pid} attempt {attempt} did not "
                          f"reach INSTALLED; retrying", flush=True)
                else:
                    print(f"{TAG} transfer of {pid} attempt {attempt} failed; "
                          f"retrying", flush=True)
            bat.check(installed, f"SETUP: {pid} v1.0.0 installed")
        rows = studio_rows(bat, guest)
        run_states = ("active", "backgrounded", "not-running", "exited")
        all_active = rows is not None and all(
            (r := row_for(rows, p)) is not None and r[2] in run_states
            for p in fault_ids + clean_ids)
        bat.check(all_active,
                  f"SETUP: all {N_FAULT + N_CLEAN} packages stand Active in "
                  f"the registry (got {rows})")

        def observe_fault_batch(ids, step):
            """Launch a batch, then prove per task: canary logged, unique-VA
            page fault, termination marker on the NEXT line of the same
            handler invocation, and PID1 progress via a live console
            round-trip. Unique markers make every wait unambiguous."""
            # WHY the batch-start window: a spawned task can be scheduled in
            # and print its canary / fault WHILE the batch's remaining launch
            # commands are still being sent, so the per-marker waits must
            # scan from the batch start -- not from each send's cmd_log_idx
            # -- or an early task's lines are missed (observed: the first two
            # tasks of a batch ran during the send sequence and their waits
            # false-failed).
            batch_start = len(guest.reader.captured_logs)

            def await_in_window(needle, msg, budget=120.0):
                deadline = time.time() + budget
                while time.time() < deadline:
                    if any(needle in l
                           for l in guest.reader.captured_logs[batch_start:]):
                        return bat.check(True, msg)
                    guest.reader.drain_for(0.5)
                return bat.check(False, msg + f" (expected {needle!r} within "
                                  f"{budget:.0f}s of the batch-start window)")

            # Serialize send->ack per launch: the console is a queue and each
            # LAUNCHED line must be waited for from a scan window that cannot
            # have missed it.
            for pid in ids:
                guest.send(f"RAPP_LAUNCH {pid}")
                bat.expect(guest.reader, f"{R_LAUNCHED} id={pid}",
                           f"{step}: {pid} launched (task spawned)",
                           timeout=90.0)
            for pid in ids:
                # The payload's own canary, logged before the fault. The
                # canary string is unique per task index (run nonce inside).
                i = int(pid.rsplit("f", 1)[1])
                await_in_window(
                    canaries[i].decode(),
                    f"{step}: fault task {pid} executed its payload "
                    f"(canary logged through the ungated SYS_LOG)")
            for pid in ids:
                i = int(pid.rsplit("f", 1)[1])
                va = fault_va(i)
                await_in_window(
                    f"{R_PF_PREFIX} addr=0x{va:016x}",
                    f"{step}: fault task {pid} took the U-mode load page "
                    f"fault at its unique VA 0x{va:x}")
            # Let the trailing termination markers land, then prove the
            # per-task termination adjacency (single hart: the trap handler's
            # printlns are sequential, so the termination marker is the very
            # next line after the fault line of the SAME invocation).
            guest.reader.drain_for(2.0)
            logs = guest.reader.captured_logs
            for pid in ids:
                i = int(pid.rsplit("f", 1)[1])
                marker = f"{R_PF_PREFIX} addr=0x{fault_va(i):016x}"
                idx = find_line(logs, marker)
                if idx is None:
                    bat.check(False, f"{step}: {pid}: PAGE_FAULT line not "
                                     f"findable for the adjacency check")
                    continue
                nxt = logs[idx + 1] if idx + 1 < len(logs) else ""
                bat.check(R_FAULT_TERM in nxt,
                          f"{step}: fault task {pid} terminated THAT task "
                          f"(termination marker immediately follows its "
                          f"unique-VA fault line; next line: "
                          f"{nxt.strip()[:96]!r})")
            # PID1/kernel progress: a live console round-trip answers AFTER
            # the fault batch (the console poll runs in PID1's syscall
            # context — an answer proves PID1 resumed post-fault).
            rows = studio_rows(bat, guest)
            bat.check(rows is not None,
                      f"{step}: PID1 progresses after the fault batch "
                      f"(STUDIO_PKG_LIST answered)")
            logs = guest.reader.captured_logs
            term_total = count_lines(logs, R_FAULT_TERM)
            fault_total = count_lines(logs, R_PF_PREFIX)
            bat.check(term_total == fault_total,
                      f"{step}: no re-fault storm — cumulative termination "
                      f"markers ({term_total}) equal cumulative U-mode page "
                      f"faults ({fault_total}): every faulted task terminated "
                      f"exactly once and was never scheduled again")

        # Two batches of 3 before the clean exits: each batch leaves up to 3
        # tasks pending/Ready while faults fire — the closest reachable
        # analogue of scheduler contention on a single hart (pending tasks +
        # fault storm + switch churn), per the assessment's
        # malicious-repeated-faulting demand. The third batch runs AFTER the
        # clean exits (see below).
        for b in range(2):
            observe_fault_batch(fault_ids[b * BATCH_SIZE:(b + 1) * BATCH_SIZE],
                                f"FAULT BATCH {b + 1}/3")

        # The clean-exit path still works after the fault storm. The window
        # opens BEFORE the launches; exit-0 lines inside it are the clean
        # tasks' (boot-region exits are excluded; supervisor transients exit
        # with code 1, never 0).
        before_clean = len(guest.reader.captured_logs)
        for pid in clean_ids:
            guest.send(f"RAPP_LAUNCH {pid}")
            bat.expect(guest.reader, f"{R_LAUNCHED} id={pid}",
                       f"POST-STORM: {pid} launched")
        deadline = time.time() + 60.0
        n_exit0 = 0
        while time.time() < deadline:
            n_exit0 = count_lines(guest.reader.captured_logs[before_clean:],
                                  R_EXIT0)
            if n_exit0 >= N_CLEAN:
                break
            guest.reader.drain_for(0.5)
        bat.check(n_exit0 >= N_CLEAN,
                  f"POST-STORM: the clean-exit path still works after the "
                  f"fault storm ({n_exit0} exit-0 lines in the post-storm "
                  f"window, expected >= {N_CLEAN})")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None,
                  "POST-STORM: console still answers (PID1 healthy)")

        # A fresh fault batch AFTER the clean exits: the fault path is not
        # degraded by prior clean terminations either.
        observe_fault_batch(fault_ids[6:9], "POST-CLEAN FAULT")

        # Final health: no panics anywhere, QEMU alive, registry intact, and
        # no illegal-instruction traps leaked into the post-boot window.
        no_panics(bat, guest, "no panic markers in the journey log")
        bat.check(guest.proc is not None and guest.proc.poll() is None,
                  "QEMU process alive at journey end (no hang, no panic exit)")
        rows = studio_rows(bat, guest)
        bat.check(rows is not None and all(
            row_for(rows, p) is not None for p in fault_ids + clean_ids),
            "registry intact at journey end (all package records still listed)")
        bat.check(
            count_lines(guest.reader.captured_logs[post_boot_idx:],
                        "[TRAP:ILLEGAL_INSN]") == 0,
            "no illegal-instruction traps in the post-boot journey window")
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
    print(f"{TAG} PASSED: {N_FAULT} sequentially-spawned U-mode fault tasks, "
          f"launched in batches of {BATCH_SIZE} through the real signed-install "
          f"and launch path, EACH terminated exactly once (unique-VA fault line "
          f"+ immediately-following termination marker per task), PID1 progress "
          f"proven by a live console round-trip after every batch, zero excess "
          f"fault/termination markers (no re-fault storm), the clean-exit path "
          f"intact post-storm, and no panic markers or hangs. QEMU-verified on "
          f"the single-hart virt machine; the blocking-lock fault path is "
          f"non-blocking by configuration (one hart, SIE-masked IrqSpinLock).",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(journey())