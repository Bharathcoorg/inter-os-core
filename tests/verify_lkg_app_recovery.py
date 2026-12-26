#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""LAST-KNOWN-GOOD APPLICATION recovery journey with a GENUINELY LOADABLE,
SIGNED EXECUTIVE package -- shared module; three thin per-arch drivers call
``main(arch_key)``:

    python tests/verify_lkg_app_recovery_x86_64.py
    python tests/verify_lkg_app_recovery_aarch64.py
    python tests/verify_lkg_app_recovery_riscv64.py

WHAT THIS IS
    The sibling of tests/verify_staged_rapp_crash_window*.py goes one level
    deeper. Those journeys pin the install transaction's stage -> put window
    with the debug fault seam and prove REGISTRY-STATE recovery with NON-
    loadable probe payloads (b"\\x7fELF_PROBE..."). This journey uses the same
    seam and the same window, but the installed payload is a REAL minimal
    static ELF for the architecture under test -- the same template the
    kernel's own launch boot self-test embeds (kernel-aarch64/src/package/
    launch.rs ``SELFTEST_PAYLOAD_ELF``, kernel-riscv64 twin, and the x86_64
    Ring-3 loader contract in kernel/src/task/user.rs). It proves the
    LAST-KNOWN-GOOD APPLICATION is not merely a healthy registry row: after
    the simulated power loss the device still LAUNCHES the v1 app, the
    payload's OWN instructions execute (task id syscall, then exit), and the
    task exits cleanly.

    Per architecture, ONE package id, two versions, each version's payload
    carrying a distinguishing, kernel-observable behavior:

      * v1.0.0 payload exits with code 0;
      * v2.0.0 payload exits with code 42;
      * on x86_64 ONLY (the arch that derives capabilities from the manifest)
        the payload additionally holds RAPP capability 1 (SerialOutput) and
        prints its own identity tag ("LKG-V1RUN" / "LKG-V2RUN") through
        SYS_LOG before exiting -- a payload-identity proof with exact task-id
        attribution. On aarch64 and riscv64 a launched task starts with an
        EMPTY capability table (every gated syscall fails closed; only task-id
        and exit are ungated), so there is NO user-visible console output from
        the launched app and the honest observable is task spawn + the
        payload's own exit instruction reaching the kernel's EL0/U-mode exit
        path with the version-specific code.

    THE TEN STEPS (all three architectures, one journey run):
      STEP 1  BOOT 1: trust the publisher, install v1.0.0 (real loadable
              signed ELF), LAUNCH it: RAPP_LAUNCH reports LAUNCHED (task
              spawned) and the payload's exit instruction is observed.
      STEP 2  BOOT 1: stage the v2.0.0 update through the fault-injection
              transaction (RAPP_FAULT_INSTALL over a console transfer).
      STEP 3  The guest halts at HALT_AT_STAGE_COMMIT -- AFTER the v2 stage
              record is durable (journal kind 1), BEFORE the v2 payload put
              (journal kind 5) -- verified alive-and-silent, never reaching
              its commit reply.
      STEP 4  Hard-kill the QEMU process: the simulated power loss lands
              exactly inside the window. Reboot on the same scratch disk.
      STEP 5  BOOT 2: the boot seed restored the snapshotted Active record
              before the reconcile pass, so v1.0.0 stands Active in a run
              state; the seam flag did not survive (RAM-only).
      STEP 6  BOOT 2: LAUNCH v1 -- RAPP_LAUNCH reports LAUNCHED and the v1
              payload's own exit (code 0; on x86 also the LKG-V1RUN tag from
              the launched task itself) is observed: the last-known-good
              APPLICATION, not just its record, recovered.
      STEP 7  BOOT 2: v2 CANNOT launch -- see "HOW STEP 7 IS OBSERVED" below.
      STEP 8  BOOT 2: retry the v2.0.0 installation (plain RAPP_COMMIT
              path): INSTALLED 2.0.0, registry row 2.0.0 in a run state.
      STEP 9  BOOT 2: LAUNCH v2 -- RAPP_LAUNCH reports LAUNCHED and the v2
              payload's own exit (code 42; on x86 also LKG-V2RUN) is observed.
      STEP 10 BOOT 3: reboot again; the registry row still stands 2.0.0 in a
              run state AND the v2 app launches and executes (persistent
              state survives the reboot).

HOW STEP 7 IS OBSERVED (platform truth -- read this before quoting it)
    After the crashed update the device holds NO v2 record at all: the boot
    seed restored the snapshotted Active v1 record BEFORE the reconcile pass,
    and the v2 payload put never happened, so the blob store still holds the
    v1 container. There is therefore no "v2 record" for the launch state gate
    to refuse -- a literal ``LAUNCH_FAILED error=...`` marker for "v2" cannot
    be observed, and this journey does not claim one. What IS observed, and
    what step 7 asserts:
      * the registry version stands at 1.0.0 in a run state (v2 was never
        activated -- the state gate never saw an Active v2 record);
      * launching the id runs the RESTORED v1 payload and never the v2 one:
        the exit code is 0 (never 42) and, on x86, the task's own LOG tag is
        LKG-V1RUN (never LKG-V2RUN) anywhere in the boot-2 log up to that
        point. v2's bytes are not stored and no record binds them, so no
        code path can execute v2 through this device.

WHAT THIS DOES NOT PROVE (platform truth)
    * QEMU-verified journey with a SIMULATED abrupt termination (QEMU process
      kill). NOT a hardware power-cut proof: the host page cache outlives the
      killed process. The journal's commit-generation design is what this
      journey exercises.
    * The landing point is deterministic BECAUSE of the debug fault seam
      (debug-control-plane images only; production images refuse the seam by
      name). What is NOT pinned: real power-loss landing frequency, or the
      seam's presence on a production device (it is not, by design).
    * On aarch64/riscv64 the launched app has NO I/O capability: the proof of
      "launched successfully" is task spawn (LAUNCHED line) + the payload's
      instructions executing + the kernel's EL0/U-mode exit path recording
      the payload's OWN exit code. No console output from the app is claimed.
      Attribution caveat: the aarch64/riscv exit marker carries no task id.
      Two sources of other exit lines are accounted for: the kernel's BOOT
      self-tests exit with their own codes before the PID1 ready-marker (the
      aarch64 EL0 syscall-loop test exits with code 42 -- the same code this
      journey's v2 payload uses), so every absence assertion scans only the
      POST-MARKER window; and the debug image's service supervisor runs a
      recovery loop whose transient tasks exit with code 1 (hundreds of lines
      per boot, present in the sibling crash-window journeys' logs too) --
      1 is neither 0 nor 42, so positive markers are unaffected. Within the
      post-marker window the version-distinguishing exit code (0 = v1,
      42 = v2) plus window position attributes the line to the launched
      payload: the observed exit-0 line lands immediately after the LAUNCHED
      line, milliseconds later, while the supervisor's lines are code-1.
    * The exit marker proves the payload's exit instruction reached the
      kernel. The kernel does not auto-reap these tasks (the self-test reaps
      manually); no zero-residue claim is made here.

IMAGE POLICY
    The debug-control-plane artifact is consumed AS BUILT; this gate never
    rebuilds. Missing or stale => BLOCKED (exit 2) with the rebuild command.
    The data drive is a FRESH per-run scratch file under target/ (writable,
    snapshot=off for x86): persistence across the boots is the subject. The
    canonical master data disk is never attached. On x86 the boot drive is
    attached snapshotted (snapshot=on).

EXIT CODES
    0 = every step passed, 1 = at least one assertion failed,
    2 = blocked (missing/stale artifact, missing QEMU).
"""

import hashlib
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    get_free_port,
    kill_proc_on_port,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PKG_ID = "com.example.lkgupdate.app"   # <= 32 bytes, the id grammar's cap
PUB = "lkg-dev"

V1_EXIT_CODE = 0
V2_EXIT_CODE = 42

R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_RECONCILED_STAGED = "Reconciled a staged NativeRapp record for"
R_APK_GHOST = "Reconciled a ghost package record for"   # x86 only
R_SEAM_ARMED = "[RAPP_FAULT] SEAM ARMED"
R_SEAM_DISARMED = "[RAPP_FAULT] SEAM DISARMED"
R_HALT_AT_STAGE = "[RAPP_FAULT] HALT_AT_STAGE_COMMIT"
R_FAULT_COMMITTED = "[RAPP_FAULT] INSTALL COMMITTED"
R_LAUNCH_FAILED = "[RAPP_HOST] LAUNCH_FAILED"
R_LAUNCHED = "[RAPP_HOST] LAUNCHED"

PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault")

# A run-state token: what STUDIO_PKG_LIST reports for an Active record that
# is not a transaction fact. "staged"/"rolledback" are the transaction states
# this journey must never see for the recovered record.
RUN_STATES = ("active", "backgrounded", "not-running", "exited")

SIG_OFFSET = 0x70
SIG_END = 0xB0

# ---------------------------------------------------------------------------
# Minimal loadable per-arch ELF payloads
#
# The aarch64 and riscv64 builders are BYTE-FOR-BYTE clones of the kernel's
# own boot-self-test templates (kernel-aarch64/src/package/launch.rs
# SELFTEST_PAYLOAD_ELF and the kernel-riscv64 twin), with the exit-code
# instruction patched: a 4 KiB ET_EXEC, single RX PT_LOAD at 0x40_0000,
# entry 0x40_0078, whose instructions are the task-id syscall followed by
# the exit syscall with the version-specific code, then spin. The x86_64
# builder follows the same shape against the Ring-3 loader contract in
# kernel/src/task/user.rs (load_user_elf_with_budget): EM_X86_64 (0x3E),
# ET_EXEC, one RX PT_LOAD at 0x40_0000 (far below the fixed user stack at
# 0x0400_0000), entry 0x40_0078, hardware `syscall`/`sysretq` fast syscalls
# (rax = number, rdi/rsi/rdx = args) -- GetTaskId (7), SYS_LOG (3) printing
# the payload's identity tag from its own RX segment through the manifest-
# derived SerialOutput capability, then sys_exit (2).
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


def elf_aarch64(exit_code):
    """Clone of the kernel-aarch64 launch self-test template, exit code patched.

    Code at file offset 120 (vaddr 0x40_0078):
      mov x8, #7 ; svc #0            SYS_GET_TASK_ID (ungated)
      mov x8, #2 ; mov x0, #code ; svc #0   SYS_EXIT with the version code
      b .
    """
    b = _elf_skeleton(0xB7)     # EM_AARCH64
    b[120:124] = (0xD28000E8).to_bytes(4, "little")            # mov x8, #7
    b[124:128] = (0xD4000001).to_bytes(4, "little")            # svc #0
    b[128:132] = (0xD2800048).to_bytes(4, "little")            # mov x8, #2
    b[132:136] = (0xD2800000 | (exit_code << 5)).to_bytes(4, "little")  # mov x0, #code
    b[136:140] = (0xD4000001).to_bytes(4, "little")            # svc #0
    b[140:144] = (0x14000000).to_bytes(4, "little")            # b .
    return bytes(b)


def elf_riscv64(exit_code):
    """Clone of the kernel-riscv64 launch self-test template, exit code patched.

    Code at file offset 120 (vaddr 0x40_0078):
      li a7, 7 ; ecall            SYS_GET_TASK_ID (ungated)
      li a7, 2 ; li a0, code ; ecall   SYS_EXIT with the version code
      j .
    """
    b = _elf_skeleton(0xF3)     # EM_RISCV
    b[120:124] = ((7 << 20) | (17 << 7) | 0x13).to_bytes(4, "little")   # li a7, 7
    b[124:128] = (0x00000073).to_bytes(4, "little")                     # ecall
    b[128:132] = ((2 << 20) | (17 << 7) | 0x13).to_bytes(4, "little")   # li a7, 2
    b[132:136] = ((exit_code << 20) | (10 << 7) | 0x13).to_bytes(4, "little")  # li a0, code
    b[136:140] = (0x00000073).to_bytes(4, "little")                     # ecall
    b[140:144] = (0x0000006F).to_bytes(4, "little")                     # j .
    return bytes(b)


def elf_x86_64(tag):
    """Minimal static x86_64 ELF for the Ring-3 RAPP loader.

    Code at file offset 120 (vaddr 0x40_0078), hardware fast syscalls:
      mov eax, 7 ; syscall        GetTaskId (ungated)
      mov eax, 3 ; xor edi, edi ; movabs rsi, tag ; mov edx, len ; syscall
                                  SYS_LOG: the payload's OWN identity tag,
                                  authorized by the manifest-derived
                                  SerialOutput capability (RAPP id 1)
      mov eax, 2 ; syscall        sys_exit (x86's exit arm always records 0)
      jmp $
    The tag bytes live at file offset 200 (vaddr 0x40_00C8) inside the same
    RX segment. NOTE: x86's syscall-2 arm exits with code 0 regardless of
    arguments, so on x86 the payload-identity observable is the LOG tag, not
    the exit code.
    """
    b = _elf_skeleton(0x3E)     # EM_X86_64
    msg_off = 200
    msg_vaddr = 0x400000 + msg_off
    code = bytearray()
    code += bytes([0xB8, 0x07, 0x00, 0x00, 0x00])                 # mov eax, 7
    code += bytes([0x0F, 0x05])                                   # syscall
    code += bytes([0xB8, 0x03, 0x00, 0x00, 0x00])                 # mov eax, 3 (Log)
    code += bytes([0x31, 0xFF])                                   # xor edi, edi (slot; authorized by type)
    code += bytes([0x48, 0xBE]) + msg_vaddr.to_bytes(8, "little") # movabs rsi, tag
    code += bytes([0xBA, len(tag), 0x00, 0x00, 0x00])             # mov edx, len
    code += bytes([0x0F, 0x05])                                   # syscall
    code += bytes([0xB8, 0x02, 0x00, 0x00, 0x00])                 # mov eax, 2 (sys_exit)
    code += bytes([0x0F, 0x05])                                   # syscall
    code += bytes([0xEB, 0xFE])                                   # jmp $
    b[120:120 + len(code)] = code
    b[msg_off:msg_off + len(tag)] = tag
    return bytes(b)


# ---------------------------------------------------------------------------
# Container signing (RAPP v2 layout, shared by all three arches; only the
# arch byte differs: x86_64=0, aarch64=1, riscv64=2)
# ---------------------------------------------------------------------------


def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_rapp(arch_byte, package_id, version, priv, *, caps=(1,), payload):
    """A genuinely signed RAPP v2 container (canonical message = container
    with the signature field zeroed, exactly as production signs)."""
    pub = pub_of(priv)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")
    pkg += arch_byte.to_bytes(2, "little")
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    for part in version:
        pkg += part.to_bytes(2, "little")
    pkg += len(caps).to_bytes(2, "little")
    pkg += hashlib.sha256(payload).digest()
    pkg += b"\0" * 64
    pkg += len(payload).to_bytes(4, "little")
    for c in caps:
        pkg += c.to_bytes(2, "little")
    pkg += payload
    pkg[SIG_OFFSET:SIG_END] = priv.sign(bytes(pkg))
    return bytes(pkg)


# ---------------------------------------------------------------------------
# Per-architecture configuration
# ---------------------------------------------------------------------------


class ArchConfig:
    def __init__(self, key, tag, artifact, artifact_label, rebuild, sources,
                 qemu_env, qemu_binary, boot_marker, boot_timeout, arch_byte,
                 build_elf, exit_marker, log_tags, extra_absent=()):
        self.key = key
        self.tag = tag                       # journey reply tag
        self.artifact = artifact             # debug-cp image or ELF
        self.artifact_label = artifact_label # "debug image" / "debug ELF"
        self.rebuild = rebuild
        self.sources = sources
        self.qemu_env = qemu_env             # env override for the QEMU binary
        self.qemu_binary = qemu_binary       # binary name for find_qemu
        self.boot_marker = boot_marker
        self.boot_timeout = boot_timeout
        self.arch_byte = arch_byte
        self.build_elf = build_elf
        self.exit_marker = exit_marker       # fn(code) -> marker line, or None
        self.log_tags = log_tags             # (v1_tag, v2_tag) or None
        self.extra_absent = extra_absent
        self.out_dir = os.path.abspath(
            os.path.join("target", f"verify_lkg_app_recovery_{key}"))

    # -- payload observables -------------------------------------------------
    def payload_ran_markers(self, tid, version):
        """Markers that must ALL appear after RAPP_LAUNCH reports LAUNCHED.
        Their joint appearance is the payload-identity + execute + exit proof."""
        code = V1_EXIT_CODE if version == 1 else V2_EXIT_CODE
        markers = []
        if self.exit_marker is not None:
            markers.append(self.exit_marker(code))
        if self.log_tags is not None:
            v1_tag, v2_tag = self.log_tags
            tag = v1_tag if version == 1 else v2_tag
            markers.append(f"[TASK {PKG_ID} (ID {tid}) LOG] {tag}")
            # x86's sys_exit arm records code 0 for every exit; the PROC line
            # with the launched task's own id proves the exit too.
            markers.append(f"[PROC] Task {tid} sys_exit_with_code(0) called.")
        return markers

    def version_ran_marker(self, version):
        """The payload-identity marker of ONE version: the exit marker with
        that version's code (aarch64/riscv64), or the LOG identity tag
        (x86_64). Used for absence assertions ("this version has NOT run")."""
        code = V1_EXIT_CODE if version == 1 else V2_EXIT_CODE
        if self.exit_marker is not None:
            return self.exit_marker(code)
        if self.log_tags is not None:
            return self.log_tags[version - 1]
        return None

    # -- QEMU -----------------------------------------------------------------
    def find_qemu_bin(self):
        override = os.environ.get(self.qemu_env)
        if override and os.path.exists(override):
            return override
        found = find_qemu(self.qemu_binary)
        if os.path.exists(found):
            return found
        return None

    def qemu_args(self, guest, data_disk, logfile):
        ser = ("-chardev",
               f"socket,id=ser0,host=127.0.0.1,port={guest.ser_port},"
               f"server=on,wait=off,logfile={logfile}",
               "-serial", "chardev:ser0")
        mon = ("-chardev",
               f"socket,id=mon0,host=127.0.0.1,port={guest.mon_port},"
               f"server=on,wait=off",
               "-mon", "chardev=mon0,mode=readline")
        common = ["-display", "none", *ser, *mon, "-no-reboot"]
        if self.key == "x86_64":
            return [
                "-machine", "q35", "-cpu", "qemu64,+rdrand",
                "-device", "piix3-ide,id=ide",
                # Boot drive: snapshotted, never written.
                "-drive", f"file={self.artifact},format=raw,if=none,id=bootd,snapshot=on",
                "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
                # Data drive: the run's OWN scratch file, deliberately
                # writable so the journey's reboots share durable state.
                "-drive", f"file={data_disk},format=raw,if=none,id=datad",
                "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
                "-m", "1024M", *common,
            ]
        # aarch64 / riscv64: flat image or ELF under -kernel; the data drive
        # is the run's own fresh scratch file (directsync, no snapshot).
        args = ["-M", "virt", "-m", "1024M", "-smp", "1"]
        if self.key == "aarch64":
            args += ["-cpu", "cortex-a53"]
        else:
            args += ["-cpu", "rv64", "-bios", "default"]
        args += ["-kernel", self.artifact,
                 "-drive", f"file={data_disk},format=raw,if=none,id=datad,cache=directsync",
                 "-device", "virtio-blk-device,drive=datad",
                 *common]
        return args


def _x86_config():
    sources = [
        os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "mod.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "fault.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "revocation.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "store.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "transaction.rs"),
        os.path.join(ROOT, "kernel", "src", "package", "dependency.rs"),
        os.path.join(ROOT, "kernel", "src", "serial.rs"),
        os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"),
        os.path.join(ROOT, "kernel", "src", "fs", "vfs.rs"),
        os.path.join(ROOT, "kernel", "src", "main.rs"),
        os.path.join(ROOT, "kernel", "Cargo.toml"),
    ]
    return ArchConfig(
        key="x86_64",
        tag="[LKG-X86]",
        artifact=os.path.join(ROOT, "target", "verify", "e2e_acceptance",
                              "inter-os-bios-tls-dev.img"),
        artifact_label="debug image",
        rebuild="set INTEROS_DEBUG_CONTROL_PLANE=1 && python tools/interos.py build acceptance_dev",
        sources=sources,
        qemu_env="QEMU_X86_64",
        qemu_binary="qemu-system-x86_64.exe" if os.name == "nt" else "qemu-system-x86_64",
        boot_marker="[LAUNCHER USERSPACE] Live launcher online",
        boot_timeout=240.0,
        arch_byte=0,
        build_elf=lambda code: elf_x86_64(b"LKG-V1RUN" if code == V1_EXIT_CODE else b"LKG-V2RUN"),
        # x86's exit arm records code 0 for every exit; identity comes from
        # the payload's own SYS_LOG tag (per-task-id asserted in the markers).
        exit_marker=None,
        log_tags=("LKG-V1RUN", "LKG-V2RUN"),
    )


def _aarch64_config():
    sources = [
        os.path.join(ROOT, "kernel-aarch64", "src", "package", "rapp.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "package", "registry.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "package.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "package", "fault.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "package", "lifecycle.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "package", "launch.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "input_queue.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "uart.rs"),
        os.path.join(ROOT, "kernel-aarch64", "src", "main.rs"),
        os.path.join(ROOT, "kernel-aarch64", "Cargo.toml"),
    ]
    return ArchConfig(
        key="aarch64",
        tag="[LKG-ARM64]",
        artifact=os.path.join(ROOT, "target", "verify", "e2e_acceptance",
                              "kernel-aarch64-debugcp.img"),
        artifact_label="debug image",
        rebuild=(
            "CARGO_TARGET_DIR=target/kernel-aarch64-debugcp "
            "cargo build --manifest-path kernel-aarch64/Cargo.toml "
            "--target aarch64-unknown-none --features debug-control-plane && "
            "python -c \"import sys; from pathlib import Path; "
            "sys.path.insert(0,'tools'); import interos; "
            "interos.pack_aarch64_flat_image("
            "Path('target/kernel-aarch64-debugcp/aarch64-unknown-none/debug/kernel-aarch64'), "
            "Path('target/verify/e2e_acceptance/kernel-aarch64-debugcp.img'))\""
        ),
        sources=sources,
        qemu_env="QEMU_AARCH64",
        qemu_binary="qemu-system-aarch64.exe" if os.name == "nt" else "qemu-system-aarch64",
        boot_marker="[PID1] Service registry observed; userspace lifecycle loop active.",
        boot_timeout=120.0,
        arch_byte=1,
        build_elf=elf_aarch64,
        exit_marker=lambda code: f"[SYSCALL] Task exited with code: {code}",
        log_tags=None,
    )


def _riscv64_config():
    sources = [
        os.path.join(ROOT, "kernel-riscv64", "src", "package", "rapp.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "package", "registry.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "package.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "package", "fault.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "package", "lifecycle.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "package", "launch.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "input_queue.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "sbi.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "fdt.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "trap.rs"),
        os.path.join(ROOT, "kernel-riscv64", "src", "main.rs"),
        os.path.join(ROOT, "kernel-riscv64", "Cargo.toml"),
    ]
    return ArchConfig(
        key="riscv64",
        tag="[LKG-RV64]",
        artifact=os.path.join(ROOT, "target", "kernel-riscv64-debugcp",
                              "riscv64gc-unknown-none-elf", "debug", "kernel-riscv64"),
        artifact_label="debug ELF",
        rebuild=(
            "CARGO_TARGET_DIR=target/kernel-riscv64-debugcp "
            "cargo build --manifest-path kernel-riscv64/Cargo.toml "
            "--target riscv64gc-unknown-none-elf --features debug-control-plane"
        ),
        sources=sources,
        qemu_env="QEMU_RISCV64",
        qemu_binary="qemu-system-riscv64.exe" if os.name == "nt" else "qemu-system-riscv64",
        boot_marker="[PID1] Service registry observed; userspace lifecycle loop active.",
        boot_timeout=120.0,
        arch_byte=2,
        build_elf=elf_riscv64,
        exit_marker=lambda code: f"[SYSCALL:EXIT] Task exited with code {code}",
        log_tags=None,
    )


CONFIGS = {
    "x86_64": _x86_config,
    "aarch64": _aarch64_config,
    "riscv64": _riscv64_config,
}


def require_image(cfg):
    if not os.path.isfile(cfg.artifact):
        print(f"{cfg.tag} BLOCKED: {cfg.artifact_label} missing: {cfg.artifact}")
        print(f"{cfg.tag}        build it with: {cfg.rebuild}")
        sys.exit(2)
    art_mtime = os.path.getmtime(cfg.artifact)
    newer = sorted((os.path.getmtime(s), s) for s in cfg.sources if os.path.isfile(s))
    stale = [p for m, p in newer if m > art_mtime]
    if stale:
        print(f"{cfg.tag} BLOCKED: {os.path.relpath(cfg.artifact, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {max(newer)[1]}).")
        print(f"{cfg.tag}        This gate never rebuilds; rebuild deliberately with:")
        print(f"{cfg.tag}        {cfg.rebuild}")
        sys.exit(2)
    print(f"{cfg.tag} artifact freshness OK: {os.path.relpath(cfg.artifact, ROOT)}")


# ---------------------------------------------------------------------------
# Guest harness (one boot of the debug-cp artifact)
# ---------------------------------------------------------------------------


class Guest:
    def __init__(self, cfg, data_disk, log_name):
        self.cfg = cfg
        self.data_disk = data_disk
        self.log_name = log_name
        self.ser_port = get_free_port()
        self.mon_port = get_free_port()
        self.proc = None
        self.ser = None
        self.reader = None
        # Index into reader.captured_logs where the post-boot-marker window
        # starts. Boot-time kernel self-tests emit their OWN task-exit lines
        # (the aarch64 EL0 syscall-loop test exits with code 42, the same code
        # this journey's v2 payload uses), so any absence assertion about a
        # version marker must scan only the window AFTER the userspace-ready
        # marker -- never the boot region.
        self.post_boot_idx = 0

    def start(self):
        cfg = self.cfg
        qemu = cfg.find_qemu_bin()
        if qemu is None:
            print(f"{cfg.tag} BLOCKED: {cfg.qemu_binary} not found.")
            sys.exit(2)
        logfile = os.path.join(cfg.out_dir, "serial_full_" + self.log_name)
        args = [qemu, *cfg.qemu_args(self, self.data_disk, logfile)]
        kill_proc_on_port(self.ser_port)
        kill_proc_on_port(self.mon_port)
        time.sleep(0.5)
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)
        time.sleep(0.5)
        self.ser = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.ser.settimeout(5.0)
        for _ in range(60):
            try:
                self.ser.connect(("127.0.0.1", self.ser_port))
                break
            except OSError:
                if self.proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                time.sleep(0.5)
        else:
            raise AssertionError("could not connect to the guest serial socket")
        self.ser.settimeout(0.5)
        self.reader = SerialReader(self.ser)
        if not self.reader.wait_for(cfg.boot_marker, timeout=cfg.boot_timeout):
            self.reader.drain_for(3.0)
            raise AssertionError(
                f"guest did not reach the {cfg.key} userspace-ready marker")
        self.reader.drain_for(2.0)
        self.post_boot_idx = len(self.reader.captured_logs)
        return self

    def send(self, line):
        """Sends one console command. A guest that died mid-journey surfaces
        here as a dead QEMU process or a dead socket; characterize that
        instead of leaking a raw traceback (the riscv sibling's discipline,
        applied to every arch)."""
        verb = line.split()[0] if line.split() else line
        if self.proc is not None and self.proc.poll() is not None:
            raise AssertionError(
                f"guest QEMU process is already dead before sending {verb!r} "
                f"(exit code {self.proc.returncode}) -- the kernel likely "
                "panicked mid-journey; see the serial_full log in OUT_DIR")
        try:
            self.reader.send(line + "\n")
        except ConnectionError as exc:
            raise AssertionError(
                f"guest serial socket died while sending {verb!r} ({exc!r}) -- "
                "the kernel likely panicked mid-journey; see the serial_full "
                "log in OUT_DIR") from exc

    def stop(self):
        """Normal phase transition: terminate the guest and release the
        sockets. The journal commits are synchronous at commit time, so a
        terminated guest after an observed INSTALLED line leaves the
        committed state on the scratch disk."""
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def hard_kill(self):
        """Simulated abrupt termination: kill the QEMU process, no handshake.
        Used ONLY where the journey's subject is the interruption itself."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def save_log(self):
        path = os.path.join(self.cfg.out_dir, self.log_name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(self.reader.captured_logs) + "\n")
        print(f"{self.cfg.tag} serial log: {path}")


def full_log_text(cfg, guest):
    """Full QEMU-captured serial for this boot (serial_full_<name>.log):
    QEMU logs every serial byte the chardev sees, including early-boot output
    the live socket reader joined mid-stream. Returns '' when absent."""
    path = os.path.join(cfg.out_dir, "serial_full_" + guest.log_name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


class Battery:
    def __init__(self, cfg):
        self.cfg = cfg
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"{self.cfg.tag} PASS: {msg}", flush=True)
        else:
            print(f"{self.cfg.tag} FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond

    def expect(self, reader, needle, msg, timeout=45.0):
        return self.check(reader.wait_for(needle, timeout=timeout),
                          msg + f" (expected {needle!r})")

    def expect_absent_lines(self, logs, needle, msg):
        hits = [l for l in logs if needle in l]
        return self.check(not hits, f"{msg} (found {hits[:2]})")


# ---------------------------------------------------------------------------
# Journey helpers
# ---------------------------------------------------------------------------


def upload(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* only -- the transfer half of a legacy install.
    The fault-injection install commits from the same RAM transfer buffer."""
    reader = guest.reader
    guest.send(f"RAPP_BEGIN {pid} {len(pkg)}")
    if not reader.wait_for(f"READY package={pid}", timeout=25.0):
        bat.check(False, f"transfer of {pid} never became READY")
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        guest.send(f"RAPP_CHUNK {off} {c.hex()}")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
            bat.check(False, f"chunk {off} of {pid} not acked")
            return False
    return True


def legacy_install(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* / RAPP_COMMIT through the console commit
    path (the plain, seam-free install transaction)."""
    if not upload(bat, guest, pid, pkg):
        return False
    guest.send("RAPP_COMMIT")
    return True


def fault_install(bat, guest, pid):
    """RAPP_FAULT_INSTALL: the stage-first transaction over the transfer.
    Returns the wait result for the HALT marker -- the proof the guest
    reached the window (stage record committed, payload put not started)."""
    reader = guest.reader
    guest.send("RAPP_FAULT_INSTALL")
    reached = reader.wait_for(f"{R_HALT_AT_STAGE} id={pid}", timeout=60.0)
    bat.check(reached,
              f"STEP 3: guest reached the crash window (stage committed, "
              f"payload put not started; expected {R_HALT_AT_STAGE!r} id={pid})")
    return reached


def guest_halted_not_running(bat, guest, msg, quiet_seconds=2.0):
    """The seam halts; it does not exit and it does not keep running. The
    QEMU process must still be alive (the hard kill is the simulated power
    loss) and the guest must be silent (frozen at the window)."""
    bat.check(guest.proc is not None and guest.proc.poll() is None,
              f"{msg}: QEMU process still alive after the halt (a halt, not an exit)")
    guest.reader.drain_for(quiet_seconds)
    n1 = len(guest.reader.captured_logs)
    guest.reader.drain_for(quiet_seconds)
    n2 = len(guest.reader.captured_logs)
    bat.check(n1 == n2,
              f"{msg}: guest produced no output for {quiet_seconds}s "
              f"(frozen at the window; {n2 - n1} new lines)")


def studio_rows(bat, guest, timeout=25.0):
    reader = guest.reader
    start = len(reader.captured_logs)
    guest.send("STUDIO_PKG_LIST")
    if not reader.wait_for("[STUDIO_PKG] END", timeout=timeout):
        bat.check(False, "STUDIO_PKG_LIST did not answer")
        return None
    rows = []
    for line in reader.captured_logs[start:]:
        if "[STUDIO_PKG] id=" not in line or " version=" not in line or " state=" not in line:
            continue
        try:
            pkg_id = line.split("[STUDIO_PKG] id=", 1)[1].split(" ", 1)[0]
            version = line.split("version=", 1)[1].split(" ", 1)[0]
            state = line.split("state=", 1)[1].split()[0].rstrip("]")
            rows.append((pkg_id, version, state))
        except (IndexError, ValueError):
            continue
    return rows


def row_for(rows, pid):
    return next((r for r in rows if r[0] == pid), None)


def no_panics(bat, guest, msg):
    hits = [l for l in guest.reader.captured_logs if any(m in l for m in PANIC_MARKERS)]
    return bat.check(not hits, f"{msg} ({hits[:2]})")


def launch_and_observe(bat, guest, cfg, version, step):
    """STEP launch observation: RAPP_LAUNCH must report LAUNCHED (task
    spawned -- the state gate, re-verification, blob binding and the ELF
    loader all accepted the package), and the payload's OWN instructions
    must execute: the kernel's exit path records the version-specific exit
    code (aarch64/riscv64), and on x86_64 the launched task additionally
    prints its identity tag through its manifest-derived SerialOutput cap
    and exits (exact task-id attribution on both lines).

    Returns the launched task id (or None when the launch itself failed)."""
    reader = guest.reader
    guest.send(f"RAPP_LAUNCH {PKG_ID}")
    launched = reader.wait_for(f"{R_LAUNCHED} id={PKG_ID}", timeout=45.0)
    bat.check(launched,
              f"{step}: RAPP_LAUNCH of the v{version}.0.0 record reports "
              f"LAUNCHED -- task spawned (expected {R_LAUNCHED!r} id={PKG_ID})")
    if not launched:
        for line in reader.captured_logs[reader.cmd_log_idx:]:
            if R_LAUNCH_FAILED in line and f"id={PKG_ID}" in line:
                print(f"{cfg.tag}   diagnostic: {line.strip()}", flush=True)
                break
        return None
    tid = None
    for line in reversed(reader.captured_logs):
        if f"{R_LAUNCHED} id={PKG_ID} task=" in line:
            tid = line.split("task=", 1)[1].strip()
            break
    bat.check(tid is not None and tid.isdigit(),
              f"{step}: the LAUNCHED line names the spawned task (task={tid})")
    if tid is None:
        return None
    ok = True
    for marker in cfg.payload_ran_markers(tid, version):
        ran = reader.wait_for(marker, timeout=45.0)
        ok = bat.check(
            ran,
            f"{step}: {marker!r} observed -- the v{version}.0.0 payload's own "
            f"instructions executed in the launched task and it exited cleanly"
        ) and ok
    return tid


# ---------------------------------------------------------------------------
# The journey
# ---------------------------------------------------------------------------


def journey(cfg):
    os.makedirs(cfg.out_dir, exist_ok=True)
    require_image(cfg)
    bat = Battery(cfg)

    key = ed25519.Ed25519PrivateKey.generate()
    v1 = sign_rapp(cfg.arch_byte, PKG_ID, (1, 0, 0), key,
                   payload=cfg.build_elf(V1_EXIT_CODE))
    v2 = sign_rapp(cfg.arch_byte, PKG_ID, (2, 0, 0), key,
                   payload=cfg.build_elf(V2_EXIT_CODE))

    # Per-run scratch disk: another journey instance on the same host must
    # never truncate the disk this run boots from.
    data_disk = os.path.join(cfg.out_dir, f"data-{os.getpid()}.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)

    guest = None
    try:
        # ------------------------------------------------------------------
        # BOOT 1: install v1, LAUNCH it, then crash the v2 update in the
        # stage -> put window (STEPS 1-4).
        # ------------------------------------------------------------------
        print(f"\n=== {cfg.tag} BOOT 1: install v1, launch v1, crash the v2 update ===",
              flush=True)
        guest = Guest(cfg, data_disk, "serial_boot1.txt").start()
        guest.send(f"RAPP_TRUST {pub_of(key).hex()} {PUB}")
        bat.expect(guest.reader, f"[RAPP_HOST] TRUSTED publisher={PUB}",
                   "SETUP: publisher root installed (boot 1)")

        # STEP 1: install v1.0.0 (a real loadable signed executable) ...
        if legacy_install(bat, guest, PKG_ID, v1):
            bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={PKG_ID} version=1.0.0",
                       "STEP 1: v1.0.0 installed through the real commit path")
            rows = studio_rows(bat, guest)
            row = row_for(rows, PKG_ID) if rows else None
            bat.check(row is not None and row[1] == "1.0.0" and row[2] in RUN_STATES,
                      f"STEP 1: {PKG_ID} stands 1.0.0 in a run state (got {row})")
            # ... and LAUNCH it: the payload is genuinely loadable and runs.
            launch_and_observe(bat, guest, cfg, 1, "STEP 1")
        no_panics(bat, guest, "no panic markers in the boot-1 log")

        # STEPS 2-3: arm the seam and inject the v2 update into the window.
        guest.send("RAPP_FAULT_SEAM arm")
        bat.expect(guest.reader, R_SEAM_ARMED,
                   "STEP 2: fault seam armed for the v2 update injection")
        if upload(bat, guest, PKG_ID, v2):
            fault_install(bat, guest, PKG_ID)
            bat.expect_absent_lines(guest.reader.captured_logs, R_FAULT_COMMITTED,
                                    "STEP 3: the halted install never reached its commit reply")
            guest_halted_not_running(bat, guest, "BOOT 1 halt (v2 update)")
        guest.save_log()

        # STEP 4: simulated power loss, exactly inside the window.
        print(f"{cfg.tag} STEP 4: hard kill (simulated power loss) inside the "
              f"stage -> put window; rebooting on the same scratch disk", flush=True)
        guest.hard_kill()
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 2: recovery -- v1 stays Active, v1 LAUNCHES and executes,
        # v2 is not Active, retry v2, v2 installs and launches (STEPS 5-9).
        # ------------------------------------------------------------------
        print(f"\n=== {cfg.tag} BOOT 2: LKG recovery, v1 relaunch, v2 retry ===",
              flush=True)
        guest = Guest(cfg, data_disk, "serial_boot2.txt").start()
        no_panics(bat, guest, "no panic markers in the boot-2 log")

        _reconciled = f"{R_RECONCILED_STAGED} '{PKG_ID}'"
        _full = full_log_text(cfg, guest)
        bat.check(_reconciled not in _full,
                  "STEP 5: the boot seed restored the snapshotted Active v1 "
                  "record before the reconcile pass, so no demotion line is "
                  "emitted for the crashed update")
        if cfg.extra_absent:
            for needle in cfg.extra_absent:
                bat.expect_absent_lines(guest.reader.captured_logs,
                                        f"{needle} '{PKG_ID}'",
                                        "STEP 5: no ghost reconcile line for the recovered id")

        # The seam flag is RAM-only: it did not survive the crash.
        guest.send("RAPP_FAULT_SEAM status")
        bat.expect(guest.reader, R_SEAM_DISARMED,
                   "STEP 5: the fault seam did not survive the crash (RAM-only)")

        # STEP 5: v1 remains Active.
        rows = studio_rows(bat, guest)
        row = row_for(rows, PKG_ID) if rows else None
        bat.check(row is not None and row[1] == "1.0.0" and row[2] in RUN_STATES,
                  f"STEP 5: the Active last-known-good v1.0.0 is PRESERVED in a "
                  f"run state and the staged v2.0.0 candidate was NOT activated "
                  f"(got {row})")

        # STEP 6: LAUNCH v1 -- the application itself recovers, not just the
        # registry row: the payload's own instructions execute and exit.
        launch_and_observe(bat, guest, cfg, 1, "STEP 6")

        # STEP 7: v2 CANNOT launch. See the module docstring "HOW STEP 7 IS
        # OBSERVED": there is no v2 record for the state gate to refuse (the
        # seed restored v1 and the v2 put never landed), so the assertion is
        # that the version stands at 1.0.0 and that what runs through this id
        # is the restored v1 payload -- never v2's.
        rows = studio_rows(bat, guest)
        row = row_for(rows, PKG_ID) if rows else None
        bat.check(row is not None and row[1] == "1.0.0",
                  f"STEP 7: the registry version still stands at 1.0.0 -- v2 is "
                  f"NOT Active and no record binds it (got {row})")
        absent = cfg.version_ran_marker(2)
        if absent:
            # Post-boot-marker window only: the boot region legitimately
            # contains the kernel's own self-test exit lines (the aarch64 EL0
            # syscall-loop test exits with code 42), which say nothing about
            # this journey's payloads.
            bat.expect_absent_lines(guest.reader.captured_logs[guest.post_boot_idx:],
                                    absent,
                                    "STEP 7: the v2 payload has not run anywhere "
                                    "in the post-boot journey window (only the "
                                    "restored v1 ran)")

        # STEP 8: retry the v2.0.0 installation.
        if legacy_install(bat, guest, PKG_ID, v2):
            bat.expect(guest.reader, f"{R_HOST_INSTALLED} id={PKG_ID} version=2.0.0",
                       "STEP 8: the retried v2.0.0 install reaches INSTALLED")
            rows = studio_rows(bat, guest)
            row = row_for(rows, PKG_ID) if rows else None
            bat.check(row is not None and row[1] == "2.0.0" and row[2] in RUN_STATES,
                      f"STEP 8: {PKG_ID} stands 2.0.0 in a run state (got {row})")

            # STEP 9: LAUNCH v2 -- installs AND launches.
            launch_and_observe(bat, guest, cfg, 2, "STEP 9")
        no_panics(bat, guest, "no panic markers after the boot-2 battery")
        guest.save_log()
        guest.stop()  # clean phase transition; the next boot reopens the disk
        guest = None
        time.sleep(1.0)

        # ------------------------------------------------------------------
        # BOOT 3: persistence -- v2 Active + launchable survives the reboot
        # (STEP 10).
        # ------------------------------------------------------------------
        print(f"\n=== {cfg.tag} BOOT 3: persistence of the updated app ===",
              flush=True)
        guest = Guest(cfg, data_disk, "serial_boot3.txt").start()
        no_panics(bat, guest, "no panic markers in the boot-3 log")
        rows = studio_rows(bat, guest)
        row = row_for(rows, PKG_ID) if rows else None
        bat.check(row is not None and row[1] == "2.0.0" and row[2] in RUN_STATES,
                  f"STEP 10: after the second reboot {PKG_ID} still stands "
                  f"2.0.0 in a run state (got {row})")
        launch_and_observe(bat, guest, cfg, 2, "STEP 10")
        no_panics(bat, guest, "no panic markers after the boot-3 launch")
        guest.save_log()
    except AssertionError as exc:
        bat.check(False, f"journey aborted: {exc}")
    finally:
        if guest is not None:
            try:
                guest.save_log()
            except Exception:
                pass
            guest.hard_kill()

    print()
    if bat.failures:
        print(f"{cfg.tag} FAILED ({len(bat.failures)}): " + "; ".join(bat.failures))
        return 1
    print(f"{cfg.tag} PASSED: on {cfg.key}, a LAST-KNOWN-GOOD signed RAPP with a "
          f"REAL loadable ELF payload survived a simulated power loss injected "
          f"exactly inside the install transaction's stage -> put window: v1 "
          f"stayed Active, v1 LAUNCHED and its payload executed and exited, the "
          f"interrupted v2 was never Active and never ran, the retried v2 "
          f"installed and launched (payload executed and exited with its own "
          f"code), and the updated state plus launchability survived a further "
          f"reboot. QEMU-verified with a simulated process kill -- not a "
          f"hardware power-cut proof.")
    return 0


def main(arch_key):
    cfg = CONFIGS[arch_key]()
    return journey(cfg)