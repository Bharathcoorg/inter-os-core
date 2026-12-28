# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — RISC-V 64 QEMU Boot & Contract Verification

Verifies that the RISC-V 64 microkernel boots in QEMU virt machine,
validates all Sv39 MMU and U-mode isolation invariants, spawns PID 1 (init),
and exercises the complete system service lifecycle.
"""

import os
import sys
import time
import subprocess
import shutil
import threading
import queue
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SIGNALS = [
    "OpenSBI",
    "Inter OS",
    "RISC-V 64 Sovereign Microkernel",
    "MMU: Sv39 3-level page tables active",
    "Traps: stvec vector table online",
    "Supervisor isolation: sstatus.SUM cleared after trap init",
    "RISC-V Security Invariant: Kernel address pointer rejected",
    "RISC-V Userspace Syscall: SYS_GET_TASK_ID returned valid Task ID",
    "RISC-V Zero Ambient Authority: Syscalls 8, 9, 10, 11, 62, 71 fail closed",
    "Dropping CPU execution privilege from S-mode to U-mode via sret",
    "Hello from InterOS RISC-V Userspace!",
    "Task exited with code 0",
    "[TEST] RISC-V Task Removal Consistency, 5-Stage Reap & Transactional Switch VERIFIED.",
    "[TEST] RISC-V Context Switch: ra, sp, s0-s11 (GPRs), f0-f31 (FPU), FCSR, and sstatus.FS/VS verified bit-exact.",
    "[TEST] MMU Ownership Reclamation Errors & Quarantine Protection VERIFIED.",
    "[STORAGE] virtio-blk bound at MMIO",
    "[STORAGE] journal selftest: commit generation",
    "[OK] Cross-Boot VFS Persistence:",
    # Workstream E steps 1-2: the package blob-store backend on journal kind 5
    # and the RAPP parser / classical Ed25519 verifier port. These are
    # deterministic on every boot: the backend install, the live
    # block-backed filesystem probe, the verifier's empty-trust default, the accept path,
    # the digest/signature/arch/v5/revocation refusals, the publisher-gate
    # table, the restore pass, and the state-neutral store round-trip proof.
    "[OK] package store: RISC-V backend installed (journal kind 5, record capacity 65024 bytes).",
    "[OK] package store: block-backed filesystem is live (mounted this boot); the probe path is absent, as expected on a device that has never written it.",
    "--- [Testing RAPP package parser & classical Ed25519 verifier] ---",
    "[OK] RAPP verifier: no publisher trust root installed, so an authentic signed container is refused (publisher_untrusted).",
    "[TEST] RAPP parser: signed v2 container (arch riscv64, Ed25519, owner-installed publisher root) verified; protection reported classical_only VERIFIED.",
    "[OK] RAPP verifier: tampered payload refused on the recomputed digest (digest_mismatch), before any trust question is asked.",
    "[OK] RAPP verifier: tampered manifest byte inside the signed region refused on the Ed25519 signature (signature_invalid).",
    "[OK] RAPP arch gate: a correctly signed x86_64 package is admitted by the classical parser and refused by the device gate (unsupported_arch).",
    "[OK] RAPP verifier: v5 hybrid (Ed25519 + ML-DSA) container refused explicitly at the version dispatch (hybrid_envelope_unsupported)",
    "[OK] RAPP revocation: a revoked package id is refused ahead of the signature (package_revoked).",
    "[OK] RAPP revocation: a revoked publisher key is refused ahead of the signature (publisher_revoked); revocation wins over the installed trust root.",
    "[OK] RAPP publisher gate: capability 41 (package.install) is platform-publisher-gated",
    "[OK] package store: durable payload restore pass complete over journal kind 5 (an absent or unreadable record restores empty).",
    "[OK] package store: round-trip selftest: the write path is proven end-to-end on journal kind 5 (put -> device -> read-back -> digest -> remove).",
    # Workstream E steps 3-4: the durable package registry (journal kind 1)
    # and the capability-41 install/uninstall lifecycle. Deterministic on
    # every boot of the harness's fresh data disk (snapshot=on): the registry
    # restore reports Absent, and the lifecycle selftest prints the same
    # lines on boots 1/2/3 (state-neutral, proven over a scratch disk). The
    # "install refused without capability 41" pin is an ASCII-only prefix:
    # the kernel emits U+2014 after "(PackageInstall)" and this harness
    # decodes QEMU serial with the locale encoding (byte-verified E2 80 94).
    "[OK] package registry: no registry image committed on this device yet; starting empty (fail-closed: nothing is installed or launchable until a verified package is installed).",
    "--- [Testing RISC-V package lifecycle: capability-41 install/uninstall/list] ---",
    "[OK] package lifecycle: syscall arm PackageInstall refused an uncredentialed caller (-13) before any candidate was read.",
    "[OK] package lifecycle: install refused without capability 41 (PackageInstall)",
    "[OK] package lifecycle: uninstall refused without capability 41 (PackageInstall).",
    "[PACKAGE] installed verified package 'org.interos.selftest.lifecycle' version 1.0.0 (registry record Active, payload committed to journal kind 5).",
    "[TEST] package lifecycle: signed v2 package installed (stage->put->activate on the real journal) and listed Active with its payload in the blob store VERIFIED.",
    "[OK] package lifecycle: a manifest declaring capability 41 from a non-system publisher is refused by the platform-publisher gate (identity read from the trust store, never from the container).",
    "[PACKAGE] uninstalled package 'org.interos.selftest.lifecycle'; its version is retained as the anti-rollback floor for the id.",
    "[OK] package lifecycle: uninstall removed the registry record and the durable payload; the version is retained as the id's anti-rollback floor.",
    "[OK] package lifecycle: a replayed older version below the uninstalled floor is refused (anti-rollback), even genuinely signed by a trusted publisher.",
    "[OK] package lifecycle: a tampered package is refused on the recomputed digest before any durable write.",
    "[OK] package lifecycle: a correctly signed x86_64 package is refused by the device arch gate before the durable registry is touched.",
    "[OK] package lifecycle: the self-test trust root is withdrawn for the rest of this boot (RAM-only; a reboot withdraws it regardless).",
    # F2 remediation: the zero-ambient-authority inference-service IPC gate.
    # The line emits only after both assert gates pass (uncredentialed send
    # refused -EACCES, then ai.inference admitted), so it is a real observed
    # negative+positive case on every boot.
    "[TEST] RISC-V inference-service IPC gate: uncredentialed send to the inference service refused (-EACCES), ai.inference admitted VERIFIED.",
    # Step 5 launch integration: the verified Active record -> running task
    # chain. Deterministic on every boot (state-neutral selftest; proven
    # identical over two boots on one scratch disk). Task-id-bearing and
    # em-dash-bearing lines are pinned by ASCII-safe prefix; the "[TEST]
    # payload executed in U-mode" line is the execution proof (the payload's
    # own SYS_GET_TASK_ID captured from the trap path + SYS_EXIT code 0).
    "--- [Testing RISC-V package launch integration: verified Active record to running task] ---",
    "[OK] package launch: the launch syscall arm refuses an uncredentialed caller (-13) before any name is read.",
    "[OK] package launch: a launch of an id with no registry record is refused (file_not_found)",
    "[PACKAGE] installed verified package 'org.interos.selftest.launch' version 1.0.0 (registry record Active, payload committed to journal kind 5).",
    "[TEST] package launch: a signed v2 package with a real RISC-V ELF payload installed through the real lifecycle (Active, payload in the blob store).",
    "[PACKAGE] launched 'org.interos.selftest.launch' as Task",
    "[OK] package launch: the spawned task is observed in the scheduler",
    "[OK] package launch: uninstall of 'org.interos.selftest.launch' refused with EBUSY (-16) while the launched task is live",
    "[TEST] package launch: the launched payload executed in U-mode",
    "[OK] package launch: zero frame/task residue after the launch-exit-reap cycle (frames and task count back to baseline).",
    "[PACKAGE] uninstalled package 'org.interos.selftest.launch'; its version is retained as the anti-rollback floor for the id.",
    "[OK] package launch: uninstall succeeded after the task exited (record and payload removed)",
    "[OK] package launch: relaunch of the uninstalled id is refused (file_not_found)",
    "[OK] package launch: the self-test trust root is withdrawn for the rest of this boot (RAM-only; a reboot withdraws it regardless).",
    "[OK] package launch: the pre-self-test registry image is restored; the launch self-test leaves no durable trace on the device.",
    # Step 5a durable trust/CRL persistence: the durability proof cases that
    # run on every boot of a non-latched device, the trust Absent report on the
    # harness's canonical fresh disk (snapshot=on keeps the master as built),
    # and the two image-restore neutrality lines (lifecycle + the launch
    # self-test's trust pairing, which closes the RAM-only-root durable-leak
    # the two-boot evidence exposed).
    "[TRUST] No publisher trust root is installed on this device; every publisher is untrusted until the owner installs one.",
    "[TEST] package trust durability: the journalled publisher trust root survives a simulated re-restore from journal kind 3 (publisher=durability-selftest-publisher key=2DF04125F0015AFB trusted).",
    "[TEST] package trust durability: a durable revocation survives the re-restore and wins over the restored root (revocation is never lost to a committed root).",
    "[REVOCATION] Key 0x2DF0... placed on CRL (Reason: MaliciousBehavior).",
    "[OK] package trust durability: a corrupt kind-3 image latches a fresh trust restore fail-closed (CorruptRecord): trust reads empty, durable trust mutations refused, and the restore path leaves the unreadable image in place.",
    "[OK] package lifecycle: the pre-self-test trust and CRL images are restored; the durability proof leaves no durable trace on the device.",
    "[OK] package launch: the pre-self-test trust and CRL images are restored; the launch self-test leaves no durable trust trace on the device.",
    "Spawning Userspace PID 1 (init) in U-Mode",
    "[PID1] Inter OS userspace init started in Ring 3.",
    "[PID1] Service stop lifecycle contract exercised.",
    "[PID1] Service restart lifecycle contract exercised.",
    "[PID1] All system services running after bootstrap.",
    "[PID1] Service registry observed; userspace lifecycle loop active.",
]


def find_qemu_riscv64():
    candidates = [
        os.environ.get("QEMU_RISCV64"),
        shutil.which("qemu-system-riscv64"),
        shutil.which("qemu-system-riscv64.exe"),
        r"C:\Program Files\qemu\qemu-system-riscv64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-riscv64.exe"),
        "/usr/bin/qemu-system-riscv64",
        "/usr/local/bin/qemu-system-riscv64",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return None


def main():
    print("[*] InterOS Core RISC-V 64 Verification...")
    qemu_bin = find_qemu_riscv64()
    if not qemu_bin:
        print("[ERROR] qemu-system-riscv64 executable not found.", file=sys.stderr)
        return 1

    kernel_path = WORKSPACE_ROOT / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"
    if not kernel_path.exists():
        kernel_path = WORKSPACE_ROOT / "kernel-riscv64" / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64"

    if not kernel_path.exists():
        print("[*] Kernel binary not found, building via interos.py build --target riscv64...")
        res = subprocess.run([sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "--target", "riscv64"], cwd=WORKSPACE_ROOT)
        if res.returncode != 0 or not kernel_path.exists():
            print("[ERROR] Failed to build RISC-V 64 kernel.", file=sys.stderr)
            return 1

    data_disk = os.environ.get("DATA_DISK_PATH", str(WORKSPACE_ROOT / "target" / "inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        os.makedirs(os.path.dirname(data_disk), exist_ok=True)
        with open(data_disk, "wb") as f:
            f.truncate(64 * 1024 * 1024)

    cmd = [
        qemu_bin,
        "-M", "virt",
        "-cpu", "rv64",
        "-m", "1024M",
        "-bios", "default",
        "-kernel", str(kernel_path),
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "virtio-blk-device,drive=datad",
        "-display", "none",
        "-serial", "stdio"
    ]

    print(f"[*] Launching QEMU: {' '.join(cmd)}")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)

    reader_queue = queue.Queue()
    def enqueue_output(out, q):
        for line in iter(out.readline, ''):
            q.put(line)
        out.close()

    t = threading.Thread(target=enqueue_output, args=(proc.stdout, reader_queue))
    t.daemon = True
    t.start()

    captured_lines = []
    found_signals = set()
    start_time = time.time()
    timeout_sec = 30

    try:
        while time.time() - start_time < timeout_sec:
            try:
                line = reader_queue.get(timeout=0.2)
                stripped = line.rstrip()
                captured_lines.append(stripped)
                for sig in REQUIRED_SIGNALS:
                    if sig not in found_signals and sig in stripped:
                        found_signals.add(sig)
                if len(found_signals) == len(REQUIRED_SIGNALS):
                    print("[*] All required boot and lifecycle signals observed!")
                    break
            except queue.Empty:
                if proc.poll() is not None:
                    break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    full_output = "\n".join(captured_lines)
    missing = [sig for sig in REQUIRED_SIGNALS if sig not in full_output]

    if missing:
        print("\n=== RISC-V 64 Verification FAILED ===")
        print(f"Missing {len(missing)} required signals:")
        for m in missing:
            print(f"  [-] {m}")
        print("\nCaptured output (last 30 lines):")
        for l in captured_lines[-30:]:
            print(f"  {l}")
        return 1

    print("\n[SUCCESS] RISC-V 64 QEMU Boot Verification PASSED (100% contract compliance).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
