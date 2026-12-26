# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — AArch64 QEMU Boot & Contract Verification

Verifies that the AArch64 microkernel boots in QEMU virt machine,
validates all hardware/MMU/EL0 isolation invariants, spawns PID 1 (init),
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
    "Inter OS",
    "AArch64 Sovereign Smartphone Microkernel",
    "SimpleFB rasteriser: 720x1440 RGB565 surface rendered",
    "SDHCI / eMMC 5.1",
    "Goodix GT911",
    "AArch64 Context Switch",
    "AArch64 Multi-Tasking Scheduler",
    "AArch64 Capability-Guarded IPC",
    "Dropping CPU execution privilege from EL1 to EL0 via hardware eret",
    "AArch64 EL0 Privilege Isolation: Attempted 'mrs CurrentEL' from EL0 trapped (EC=0x00) VERIFIED.",
    "AArch64 EL0 MMU Memory Isolation: Unauthorized read of kernel DRAM @ 0x40000000 trapped (EC=0x24) VERIFIED.",
    "Task exited with code: 42",
    "[TEST] AArch64 Transactional Switch Rollback VERIFIED.",
    "[TEST] AArch64 5-Stage Reap Evacuation Protocol VERIFIED.",
    "[TEST] MMU Ownership Reclamation Errors & Quarantine Protection VERIFIED.",
    "[OK] kernel-core journal: virtio-blk bound",
    "[OK] Capability table bound:",
    "[OK] kernel-core journal selftest: commit generation",
    "[OK] Cross-Boot VFS Persistence:",
    # Step 4 package lifecycle (capability-41 install/uninstall on the real
    # journal). These are deterministic on every boot: the arm refusal proves
    # zero ambient authority, the [TEST] line proves the full
    # stage->put->activate transaction, and the refusal lines prove the
    # anti-rollback floor, digest and arch gates all fail closed.
    "[OK] package store: durable payload restore pass complete over journal kind 5",
    "--- [Testing AArch64 package lifecycle: capability-41 install/uninstall/list] ---",
    "[OK] package lifecycle: syscall arm PackageInstall refused an uncredentialed caller (-13) before any candidate was read.",
    "[OK] package lifecycle: install refused without capability 41 (PackageInstall)",
    "[OK] package lifecycle: uninstall refused without capability 41 (PackageInstall).",
    "[TEST] package lifecycle: signed v2 package installed (stage->put->activate on the real journal) and listed Active with its payload in the blob store VERIFIED.",
    "[OK] package lifecycle: a manifest declaring capability 41 from a non-system publisher is refused by the platform-publisher gate",
    "[OK] package lifecycle: uninstall removed the registry record and the durable payload",
    "[OK] package lifecycle: a replayed older version below the uninstalled floor is refused (anti-rollback)",
    "[OK] package lifecycle: a tampered package is refused on the recomputed digest before any durable write.",
    "[OK] package lifecycle: a correctly signed x86_64 package is refused by the device arch gate",
    "[OK] package lifecycle: the self-test trust root is withdrawn for the rest of this boot",
    # Step 5a durable trust/CRL persistence: the durability proof cases that
    # run on every boot of a non-latched device — a journalled root survives a
    # simulated re-restore, a durable revocation wins over the restored root,
    # a corrupt kind-3 image latches fail-closed, and the selftest leaves no
    # durable trace. The fingerprint prefix 2DF0 is deterministic (fixed seed).
    "[TEST] package trust durability: the journalled publisher trust root survives a simulated re-restore from journal kind 3 (publisher=durability-selftest-publisher key=2DF04125F0015AFB trusted).",
    "[REVOCATION] Key 0x2DF0... placed on CRL (Reason: MaliciousBehavior).",
    "[TEST] package trust durability: a durable revocation survives the re-restore and wins over the restored root (revocation is never lost to a committed root).",
    "[OK] package trust durability: a corrupt kind-3 image latches a fresh trust restore fail-closed (CorruptRecord): trust reads empty, durable trust mutations refused, and the restore path leaves the unreadable image in place.",
    "[OK] package lifecycle: the pre-self-test trust and CRL images are restored; the durability proof leaves no durable trace on the device.",
    # F2 remediation: the zero-ambient-authority inference-service IPC gate.
    # The line emits only after both assert gates pass (uncredentialed send
    # refused -EACCES, then ai.inference admitted), so it is a real observed
    # negative+positive case on every boot.
    "[TEST] AArch64 inference-service IPC gate: uncredentialed send to the inference service refused (-EACCES), ai.inference admitted VERIFIED.",
    # Step 5 launch integration: the verified Active record -> running task
    # chain. Deterministic on every boot (the selftest is state-neutral:
    # proven over two boots on one scratch disk). Task-id-bearing and
    # em-dash-bearing lines are pinned by ASCII-safe prefix; the "[TEST]
    # payload executed in EL0" line is the execution proof (the payload's
    # own SYS_GET_TASK_ID/SYS_EXIT observed from EL0).
    "--- [Testing AArch64 package launch integration: verified Active record to running task] ---",
    "[OK] package launch: the launch syscall arm refuses an uncredentialed caller (-13) before any name is read.",
    "[OK] package launch: a launch of an id with no registry record is refused (file_not_found)",
    "[PACKAGE] installed verified package 'org.interos.selftest.launch' version 1.0.0 (registry record Active, payload committed to journal kind 5).",
    "[TEST] package launch: a signed v2 package with a real AArch64 ELF payload installed through the real lifecycle (Active, payload in the blob store).",
    "[PACKAGE] launched 'org.interos.selftest.launch' as Task",
    "[OK] package launch: the spawned task is observed in the scheduler",
    "[OK] package launch: uninstall of 'org.interos.selftest.launch' refused with EBUSY (-16) while the launched task is live",
    "[TEST] package launch: the launched payload executed in EL0",
    "[OK] package launch: zero frame/task residue after the launch-exit-reap cycle (frames and task count back to baseline).",
    "[PACKAGE] uninstalled package 'org.interos.selftest.launch'; its version is retained as the anti-rollback floor for the id.",
    "[OK] package launch: uninstall succeeded after the task exited (record and payload removed)",
    "[OK] package launch: relaunch of the uninstalled id is refused (file_not_found)",
    "[OK] package launch: the self-test trust root is withdrawn for the rest of this boot",
    "[OK] package launch: the pre-self-test registry image is restored; the launch self-test leaves no durable trace on the device.",
    "[OK] package launch: the pre-self-test trust and CRL images are restored; the launch self-test leaves no durable trust trace on the device.",
    "[TEST] AArch64 Architectural Timer:",
    "[TEST] GICv3 Robustness: Bounds enforcement, truncated window rejection, and SPI routing validation VERIFIED.",
    "[TEST] AArch64 Sovereign TRNG: Generated 32 random bytes from firmware-seeded pool VERIFIED.",
    "Spawning Userspace PID 1 (init) at EL0",
    "[PID1] Inter OS userspace init started in Ring 3.",
    "[PID1] Service stop lifecycle contract exercised.",
    "[PID1] Service restart lifecycle contract exercised.",
    "[PID1] All system services running after bootstrap.",
    "[PID1] Service registry observed; userspace lifecycle loop active.",
]


def find_qemu_aarch64():
    candidates = [
        os.environ.get("QEMU_AARCH64"),
        shutil.which("qemu-system-aarch64"),
        shutil.which("qemu-system-aarch64.exe"),
        r"C:\Program Files\qemu\qemu-system-aarch64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-aarch64.exe"),
        "/usr/bin/qemu-system-aarch64",
        "/usr/local/bin/qemu-system-aarch64",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return None


def main():
    print("[*] InterOS Core AArch64 Verification...")
    qemu_bin = find_qemu_aarch64()
    if not qemu_bin:
        print("[ERROR] qemu-system-aarch64 executable not found.", file=sys.stderr)
        return 1

    image_path = WORKSPACE_ROOT / "target" / "kernel-aarch64.img"
    if not image_path.exists():
        print("[*] Image not found, building via interos.py build --target aarch64...")
        res = subprocess.run([sys.executable, str(WORKSPACE_ROOT / "tools" / "interos.py"), "build", "--target", "aarch64"], cwd=WORKSPACE_ROOT)
        if res.returncode != 0 or not image_path.exists():
            print("[ERROR] Failed to build AArch64 image.", file=sys.stderr)
            return 1

    data_disk = os.environ.get("DATA_DISK_PATH", str(WORKSPACE_ROOT / "target" / "inter-os-data-master.img"))
    if not os.path.exists(data_disk):
        os.makedirs(os.path.dirname(data_disk), exist_ok=True)
        with open(data_disk, "wb") as f:
            f.truncate(64 * 1024 * 1024)

    cmd = [
        qemu_bin,
        "-M", "virt",
        "-cpu", "cortex-a53",
        "-m", "1024M",
        "-kernel", str(image_path),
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
    start_time = time.time()
    timeout_sec = 25

    try:
        while time.time() - start_time < timeout_sec:
            try:
                line = reader_queue.get(timeout=0.2)
                captured_lines.append(line.rstrip())
                combined = "\n".join(captured_lines)
                if all(sig in combined for sig in REQUIRED_SIGNALS):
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
        print("\n=== AArch64 Verification FAILED ===")
        print(f"Missing {len(missing)} required signals:")
        for m in missing:
            print(f"  [-] {m}")
        print("\nCaptured output (last 30 lines):")
        for l in captured_lines[-30:]:
            print(f"  {l}")
        return 1

    print("\n[SUCCESS] AArch64 QEMU Boot Verification PASSED (100% contract compliance).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
