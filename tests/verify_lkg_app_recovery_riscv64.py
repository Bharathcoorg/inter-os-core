#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Thin RISC-V 64 driver for the last-known-good APPLICATION recovery journey.

All logic lives in tests/verify_lkg_app_recovery.py (shared by the x86_64 and
aarch64 drivers); this file selects the riscv64 configuration: the debug-
control-plane ELF (target/kernel-riscv64-debugcp/riscv64gc-unknown-none-elf/
debug/kernel-riscv64, booted under OpenSBI via `-bios default`),
qemu-system-riscv64 on virt/rv64, RappArch byte 2, and the minimal loadable
RISC-V ELF payload cloned from the kernel's own launch boot self-test
template (kernel-riscv64/src/package/launch.rs).

Platform truth for this architecture: a launched task starts with an EMPTY
capability table -- the observable proof of a successful launch is task spawn
(RAPP_HOST LAUNCHED) plus the payload's own SYS_EXIT reaching the kernel's
U-mode exit path with the version-specific code (0 for v1, 42 for v2). There
is NO user-visible console output from the launched app on this architecture.

RUN
    python tests/verify_lkg_app_recovery_riscv64.py

    Exit codes: 0 = every step passed, 1 = at least one assertion failed,
    2 = blocked (missing/stale ELF, missing QEMU).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from verify_lkg_app_recovery import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main("riscv64"))