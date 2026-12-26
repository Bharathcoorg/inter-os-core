#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Thin AArch64 driver for the last-known-good APPLICATION recovery journey.

All logic lives in tests/verify_lkg_app_recovery.py (shared by the x86_64 and
riscv64 drivers); this file selects the aarch64 configuration: the debug-
control-plane flat image (target/verify/e2e_acceptance/kernel-aarch64-debugcp.img),
qemu-system-aarch64 on virt/cortex-a53, RappArch byte 1, and the minimal
loadable AArch64 ELF payload cloned from the kernel's own launch boot
self-test template (kernel-aarch64/src/package/launch.rs).

Platform truth for this architecture: a launched task starts with an EMPTY
capability table -- the observable proof of a successful launch is task spawn
(RAPP_HOST LAUNCHED) plus the payload's own SYS_EXIT reaching the kernel's
EL0 exit path with the version-specific code (0 for v1, 42 for v2). There is
NO user-visible console output from the launched app on this architecture.

RUN
    python tests/verify_lkg_app_recovery_aarch64.py

    Exit codes: 0 = every step passed, 1 = at least one assertion failed,
    2 = blocked (missing/stale image, missing QEMU).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from verify_lkg_app_recovery import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main("aarch64"))