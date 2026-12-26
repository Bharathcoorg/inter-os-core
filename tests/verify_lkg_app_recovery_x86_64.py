#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Thin x86_64 driver for the last-known-good APPLICATION recovery journey.

All logic lives in tests/verify_lkg_app_recovery.py (shared by the aarch64
and riscv64 drivers); this file selects the x86_64 configuration: the debug-
control-plane acceptance image (target/verify/e2e_acceptance/
inter-os-bios-tls-dev.img), qemu-system-x86_64 on q35, RappArch byte 0, and
a minimal static x86_64 ELF payload for the Ring-3 RAPP loader contract
(kernel/src/task/user.rs load_user_elf_with_budget).

x86_64 is the one architecture that derives the launched task's capabilities
from the verified manifest: the payload holds RAPP capability 1 (SerialOutput)
and prints its own identity tag ("LKG-V1RUN" / "LKG-V2RUN") through SYS_LOG
before exiting, so payload identity is provable with exact task-id
attribution ([TASK <id> (ID <tid>) LOG] <tag>), on top of the task-spawn
(LAUNCHED) and exit ([PROC] Task <tid> sys_exit_with_code(0) called.)
observables. NOTE: x86's syscall-2 arm records exit code 0 for every exit,
so the exit code does NOT discriminate versions on this architecture -- the
LOG tag does.

RUN
    python tests/verify_lkg_app_recovery_x86_64.py

    Exit codes: 0 = every step passed, 1 = at least one assertion failed,
    2 = blocked (missing/stale image, missing QEMU).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from verify_lkg_app_recovery import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main("x86_64"))