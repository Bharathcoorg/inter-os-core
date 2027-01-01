# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The QEMU acceptance lane: the only place the mandatory live-QEMU journeys run as a gate.

WHY this package exists: the 32 mandatory live-QEMU journeys are catalogued in
the lane manifest -- the 29 that `run_all_contracts.py` skips
(RUNTIME_DEPENDENT_SKIPPED_FILES) because the contract battery cannot wait on
minutes of emulated time, plus three named gate additions (the two H-01
occlusion journeys, which the battery's tests/**/test_*.py discovery never
collects, and the trust-reboot journey, which the battery runs under its own
budget override but which this gate also runs under its fail-closed verdicts)
-- and when the battery's 90 s script budget cuts a skipped suite off
mid-journey, the killed suite orphans its QEMU grandchild, which inherits the
runner's stdout/stderr capture pipes and keeps them open, so `subprocess.run`'s
`communicate()` never sees EOF and the whole battery stalls (documented at
tests/run_all_contracts.py:40-49, commit 803e50d4). This package holds the
lane that runs those journeys serially, one guest at a time, under budgets
above every suite's worst case, with OS-enforced tree kill and stdio-to-files
capture so a cut-off suite can never orphan a VM or stall the lane.

WHAT IS NOT HERE: no QEMU launch logic of its own -- the lane runs the existing
suite scripts unmodified, verifies their prerequisites before launch, and
attributes passes only from exit code AND on-disk evidence. The lane never
rebuilds an image and never synthesizes a missing artifact; it verifies and
names.
"""