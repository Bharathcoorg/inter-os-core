# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The QEMU acceptance lane: the only place the mandatory live-QEMU journeys run as a gate.

WHY this package exists: the 29 mandatory live-QEMU journeys are catalogued in
`run_all_contracts.py`'s RUNTIME_DEPENDENT_SKIPPED_FILES because the contract
battery cannot wait on minutes of emulated time -- and when the battery's 90 s
script budget cuts one off mid-journey, the killed suite orphans its QEMU
grandchild, which inherits the runner's stdout/stderr capture pipes and keeps
them open, so `subprocess.run`'s `communicate()` never sees EOF and the whole
battery stalls (documented at tests/run_all_contracts.py:40-49, commit
803e50d4). This package holds the lane that runs those journeys serially, one
guest at a time, under budgets above every suite's worst case, with OS-enforced
tree kill and stdio-to-files capture so a cut-off suite can never orphan a VM
or stall the lane.

WHAT IS NOT HERE: no QEMU launch logic of its own -- the lane runs the existing
suite scripts unmodified, verifies their prerequisites before launch, and
attributes passes only from exit code AND on-disk evidence. The lane never
rebuilds an image and never synthesizes a missing artifact; it verifies and
names.
"""