#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Live QEMU Guest Acceptance for Real Fossify File Manager APK

Delegates to `tests/qemu/test_real_apk_acceptance.py` with `--profile fossify`
and the re-scoped `scope="entry"` gate, while preserving existing default
arguments and CLI compatibility.

RE-SCOPE (owner decision, 2027-01-01, explicit): the mandatory lane gate for
this journey is the proven-green half -- provision accepted -> APK staged ->
publisher adopted -> registered with stable UID -> spawned -> child-runtime
entry (the lifecycle STATE walk through `ResourcesReady`). The full-app
`ActivityResumed` gate is NOT deleted: it moved to the opt-in `scope="full"`
and its semantics are unchanged for anyone who asks for it.

WHY: the 2026-12-23 finding (commit c2ad5672, "THE TRUE FINDING", owner
decision, deliberately unchanged) -- a 25-minute long-watch proved the 6.3 MB
`classes.dex` parse does not complete within ~21 minutes of guest CPU time
under TCG; the lifecycle sits at `DexParsing`. The 2027-01-01 lane debut
re-observed the identical signature (ResourcesReady at 214.38 s, DexParsing at
214.39 s, then silence past the 300 s ActivityResumed wait). Raising the wait
cannot fix a parse that does not complete. The full-app gate returns to the
lane when a parse-once/cached or streaming parse makes the full journey
feasible; until then this entry proves the provision-register-spawn-runtime-
entry half and names the ceiling rather than claiming the app runs.
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_APK_PATH = ROOT / "emulator" / "data" / "apps" / "fossify_file_manager.apk"


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QEMU Guest Acceptance for Real Fossify File Manager APK")
    parser.add_argument("--apk", type=Path, default=DEFAULT_APK_PATH, help="Path to real signed APK")
    parser.add_argument("--package", default="org.fossify.filemanager", help="Expected Android package name")
    parser.add_argument("--publisher", default="org.fossify", help="Publisher trust label")
    parser.add_argument(
        "--scope",
        choices=("entry", "full"),
        default="entry",
        help="Gate depth: 'entry' (default; the re-scoped lane gate -- stops at "
             "child-runtime entry) or 'full' (the unchanged full-app gate, "
             "opt-in; see this file's docstring for the owner decision)",
    )
    cli = parser.parse_args()

    qemu_tests_dir = str(Path(__file__).resolve().parent)
    if qemu_tests_dir not in sys.path:
        sys.path.insert(0, qemu_tests_dir)
    from test_real_apk_acceptance import run_acceptance

    return run_acceptance(
        apk=cli.apk,
        package=cli.package,
        publisher=cli.publisher,
        profile="fossify",
        scope=cli.scope,
    )


if __name__ == "__main__":
    sys.exit(main())
