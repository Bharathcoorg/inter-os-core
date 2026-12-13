#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Live QEMU Guest Acceptance for Real Fossify File Manager APK

Delegates to `tests/qemu/test_real_apk_acceptance.py` with `--profile fossify`
while preserving existing default arguments and CLI compatibility.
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
    )


if __name__ == "__main__":
    sys.exit(main())
