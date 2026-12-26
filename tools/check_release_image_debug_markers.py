#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Release-image guard: reject a production/release artifact that carries
debug-control-plane instrumentation.

WHY this exists: the crash-window fault seam (`package::fault`) and the debug
package upload/install console verbs (`RAPP_BEGIN` / `RAPP_CHUNK` / `RAPP_COMMIT`
/ `RAPP_FAULT_SEAM` / `RAPP_FAULT_INSTALL` / `RAPP_LAUNCH`) are compiled out of a
production image behind the `debug-control-plane` cargo feature, which is OFF by
default and has no runtime re-enable switch. This guard scans a BUILT artifact's
bytes for the gated handlers' reply markers and FAILS (exit 1) if any is present,
so release CI cannot ship a debug-enabled image.

WHY reply markers and not verb literals: the release optimizer folds the
`eq_ignore_ascii_case("VERB")` comparison literals into code, so a bare verb name
is absent even in a feature-on build and scanning for it is vacuous. The markers
below are reply format strings that survive in .rodata and are emitted ONLY when a
gated handler is compiled in. They are the same strings
tests/test_arch_debug_production_exclusion.py proves ABSENT from every production
artifact and PRESENT in every debug-control-plane build -- that presence half is
the non-vacuity proof for this guard.

The marker set is the COMMON set: gated on every architecture (x86_64, aarch64,
riscv64). It therefore neither false-positives on a legitimate production image of
any arch (no production image carries these) nor misses a debug-cp build of any
arch (every debug-cp build carries them). The AArch64/RISC-V-only upload/launch
replies are deliberately NOT scanned here, because those three verbs are not gated
on x86 and their replies are present in an x86 production image by design.

Usage:
    python tools/check_release_image_debug_markers.py <artifact> [<artifact> ...]

Exit codes:
    0  every named artifact is clean (no debug-control-plane markers)
    1  at least one artifact carries a marker -- REJECT (debug-enabled image)
    2  usage error, or a named artifact is missing
"""

from __future__ import annotations

import sys
from pathlib import Path

# Reply markers emitted ONLY by cfg(feature = "debug-control-plane")-gated code on
# every architecture. Mirrors COMMON_DEBUG_MARKERS in
# tests/test_arch_debug_production_exclusion.py; keep the two in sync.
DEBUG_CONTROL_PLANE_MARKERS = (
    b"[RAPP_FAULT] HALT_AT_STAGE_COMMIT",
    b"[RAPP_FAULT] SEAM ARMED",
    b"[RAPP_FAULT] SEAM DISARMED",
    b"[RAPP_FAULT] INSTALL COMMITTED",
    b"[RAPP_FAULT] INSTALL FAILED",
    b"[RAPP_HOST] INSTALLED",
    b"[RAPP_HOST] TRUSTED",
)


def scan(data: bytes):
    """The debug-control-plane markers present in `data`."""
    return [m.decode("ascii") for m in DEBUG_CONTROL_PLANE_MARKERS if m in data]


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    rejected = False
    for arg in argv[1:]:
        path = Path(arg)
        if not path.is_file():
            print(f"ERROR: artifact not found: {path}", file=sys.stderr)
            return 2
        data = path.read_bytes()
        found = scan(data)
        if found:
            rejected = True
            print(f"REJECT {path}: {len(found)} debug-control-plane marker(s) present:")
            for marker in found:
                print(f"    - {marker}")
        else:
            print(
                f"ACCEPT {path}: no debug-control-plane markers "
                f"({len(data):,} bytes scanned)"
            )

    if rejected:
        print(
            "\nFAIL: a release/production artifact carries debug-control-plane "
            "instrumentation (fault seam or gated console verbs). Rebuild the image "
            "with the feature OFF -- the default -- and re-run. A debug-enabled "
            "image must never ship.",
            file=sys.stderr,
        )
        return 1

    print("\nOK: every artifact is free of debug-control-plane instrumentation.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))