#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins what a slot payload holds, across every writer of that payload.

WHAT A SLOT PAYLOAD IS: the bytes the boot stage re-reads off the OTA media
and verifies. There are three writers of those bytes in this repository and
one reader:

  * the guest kernel's Ring-3 staging path (`kernel/src/ota.rs`), which runs
    when the update daemon applies a package;
  * the host tool (`crates/ota-qemu-tool/src/main.rs`), which stages from
    outside the guest so a journey can write a slot without booting;
  * the shared engine (`crates/interos-ota/src/engine.rs`), which both of the
    above run through.

The reader is `kernel/src/boot/mod.rs`, and it decodes a *package* from the
payload: a header, an image, and any envelope attached after the image.

WHY THIS IS WORTH A CONTRACT: the two staging paths disagreed once. The kernel
wrote the image and recorded the image's digest; the host wrote the package.
The daemon therefore published a slot the boot stage refused with "slot does
not hold a valid signed package" -- after the update had already been applied
and reported as successful. A reader and two writers that disagree about what
a payload is is a failure that only appears on real media, at boot, after the
damage.

So this contract pins the three writers to the reader: the payload is the
package, and the recorded length and digest are the package's.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KERNEL_OTA = ROOT / "kernel" / "src" / "ota.rs"
KERNEL_BOOT = ROOT / "kernel" / "src" / "boot" / "mod.rs"
TOOL = ROOT / "crates" / "ota-qemu-tool" / "src" / "main.rs"
ENGINE = ROOT / "crates" / "interos-ota" / "src" / "engine.rs"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def fn_body(src: str, signature: str, name: str) -> str:
    """The brace-balanced body of the function whose signature is given."""
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for index in range(brace, len(src)):
        if src[index] == "{":
            depth += 1
        elif src[index] == "}":
            depth -= 1
            if depth == 0:
                return src[brace:index + 1]
    raise AssertionError(f"unbalanced body for {name}")


def must(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)


def test_the_reader_decodes_a_package_from_the_payload():
    boot = read(KERNEL_BOOT)
    body = fn_body(
        boot,
        "fn verify_slot_full",
        "verify_slot_full",
    )
    must(
        "PackageManifest::decode" in body,
        "the boot stage must decode a package from the slot payload, because a "
        "payload that holds only an image is a payload it cannot verify",
    )
    must(
        "PackageManifest" in read(KERNEL_OTA),
        "the kernel's staging path must know the package format it stages",
    )


def test_the_kernel_staging_path_writes_the_package():
    ota = read(KERNEL_OTA)
    body = fn_body(
        ota,
        "pub fn stage_verified_package_on_device",
        "stage_verified_package_on_device",
    )
    must(
        "write_slot(target_slot, package)" in body,
        "the kernel must write the package into the slot, not only its image: "
        "the boot stage decodes a package from those bytes",
    )
    must(
        "manifest.image_len" not in body.split("stage_candidate", 1)[1],
        "the recorded content length must be the package's, not the image's",
    )
    must(
        "manifest.image_digest" not in body.split("stage_candidate", 1)[1],
        "the recorded content digest must be the package's, not the image's",
    )
    must(
        "sha256_bytes(package)" in body,
        "the recorded digest must be the digest of the package that was staged",
    )


def test_the_host_tool_writes_the_package():
    tool = read(TOOL)
    body = fn_body(tool, "fn cmd_stage", "cmd_stage")
    must(
        "build_package(&signed, &image)" in body,
        "the host tool must build a package to stage",
    )
    must(
        "stage_image(version, &package, &package_digest)" in body,
        "the host tool must stage the package it built, with the digest of "
        "exactly those bytes",
    )


def test_the_shared_engine_stages_what_it_is_given():
    engine = read(ENGINE)
    body = fn_body(engine, "pub fn stage_image", "engine stage_image")
    must(
        "self.store.write_slot(target, image)" in body,
        "the engine writes the bytes it is given to the slot",
    )
    must(
        "constant_time_eq_32(&observed, expected_digest)" in body,
        "the engine reads the slot back and verifies it against the digest "
        "before it commits the candidate",
    )


def main():
    print("Running OTA slot payload contract...")

    test_the_reader_decodes_a_package_from_the_payload()
    print("  [PASS] The boot stage decodes a package from the slot payload")

    test_the_kernel_staging_path_writes_the_package()
    print("  [PASS] The kernel staging path writes the package")

    test_the_host_tool_writes_the_package()
    print("  [PASS] The host tool writes the package it built")

    test_the_shared_engine_stages_what_it_is_given()
    print("  [PASS] The shared engine stages what it is given, verified")

    print("OTA slot payload contract: PASS")


if __name__ == "__main__":
    main()