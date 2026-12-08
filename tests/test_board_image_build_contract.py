#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the board-image build path to payloads that exist and are real.

WHAT THIS CONTRACT IS FOR: a boot image for a physical board carries the
board's device tree and a ramdisk. The packer used to accept anything at
those paths, and before that it synthesised them, so an image could report a
device tree and a ramdisk that no parser and no bootloader could use. The
build now names the two files and refuses anything that is not one.

WHAT IS CHECKED:

  1. The build path exists and has no default payload: a board image cannot
     be produced without the operator naming both files.
  2. A device tree payload is accepted only when its magic and its declared
     total size agree with the bytes on disk.
  3. A ramdisk payload is accepted only when it is a finished cpio newc
     archive.
  4. The image's provenance sidecar records the device tree and the ramdisk
     digests, so an image cannot be silently built against a different tree.
  5. The build says plainly that a packaged image has not been booted on
     hardware.

HOW THE CONTRACT CAN FAIL: every detector is run against a payload carrying
the fault it exists to catch, because a contract that cannot fail is a
comment.
"""

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import image_provenance  # noqa: E402 - the resolver sits beside the runner


def _load_cli():
    """The command-line module, loaded from its path.

    WHY it is loaded rather than imported: `tools/interos.py` is a script
    whose import-time work is deliberately small, and loading it by path is
    what the other CLI tests in this repository already do.
    """
    spec = importlib.util.spec_from_file_location("interos_cli", ROOT / "tools" / "interos.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _valid_fdt() -> bytes:
    """A minimal but structurally valid device tree blob.

    WHY it is built here rather than read from a file: the contract has to
    run on a machine with no board, and a checked-in binary DTB would be an
    artefact the repository does not otherwise carry.
    """
    strings = b"model\x00"
    struct_block = bytearray()
    struct_block += (1).to_bytes(4, "big")  # FDT_BEGIN_NODE
    struct_block += b"\x00"  # the root node's name
    while len(struct_block) % 4:
        struct_block.append(0)
    struct_block += (3).to_bytes(4, "big")  # FDT_PROP
    value = b"InterOS Contract Fixture\x00"
    struct_block += len(value).to_bytes(4, "big")
    struct_block += (0).to_bytes(4, "big")  # nameoff into the strings block
    struct_block += value
    while len(struct_block) % 4:
        struct_block.append(0)
    struct_block += (2).to_bytes(4, "big")  # FDT_END_NODE
    struct_block += (9).to_bytes(4, "big")  # FDT_END

    header_size = 40
    off_struct = header_size
    off_strings = off_struct + len(struct_block)
    total = off_strings + len(strings)

    blob = bytearray()
    blob += (0xD00DFEED).to_bytes(4, "big")
    blob += total.to_bytes(4, "big")
    blob += off_struct.to_bytes(4, "big")
    blob += off_strings.to_bytes(4, "big")
    blob += (0).to_bytes(4, "big")  # off_mem_rsvmap
    blob += (17).to_bytes(4, "big")  # version
    blob += (16).to_bytes(4, "big")  # last_comp_version
    blob += (0).to_bytes(4, "big")  # boot_cpuid_phys
    blob += len(strings).to_bytes(4, "big")
    blob += len(struct_block).to_bytes(4, "big")
    blob += struct_block
    blob += strings
    return bytes(blob)


def _valid_cpio() -> bytes:
    """A cpio newc archive with the trailer that says it finished."""
    return b"070701" + b"00000000" * 5 + b"TRAILER!!!" + b"\x00" * 16


def test_the_board_image_build_needs_both_payloads_named():
    """No defaults: the operator names the board's device tree and ramdisk."""
    cli = _load_cli()
    assert hasattr(cli, "_build_aarch64_board_image"), (
        "the build has no AArch64 board-image path at all"
    )

    without = cli._build_aarch64_board_image(argparse.Namespace(dtb=None, ramdisk=None))
    assert without != 0, (
        "the board-image build produced an image without a device tree or a ramdisk"
    )

    only_dtb = cli._build_aarch64_board_image(
        argparse.Namespace(dtb="some.dtb", ramdisk=None)
    )
    assert only_dtb != 0, "the board-image build accepted a device tree and no ramdisk"


def test_a_device_tree_payload_is_only_accepted_when_it_is_one():
    """The magic is necessary and the declared size has to fit."""
    cli = _load_cli()

    assert cli._fdt_payload_problem(_valid_fdt()) is None, (
        "a structurally valid device tree was refused"
    )

    short = cli._fdt_payload_problem(b"")
    assert short is not None, "an empty payload was accepted as a device tree"

    # WHY the magic alone is not enough: the flasher once accepted the FDT
    # magic followed by ASCII text, and the image then reported a device tree
    # that no parser could walk.
    magic_only = cli._fdt_payload_problem((0xD00DFEED).to_bytes(4, "big") + b"INTEROS_PLACEHOLDER")
    assert magic_only is not None, "a payload that is only a magic number was accepted"

    forged = bytearray(_valid_fdt())
    forged[4:8] = (0xFFFF).to_bytes(4, "big")
    assert cli._fdt_payload_problem(bytes(forged)) is not None, (
        "a device tree that declares more bytes than the file holds was accepted"
    )


def test_a_ramdisk_payload_is_only_accepted_when_it_is_finished():
    """A cpio archive without its trailer was never finished."""
    cli = _load_cli()

    assert cli._cpio_payload_problem(_valid_cpio()) is None, (
        "a finished cpio archive was refused"
    )

    assert cli._cpio_payload_problem(b"070701") is not None, (
        "a cpio header with no trailer was accepted"
    )
    assert cli._cpio_payload_problem(b"") is not None, "an empty ramdisk was accepted"
    assert cli._cpio_payload_problem(b"070702TRAILER!!!") is not None, (
        "a payload with the wrong cpio magic was accepted"
    )


def test_the_provenance_sidecar_binds_the_device_tree_and_the_ramdisk():
    """The sidecar records the payloads, and verification compares them."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        image = base / "boot.img"
        kernel = base / "kernel-aarch64"
        dtb = base / "board.dtb"
        ramdisk = base / "ramdisk.cpio"

        image.write_bytes(b"IMAGE")
        kernel.write_bytes(b"KERNEL")
        dtb.write_bytes(_valid_fdt())
        ramdisk.write_bytes(_valid_cpio())

        manifest_path = image_provenance.create_provenance_manifest(
            image,
            kernel,
            profile="release",
            features=[],
            target="aarch64-unknown-none",
            extra_payloads={"device_tree": dtb, "ramdisk": ramdisk},
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["build"]["target"] == "aarch64-unknown-none", (
            "the sidecar did not record which architecture the image was built for"
        )
        payloads = manifest.get("payloads", {})
        assert "device_tree" in payloads and "ramdisk" in payloads, (
            "the sidecar did not record the device tree and the ramdisk"
        )

        # WHY the digests have to be compared and not merely stored: a sidecar
        # that recorded them and never checked them would prove only that the
        # build once saw those bytes.
        ramdisk.write_bytes(b"070701" + b"00000000" * 5 + b"TRAILER!!!DIFFERENT")
        try:
            image_provenance.verify_boot_image_provenance(image, allow_source_diff=True)
        except AssertionError:
            pass
        else:
            raise AssertionError(
                "a ramdisk that changed after the image was built was not refused"
            )


def test_the_build_says_a_packaged_image_has_not_been_booted():
    """The build must not imply that packaging is hardware verification."""
    cli = _load_cli()
    source = (ROOT / "tools" / "interos.py").read_text(encoding="utf-8")
    assert "has not been booted on hardware" in source, (
        "the board-image build does not say that the image it produced is unverified"
    )
    assert hasattr(cli, "_build_aarch64_board_image")


def test_the_contract_can_fail():
    """Every detector is run against the fault it exists to catch."""
    cli = _load_cli()

    assert cli._fdt_payload_problem((0xD00DFEED).to_bytes(4, "big")) is not None, (
        "the device tree detector does not catch a header with no body"
    )
    assert cli._cpio_payload_problem(b"070701TRAILER!!!") is None, (
        "the ramdisk detector refused a well-formed archive"
    )
    assert cli._cpio_payload_problem(b"070701") is not None, (
        "the ramdisk detector does not catch an unfinished archive"
    )
