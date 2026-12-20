#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the device-attestation record and the honesty of its provenance.

WHAT THIS FILE IS FOR: the platform needs a format it can report on its own
state in -- to an operator, to an update service, to a verification endpoint.
The hard part of that format is not the encoding. It is that every field has
to say how much the platform actually knows about it, because a report that
flattens "read out of a secure element" and "copied from a QEMU device tree"
into one struct is a lie the reader cannot detect.

So this file holds four things:

  1. The crate exists, is a workspace member, is `no_std`, and depends on
     nothing. A constrained core may not grow a third-party dependency, and
     an attestation format that needs one cannot be written inside the
     microkernel that has to produce it.
  2. The provenance type cannot be constructed into a claim it does not
     support: a measured value names the firmware that measured it, an
     emulated value names the emulator, an unavailable value carries the
     reason, and there is no variant at all for "measured on real hardware"
     that a caller could reach without a source.
  3. The record refuses to encode what it cannot represent and refuses to
     decode what it cannot read -- a bad magic, an unknown version, a
     truncated buffer, a trailing byte, an unknown provenance tag.
  4. The record never claims a hardware measurement on its own: the only
     constructor that produces an entirely-unavailable record is the one
     every field starts from, and the crate's own words do not claim a
     hardware verification that has not happened.

HOW THE CONTRACT CAN FAIL: every detector below is a function over the
crate's own source, and `test_the_contract_can_fail` runs each detector over
a copy of that source carrying the fault it exists to catch. A contract that
cannot fail is a comment.

DELIBERATE SCOPE: this file says nothing about whether a particular device
really has the bootloader state a report claims. It holds the shape of the
report and the rules for how a value enters it. The evidence that does not
exist yet -- a firmware reader, a real root of trust, a real rollback index
-- is named in the project's physical bring-up blocker register, which is
maintainer-local and not distributed with this repository, and a report that
says "unavailable" until that evidence exists is the correct report.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / "crates" / "interos-attestation"
LIB = CRATE / "src" / "lib.rs"
ENCODE = CRATE / "src" / "encode.rs"
MANIFEST = CRATE / "Cargo.toml"
WORKSPACE = ROOT / "Cargo.toml"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Detectors. Each returns a list of human-readable faults; an empty list
# means the source is clean.
# --------------------------------------------------------------------------


def check_crate_is_registered(manifest: str, workspace: str) -> list[str]:
    """The crate is a member of the workspace and has no dependencies.

    WHY the workspace membership matters: a crate that is not a member is
    never built by `cargo test --workspace`, so its unit tests never run and
    a later change can break it without anything noticing.
    """
    faults = []
    if '"crates/interos-attestation"' not in workspace:
        faults.append("the workspace does not list crates/interos-attestation as a member")
    if 'name = "interos-attestation"' not in manifest:
        faults.append("the crate is not named interos-attestation")
    dependencies = re.search(r"\[dependencies\](.*?)(\n\[|\Z)", manifest, re.S)
    body = dependencies.group(1).strip() if dependencies else ""
    if body:
        faults.append(f"the crate declares dependencies: {body!r}")
    return faults


def check_no_std(lib: str) -> list[str]:
    """The crate builds for a kernel with no standard library."""
    faults = []
    if "#![no_std]" not in lib:
        faults.append("the crate does not declare #![no_std]")
    if "#![no_main]" in lib:
        faults.append("a library crate declares #![no_main]")
    return faults


def variant_body(source: str, name: str) -> str | None:
    """The body of an enum variant, braces matched.

    WHY this is not a regular expression over the whole file: a variant's
    fields may carry doc comments between the brace and the field name, and
    a pattern that requires the field to follow the brace immediately would
    miss a variant that really has lost it.
    """
    match = re.search(rf"^\s*{name}\s*\{{", source, re.M)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    for index in range(start, len(source)):
        character = source[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start + 1 : index]
    return None


def check_provenance_cannot_overclaim(lib: str) -> list[str]:
    """The provenance type cannot be constructed into a claim it cannot back.

    WHY each rule exists:

      * A measured value names the firmware that measured it, so "measured"
        is never a bare claim.
      * An emulated value names the emulator, so a reader can see where a
        number came from without reading the surrounding prose.
      * An unavailable value carries the reason, so "missing" is never
        rendered as "none" or "zero".
      * There is no variant for a hardware measurement that a caller could
        reach without naming a source. The platform has no firmware reader
        wired, and a variant that says "PhysicalHardware" would let a
        caller assert exactly the claim the platform cannot yet support.
    """
    faults = []

    measured = variant_body(lib, "MeasuredByFirmware")
    if measured is None:
        faults.append("the provenance type has no MeasuredByFirmware variant")
    elif "source" not in measured:
        faults.append("MeasuredByFirmware does not carry the source that measured the value")

    emulated = variant_body(lib, "Emulated")
    if emulated is None:
        faults.append("the provenance type has no Emulated variant")
    elif "emulator" not in emulated:
        faults.append("Emulated does not carry the emulator that produced the value")

    unavailable = variant_body(lib, "Unavailable")
    if unavailable is None:
        faults.append("the provenance type has no Unavailable variant")
    elif "reason" not in unavailable:
        faults.append("Unavailable does not carry the reason the value is unavailable")

    for forbidden in ("PhysicalHardware", "PhysicalMeasurement", "HardwareMeasured"):
        if re.search(rf"^\s*{forbidden}\b", lib, re.M):
            faults.append(
                f"the provenance type has a {forbidden} variant, which would let a "
                "caller assert a hardware measurement the platform cannot make"
            )

    for field in ("bootloader", "root_of_trust", "active_slot", "image_digest", "rollback_index"):
        if not re.search(rf"pub\s+{field}\s*:\s*Attested<", lib):
            faults.append(f"the record's {field} field is not an Attested value")

    if not re.search(r"pub\s+peripherals\s*:\s*PeripheralInventory", lib):
        faults.append("the record carries no peripheral inventory")

    return faults


def check_unavailable_is_the_default(lib: str) -> list[str]:
    """Nothing in the record starts out claiming to be known.

    WHY: the record's constructor is the first thing a caller reaches for,
    and a constructor that filled in a bootloader state or a slot name by
    default would make "we did not check" indistinguishable from "we
    checked and this is what we found".
    """
    faults = []
    constructor = re.search(r"pub fn unavailable\(reason: &str\)\s*-> Self\s*\{(.*?)\n    \}", lib, re.S)
    if not constructor:
        faults.append("the record has no unavailable(reason) constructor")
        return faults

    body = constructor.group(1)
    for field in ("bootloader", "root_of_trust", "active_slot", "image_digest", "rollback_index"):
        pattern = rf"{field}\s*:\s*Attested::unavailable"
        if not re.search(pattern, body):
            faults.append(f"the unavailable constructor does not mark {field} unavailable")
    if "PeripheralInventory::empty" not in body:
        faults.append("the unavailable constructor does not empty the peripheral inventory")

    # WHY the measured constructor is checked here: a record that can be
    # measured is the point of the format, but it may only be measured with
    # a source, which the provenance rule already covers. What must not
    # exist is a convenience constructor that measures without one.
    if re.search(r"pub fn measured\w*\([^)]*\)\s*-> Self", lib) and "source" not in lib.split(
        "pub fn measured"
    )[1][:200]:
        faults.append("a measured constructor exists that does not take a source")

    return faults


def check_encoding_fails_closed(encode: str) -> list[str]:
    """The encoder refuses what it cannot represent; the decoder refuses what
    it cannot read.

    WHY: an attestation that decodes into a partially populated record is
    worse than one that fails, because a caller cannot tell which fields
    were read and which were defaulted -- and a default in an attestation
    is a claim.
    """
    faults = []

    for magic in ('*b"INTR_ATT"', 'b"INTR_ATT"'):
        if magic not in encode:
            faults.append("the record does not open with a fixed magic")
            break

    if "pub const SCHEMA_VERSION" not in encode and "SCHEMA_VERSION" not in encode:
        faults.append("the record does not name its schema version")

    for error in ("BadMagic", "BadVersion", "Truncated", "TrailingBytes", "BadProvenance"):
        if error not in encode:
            faults.append(f"the decoder has no {error} failure")

    # WHY the length has to be checked: a record whose declared length
    # disagrees with the buffer could hide a section that was never read.
    if "BadLength" not in encode:
        faults.append("the decoder does not check the record's declared length")

    # WHY the bound has to exist: the record is parsed in paths with a fixed
    # buffer, and a format with no upper bound cannot be parsed safely.
    if "MAX_RECORD_LEN" not in encode:
        faults.append("the record has no maximum length")

    # WHY the inventory is bounded: a device tree can describe thousands of
    # nodes, and a record that grows with the device tree can exhaust a
    # fixed buffer.
    if "MAX_PERIPHERALS" not in encode:
        faults.append("the peripheral inventory is not bounded")

    return faults


def check_no_hardware_claim(lib: str, encode: str) -> list[str]:
    """The crate's own words do not claim a hardware verification.

    WHY this check exists: the platform's rule is that nothing may be
    described as hardware-verified until it has been, and the fastest way to
    break that rule is for a format's own documentation to say "measured on
    hardware" in the present tense.
    """
    faults = []
    # The crate must not be described as any of the following forbidden claims:
    forbidden = (
        "hardware-verified", "verified on hardware", "quantum-safe", "post-quantum secure", "fully secure",
    )
    for phrase in forbidden:
        for source, name in ((lib, "lib.rs"), (encode, "encode.rs")):
            if re.search(rf"\b{re.escape(phrase)}\b", source, re.I):
                faults.append(f"{name} claims '{phrase}', which the platform cannot support yet")
    return faults


# --------------------------------------------------------------------------
# The contract itself.
# --------------------------------------------------------------------------


def test_the_crate_is_registered_and_dependency_free():
    faults = check_crate_is_registered(read(MANIFEST), read(WORKSPACE))
    assert not faults, faults


def test_the_crate_is_no_std():
    faults = check_no_std(read(LIB))
    assert not faults, faults


def test_the_provenance_cannot_overclaim():
    faults = check_provenance_cannot_overclaim(read(LIB))
    assert not faults, faults


def test_nothing_in_the_record_starts_out_claiming_to_be_known():
    faults = check_unavailable_is_the_default(read(LIB))
    assert not faults, faults


def test_the_encoding_fails_closed():
    faults = check_encoding_fails_closed(read(ENCODE))
    assert not faults, faults


def test_the_crate_makes_no_hardware_claim():
    faults = check_no_hardware_claim(read(LIB), read(ENCODE))
    assert not faults, faults


def test_the_crate_ships_its_own_unit_tests():
    """The crate's own tests are where the format's behaviour is pinned.

    WHY this is a contract and not a preference: the encode/decode round
    trip, the refusal of a bad magic, the refusal of a trailing byte and
    the bound on the inventory are all Rust unit tests in the crate. If
    they are removed, the format's guarantees are gone, and the only
    place that says so is here.
    """
    source = read(ENCODE) + read(LIB)
    for test_name in (
        "a_record_round_trips",
        "a_record_with_a_bad_magic_is_refused",
        "a_record_with_trailing_bytes_is_refused",
        "an_unknown_provenance_tag_is_refused",
        "an_inventory_beyond_the_bound_cannot_be_encoded",
        "an_unavailable_record_reports_unavailable_everywhere",
    ):
        assert f"fn {test_name}" in source, f"the crate has no test named {test_name}"


def test_the_contract_can_fail():
    """A contract that cannot fail is a comment.

    Every detector is run here against a copy of the crate's source that
    carries the fault it exists to catch, and the detector has to catch it.
    """
    manifest = read(MANIFEST)
    workspace = read(WORKSPACE)
    lib = read(LIB)
    encode = read(ENCODE)

    # A crate that depends on something outside the tree.
    broken = manifest.replace("[dependencies]", "[dependencies]\nserde = \"1\"")
    faults = check_crate_is_registered(broken, workspace)
    assert faults, "the dependency detector does not catch a third-party dependency"

    # A crate the workspace never builds.
    faults = check_crate_is_registered(manifest, workspace.replace('"crates/interos-attestation",', ""))
    assert faults, "the workspace detector does not catch an unregistered crate"

    # A crate that needs the standard library.
    faults = check_no_std(lib.replace("#![no_std]", ""))
    assert faults, "the no_std detector does not catch a standard-library dependency"

    # A provenance that can claim a measurement without naming its source.
    broken = lib.replace("        /// The component that read the value.\n        source: FirmwareSource,", "")
    faults = check_provenance_cannot_overclaim(broken)
    assert faults, "the provenance detector does not catch a source-less measurement"

    # A provenance that claims a hardware measurement outright.
    broken = lib.replace("    /// A value read from firmware or a hardware register on this device.", "    PhysicalHardware,")
    faults = check_provenance_cannot_overclaim(broken)
    assert faults, "the provenance detector does not catch a bare hardware claim"

    # A record that starts out claiming to know things.
    broken = lib.replace("bootloader: Attested::unavailable(BootloaderState::Unreadable, reason),", "bootloader: Attested::measured(BootloaderState::Locked, FirmwareSource::SecureElement),")
    faults = check_unavailable_is_the_default(broken)
    assert faults, "the unavailable detector does not catch a pre-filled field"

    # A decoder that does not check the record's length.
    faults = check_encoding_fails_closed(encode.replace("BadLength", "BadThing"))
    assert faults, "the fail-closed detector does not catch a missing length check"

    # A decoder that accepts a record it cannot trust.
    faults = check_encoding_fails_closed(encode.replace("TrailingBytes", "TrailingStuff"))
    assert faults, "the fail-closed detector does not catch a missing trailing-byte check"

    # An unbounded record.
    faults = check_encoding_fails_closed(encode.replace("MAX_RECORD_LEN", "RECORD_LEN"))
    assert faults, "the fail-closed detector does not catch an unbounded record"

    # Documentation that claims a hardware verification.
    faults = check_no_hardware_claim(lib.replace("//! ", "//! The platform is hardware-verified. // ", 1), encode)
    assert faults, "the hardware-claim detector does not catch a hardware-verification claim"

    # And the real sources are clean.
    assert not check_crate_is_registered(manifest, workspace)
    assert not check_no_std(lib)
    assert not check_provenance_cannot_overclaim(lib)
    assert not check_unavailable_is_the_default(lib)
    assert not check_encoding_fails_closed(encode)
    assert not check_no_hardware_claim(lib, encode)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
