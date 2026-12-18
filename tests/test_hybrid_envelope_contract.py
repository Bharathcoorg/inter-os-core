#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the host tool's envelope writer to the wire format the device reads.

WHY THERE ARE TWO WRITERS OF THE SAME BYTES: `crates/interos-pqc` owns the
envelope format and its `SignatureEnvelope` type, but that type's entries live
in a `Vec`, so it sits behind the crate's `alloc` feature. The host OTA tool
cannot enable that feature: Cargo unifies features per package across the
workspace, and every application under `apps/` links `interos-std`, which
depends on the crate with `default-features = false` precisely so a heap they
never asked for is not pulled into their binaries (see the comment in
`crates/interos-pqc/Cargo.toml`). The tool therefore writes the envelope
itself.

That is the one place a second writer of a wire format is safe, and it is safe
only for as long as the two agree. This contract reads both files and refuses
the day they do not:

  * the tool's constants must equal the crate's, value for value;
  * the tool must not reach the crate's `alloc` feature;
  * the Python host CLI, which writes the same trailer, must agree too.

The real proof that the writer is right is elsewhere: the QEMU hybrid OTA
journey hands a package this tool produced to a real kernel, which parses the
envelope with `interos_pqc` and verifies both signatures. This contract is what
makes that journey fail at the writer rather than somewhere unexplained.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TOOL = ROOT / "crates" / "ota-qemu-tool" / "src" / "main.rs"
TOOL_MANIFEST = ROOT / "crates" / "ota-qemu-tool" / "Cargo.toml"
CRATE_ENVELOPE = ROOT / "crates" / "interos-pqc" / "src" / "envelope.rs"
CLI = ROOT / "tools" / "interos.py"
KERNEL_BOOT = ROOT / "kernel" / "src" / "boot" / "mod.rs"
KERNEL_OTA = ROOT / "kernel" / "src" / "ota.rs"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def must(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)


def const_in(text: str, name: str) -> str:
    """The value of a `pub const NAME: ... = <value>;` line."""
    match = re.search(rf"pub const {name}[^=]*=\s*([^;]+);", text)
    return match.group(1).strip() if match else ""


def rust_bytes_literal(text: str, name: str) -> str:
    """The hex form of a `[u8; N] = *b"..."` constant."""
    match = re.search(rf"pub const {name}:[^=]*=\s*\*b\"([^\"]*)\"", text)
    if not match:
        return ""
    return match.group(1).encode("latin-1").hex()


def test_the_tools_envelope_constants_match_the_crate():
    tool = read(TOOL)
    start = tool.index("mod envelope {")
    end = tool.index("\n}", start)
    tool_envelope = tool[start:end]

    # The magic is a byte string in both writers.
    must(
        rust_bytes_literal(tool_envelope, "MAGIC") == rust_bytes_literal(CRATE_ENVELOPE.read_text(encoding="utf-8"), "ENVELOPE_MAGIC"),
        "the tool's envelope magic must be the crate's magic",
    )
    must(
        const_in(tool_envelope, "VERSION") == const_in(read(CRATE_ENVELOPE), "ENVELOPE_VERSION"),
        "the tool's envelope version must be the crate's version",
    )
    must(
        const_in(tool_envelope, "HEADER_LEN") == const_in(read(CRATE_ENVELOPE), "ENVELOPE_HEADER_LEN"),
        "the tool's envelope header length must be the crate's",
    )
    must(
        rust_bytes_literal(tool_envelope, "SIGNING_DOMAIN")
        == rust_bytes_literal(read(CRATE_ENVELOPE), "SIGNING_DOMAIN"),
        "the tool's signing domain separator must be the crate's",
    )
    must(
        const_in(tool_envelope, "KEY_ID_LEN") == const_in(read(CRATE_ENVELOPE), "KEY_ID_LEN"),
        "the tool's key identifier length must be the crate's",
    )
    must(
        const_in(tool_envelope, "DIGEST_LEN") == const_in(read(CRATE_ENVELOPE), "DIGEST_LEN"),
        "the tool's payload digest length must be the crate's",
    )
    must(
        const_in(tool_envelope, "ALGORITHM_ED25519") == "1",
        "Ed25519's envelope algorithm identifier is 1",
    )
    must(
        const_in(tool_envelope, "ALGORITHM_MLDSA65") == "2",
        "ML-DSA-65's envelope algorithm identifier is 2",
    )
    crate = read(CRATE_ENVELOPE)
    must(
        "Ed25519 = 1," in crate and "MlDsa65 = 2," in crate,
        "the crate's algorithm identifiers are the source the tool's mirror",
    )
    must(
        const_in(tool_envelope, "MLDSA65_SIGNATURE_LEN")
        == "interos_pqc::ML_DSA_65_SIGNATURE_LEN",
        "the ML-DSA-65 signature length must be read from the crate, not written twice",
    )


def dependencies_section(manifest: str) -> str:
    """The manifests `[dependencies]` table, comments removed."""
    _, _, table = manifest.partition("[dependencies]")
    lines = [ln for ln in table.splitlines() if not ln.lstrip().startswith("#")]
    return "\n".join(lines)


def test_the_tool_does_not_enable_the_crates_alloc_feature():
    table = dependencies_section(read(TOOL_MANIFEST))
    dep = [ln for ln in table.splitlines() if ln.startswith("interos-pqc")]
    must(dep, "the tool must declare its dependency on the post-quantum crate")
    must(
        "features" not in dep[0],
        "the tool must depend on the crate without features: the alloc feature "
        "unifies across the workspace and takes every application's heap with it",
    )
    must(
        'path = "../interos-pqc"' in dep[0],
        "the dependency must be the repository's own crate",
    )


def test_the_python_cli_writes_the_same_envelope():
    cli = read(CLI)
    crate = read(CRATE_ENVELOPE)
    for name, value in (
        ("ENVELOPE_MAGIC", rust_bytes_literal(crate, "ENVELOPE_MAGIC")),
        ("ENVELOPE_VERSION", const_in(crate, "ENVELOPE_VERSION")),
        ("ENVELOPE_HEADER_LEN", const_in(crate, "ENVELOPE_HEADER_LEN")),
        ("ENVELOPE_KEY_ID_LEN", const_in(crate, "KEY_ID_LEN")),
        ("ENVELOPE_DIGEST_LEN", const_in(crate, "DIGEST_LEN")),
    ):
        line = [ln for ln in cli.splitlines() if ln.startswith(f"{name} = ")]
        must(line, f"the host CLI must name {name}")
        literal = line[0].split("=", 1)[1].strip()
        wanted = f"b\"{bytes.fromhex(value).decode('latin-1')}\"" if value.isdigit() is False and len(value) > 2 else value
        # The magic is a byte string in the CLI, the rest are numbers.
        if name == "ENVELOPE_MAGIC":
            must(
                literal == f"b\"{bytes.fromhex(value).decode('latin-1')}\"",
                f"the CLI's envelope magic must be the crate's, found {literal}",
            )
        else:
            must(
                literal == value,
                f"the CLI's {name} must be the crate's {value}, found {literal}",
            )
    domain = [ln for ln in cli.splitlines() if ln.startswith("ENVELOPE_SIGNING_DOMAIN = ")]
    must(domain, "the host CLI must name the signing domain separator")
    must(
        domain[0].split("=", 1)[1].strip()
        == "b\"INTEROS-SIG-ENV-V1\"",
        f"the CLI's signing domain separator must be the crate's: {domain[0]}",
    )
    must(
        'pub const SIGNING_DOMAIN: &[u8] = b"INTEROS-SIG-ENV-V1";' in crate,
        "the crate's signing domain separator is the source the CLI mirrors",
    )


def test_the_kernel_reads_the_same_bytes_the_tool_writes():
    """The kernel is the party that decides; it must parse this layout."""
    text = read(KERNEL_OTA)
    must(
        "SignatureEnvelope::parse" in text,
        "the OTA path must parse the trailing envelope with the crate's parser",
    )
    must(
        "PACKAGE_IMAGE_OFFSET" in text and "manifest.image_len" in text,
        "the OTA path must find the envelope after the image bytes the manifest "
        "names, which is where the tool appends it",
    )
    must(
        "signed_bytes" in text,
        "the OTA path must bind the envelope to the manifest's signed bytes, "
        "which is the digest the tool writes",
    )

    boot = read(KERNEL_BOOT)
    must(
        "SignatureEnvelope::parse" in boot,
        "the boot path must parse the trailing envelope with the crate's parser",
    )
    must(
        "trailing" in boot and "manifest.signed_bytes()" in boot,
        "the boot path must read the trailing envelope and bind it to the "
        "manifest's signed bytes",
    )


def py_const_in(text: str, name: str) -> str:
    """The value of a `NAME = <value>` line in the host CLI."""
    match = re.search(rf"^{name} = (.+)$", text, flags=re.M)
    return match.group(1).strip() if match else ""


def test_no_writer_truncates_a_length_and_every_reader_bounds_the_envelope():
    """The algorithm count and every signature length are fixed-width fields, so a
    writer that cast them instead of checking them would emit bytes that no longer
    describe the envelope it holds. Every writer refuses, and every reader bounds
    the envelope the way the kernel's reader does."""
    crate = read(CRATE_ENVELOPE)
    tool = read(TOOL)
    cli = read(CLI)

    # The crate's writer refuses instead of casting.
    must(
        "pub fn to_bytes(&self) -> Result<Vec<u8>, SignatureError>" in crate,
        "the crate's writer must return a refusal rather than truncated bytes",
    )
    must(
        "u16::try_from(entry.signature.len())" in crate,
        "the crate's writer must check the signature length it writes",
    )

    # The tool's writer refuses too, and it mirrors the crate's bounds.
    start = tool.index("mod envelope {")
    end = tool.index("\n}", start)
    tool_envelope = tool[start:end]
    for name in ("MAX_SIGNATURES", "MAX_SIGNATURE_LEN"):
        must(
            const_in(tool_envelope, name) == const_in(crate, name),
            f"the tool's {name} must be the crate's",
        )
    must(
        const_in(tool_envelope, "MAX_ENVELOPE_BYTES").replace(
            "HEADER_LEN", "ENVELOPE_HEADER_LEN"
        )
        == const_in(crate, "MAX_ENVELOPE_BYTES"),
        "the tool's envelope ceiling must be the crate's",
    )
    must(
        "fn write_envelope(" in tool and "-> Result<(), String>" in tool,
        "the tool's writer must return a refusal rather than truncated bytes",
    )
    must(
        "signature.len() > envelope::MAX_SIGNATURE_LEN" in tool,
        "the tool's writer must check the signature length it writes",
    )

    # The host CLI's writers refuse, and its reader bounds the envelope the same
    # way the kernel's reader does.
    must(
        "_check_envelope_shape" in cli,
        "the host CLI's writers must check the envelope they write",
    )
    must(
        "signature_len == 0" in cli and "signature_len > ENVELOPE_MAX_SIGNATURE_LEN" in cli,
        "the host CLI's reader must refuse the empty and the oversized signature "
        "the kernel's reader refuses",
    )
    must(
        "len(data) > ENVELOPE_MAX_ENVELOPE_BYTES" in cli,
        "the host CLI's reader must refuse an envelope past the format's ceiling",
    )
    must(
        py_const_in(cli, "ENVELOPE_MAX_SIGNATURES") == const_in(crate, "MAX_SIGNATURES")
        and py_const_in(cli, "ENVELOPE_MAX_SIGNATURE_LEN")
        == const_in(crate, "MAX_SIGNATURE_LEN"),
        "the host CLI's bounds must be the crate's bounds",
    )
    must(
        "ENVELOPE_MAX_ENVELOPE_BYTES = (" in cli
        and "ENVELOPE_MAX_SIGNATURES * (2 + ENVELOPE_KEY_ID_LEN + 2 + ENVELOPE_MAX_SIGNATURE_LEN)"
        in cli,
        "the host CLI's ceiling must be the ceiling the crate computes",
    )


def main():
    print("Running hybrid envelope format contract tests...")

    test_the_tools_envelope_constants_match_the_crate()
    print("  [PASS] The tool's envelope constants match the crate's")

    test_the_tool_does_not_enable_the_crates_alloc_feature()
    print("  [PASS] The tool does not enable the crate's alloc feature")

    test_the_python_cli_writes_the_same_envelope()
    print("  [PASS] The Python host CLI writes the same envelope")

    test_no_writer_truncates_a_length_and_every_reader_bounds_the_envelope()
    print("  [PASS] No writer truncates a length and every reader bounds the envelope")

    test_the_kernel_reads_the_same_bytes_the_tool_writes()
    print("  [PASS] The kernel reads the same bytes the tool writes")

    print("Hybrid envelope format contract: PASS")


if __name__ == "__main__":
    main()