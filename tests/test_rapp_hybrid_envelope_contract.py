#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract test for the host-side hybrid (classical + post-quantum) RAPP v5 path.

Pins the agreement between the host encoder in `tools/interos.py` and the
kernel parser in `kernel/src/package/rapp.rs` without building the kernel, a
device or QEMU:

1. the host's offsets and constants are the kernel's, read out of the kernel
   source, and the kernel's builder writes the header fields in the order the
   host writes them;
2. a v5 container built by the host has the layout the kernel reads: the
   header fields at their offsets, the capability table behind the v5 header,
   the envelope trailer at the end, and nothing after it;
3. the envelope parses as the documented version-1 format, and both
   signatures verify over the message the envelope describes;
4. the envelope's payload digest is the v5 package digest, computed with the
   documented skip rule;
5. a corrupted container is refused -- a flipped capability byte, a dropped
   ML-DSA-65 entry and a swapped algorithm identifier -- while the untouched
   container is admitted by the same checker;
6. a v2/v3/v4 container is not accepted as v5, and a v5 container is not
   accepted by the legacy path.

The checks here are written from the kernel's documented layout rather than
from the encoder, so an encoder bug cannot hide behind its own parser.
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import interos  # noqa: E402 - the tool is the subject under test

KERNEL_RAPP = ROOT / "kernel" / "src" / "package" / "rapp.rs"

# The documented v5 layout (kernel/src/package/rapp.rs).
RAPP_V5_HEADER_SIZE = 0xDC
RAPP_V5_ENVELOPE_LEN_OFFSET = 0xB8
RAPP_V5_PACKAGE_DIGEST_OFFSET = 0xBC
RAPP_V5_PACKAGE_DIGEST_LEN = 32
RAPP_V5_PAYLOAD_DIGEST_OFFSET = 0x50
RAPP_V5_PAYLOAD_LEN_OFFSET = 0xB0
RAPP_V5_SECTION_LEN_OFFSET = 0xB4
RAPP_V5_CAP_COUNT_OFFSET = 0x4E
RAPP_SIGNATURE_OFFSET = 0x70
RAPP_SIGNATURE_SIZE = 64

# The documented envelope format (crates/interos-pqc/src/envelope.rs).
ENVELOPE_MAGIC = b"IOSQ"
ENVELOPE_VERSION = 1
ENVELOPE_HEADER_LEN = 40
ENVELOPE_SIGNING_DOMAIN = b"INTEROS-SIG-ENV-V1"
ENVELOPE_KEY_ID_LEN = 32
ENVELOPE_ALGORITHM_ED25519 = 1
ENVELOPE_ALGORITHM_MLDSA65 = 2
ENVELOPE_ALGORITHM_MLDSA87 = 4

MANIFEST = {
    "id": "org.interos.hybrid",
    "name": "Hybrid",
    "version": "1.0.0",
    "permissions": ["CAP_LOGGING", "CAP_WINDOW_FOCUS"],
    "intents": {"mime": ["image/png"]},
    "architecture": "x86_64",
}
PAYLOAD = b"\x7fELF" + bytes(range(256)) * 4


# ---------------------------------------------------------------------------
# Independent readers of the two documented formats
# ---------------------------------------------------------------------------
def _package_digest(data, covered_end):
    """The v5 package digest: SHA-256 over the covered bytes, digest field skipped.

    WHY THE FIELD IS SKIPPED: it holds the digest, so hashing it as it stands
    would hash a value that is only known after the hash is computed.
    """
    hasher = hashlib.sha256()
    hasher.update(data[:RAPP_V5_PACKAGE_DIGEST_OFFSET])
    hasher.update(data[RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN:covered_end])
    return hasher.digest()


def _parse_v5_container(data):
    """Parses a v5 container the way the kernel's `parse_rapp_v5` reads it.

    Returns a dict of the fields, or raises ValueError with the refusal. The
    version gate is the kernel's: a container that is not v5 is refused before
    any other field is read.
    """
    if len(data) < RAPP_V5_HEADER_SIZE:
        raise ValueError("the package is shorter than the v5 header")
    if data[:4] != b"RAPP":
        raise ValueError("invalid RAPP magic")
    version = int.from_bytes(data[4:6], "little")
    if version != 5:
        raise ValueError(f"unsupported RAPP format version {version}")
    cap_count = int.from_bytes(data[RAPP_V5_CAP_COUNT_OFFSET:RAPP_V5_CAP_COUNT_OFFSET + 2], "little")
    section_len = int.from_bytes(data[RAPP_V5_SECTION_LEN_OFFSET:RAPP_V5_SECTION_LEN_OFFSET + 4], "little")
    payload_len = int.from_bytes(data[RAPP_V5_PAYLOAD_LEN_OFFSET:RAPP_V5_PAYLOAD_LEN_OFFSET + 4], "little")
    envelope_len = int.from_bytes(data[RAPP_V5_ENVELOPE_LEN_OFFSET:RAPP_V5_ENVELOPE_LEN_OFFSET + 4], "little")
    payload_offset = RAPP_V5_HEADER_SIZE + cap_count * 2 + section_len
    payload_end = payload_offset + payload_len
    envelope_start = payload_end
    envelope_end = envelope_start + envelope_len
    # WHY THE CONTAINER MUST END EXACTLY AT THE ENVELOPE: bytes after the
    # envelope are bytes no signature covers, and bytes before it that the
    # envelope does not name are bytes the device did not read.
    if len(data) != envelope_end:
        raise ValueError("the container does not end exactly at the envelope")
    capabilities = [
        int.from_bytes(data[RAPP_V5_HEADER_SIZE + i * 2:RAPP_V5_HEADER_SIZE + i * 2 + 2], "little")
        for i in range(cap_count)
    ]
    return {
        "version": version,
        "capabilities": capabilities,
        "payload_offset": payload_offset,
        "payload_end": payload_end,
        "envelope_start": envelope_start,
        "envelope_end": envelope_end,
        "envelope_len": envelope_len,
        "publisher_key": data[0x28:0x48],
        "package_digest": data[RAPP_V5_PACKAGE_DIGEST_OFFSET:
                               RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN],
        "payload_digest": data[RAPP_V5_PAYLOAD_DIGEST_OFFSET:RAPP_V5_PAYLOAD_DIGEST_OFFSET + 32],
    }


def _parse_envelope(data):
    """Parses an envelope trailer as the documented version-1 format."""
    if len(data) < ENVELOPE_HEADER_LEN:
        raise ValueError("the envelope is shorter than its header")
    if data[:4] != ENVELOPE_MAGIC:
        raise ValueError("the envelope does not begin with its magic")
    if data[4] != ENVELOPE_VERSION:
        raise ValueError("the envelope names an unknown format version")
    count = data[5]
    if count == 0 or count > 4:
        raise ValueError("the envelope names no algorithm or too many")
    if int.from_bytes(data[6:8], "little") != 0:
        raise ValueError("the envelope sets a flag this implementation does not define")
    payload_digest = data[8:ENVELOPE_HEADER_LEN]
    entries = []
    cursor = ENVELOPE_HEADER_LEN
    for _ in range(count):
        if cursor + 2 + ENVELOPE_KEY_ID_LEN + 2 > len(data):
            raise ValueError("the envelope is shorter than one entry")
        algorithm = int.from_bytes(data[cursor:cursor + 2], "little")
        key_id = data[cursor + 2:cursor + 2 + ENVELOPE_KEY_ID_LEN]
        cursor += 2 + ENVELOPE_KEY_ID_LEN
        signature_len = int.from_bytes(data[cursor:cursor + 2], "little")
        cursor += 2
        if cursor + signature_len > len(data):
            raise ValueError("the envelope is shorter than one signature")
        signature = data[cursor:cursor + signature_len]
        cursor += signature_len
        if any(entry[0] == algorithm for entry in entries):
            raise ValueError("the envelope names one algorithm twice")
        entries.append((algorithm, key_id, signature))
    if cursor != len(data):
        raise ValueError("the bytes continue past the end of the envelope")
    return payload_digest, entries


def _signed_message(payload_digest, entries):
    """The message every signature in an envelope covers.

    Each entry is (algorithm, key id, signature length): the signature bytes
    are not in the message, their lengths are.
    """
    message = bytearray(ENVELOPE_SIGNING_DOMAIN)
    message += b"\0"
    message += ENVELOPE_MAGIC
    message += bytes([ENVELOPE_VERSION, len(entries)])
    message += (0).to_bytes(2, "little")
    message += payload_digest
    for algorithm, key_id, signature_len in entries:
        message += algorithm.to_bytes(2, "little")
        message += key_id
        message += signature_len.to_bytes(2, "little")
    return bytes(message)


def _verify_v5(data, publisher_key, mldsa65_public_key):
    """An independent re-implementation of the kernel's v5 admission checks.

    Returns (accepted, reason). The order is the kernel's: the layout, the
    payload digest, the package digest, the envelope, then each required
    signature on its own -- a weaker signature is never a substitute for the
    one that is missing.
    """
    try:
        container = _parse_v5_container(data)
    except ValueError as exc:
        return False, str(exc)
    if hashlib.sha256(data[container["payload_offset"]:container["payload_end"]]).digest() \
            != container["payload_digest"]:
        return False, "payload digest mismatch"
    computed = _package_digest(data, container["envelope_start"])
    if computed != container["package_digest"]:
        return False, "package digest mismatch"
    try:
        envelope_digest, entries = _parse_envelope(data[container["envelope_start"]:container["envelope_end"]])
    except ValueError as exc:
        return False, str(exc)
    if envelope_digest != computed:
        return False, "the envelope names a different payload"
    if container["publisher_key"] != publisher_key:
        return False, "the container does not name the publisher key under test"

    message = _signed_message(
        computed, [(algorithm, key_id, len(signature)) for algorithm, key_id, signature in entries]
    )
    # WHY THE ALLOWED SET IS CHECKED FIRST: the kernel refuses an envelope
    # that carries an algorithm it does not permit before it verifies any
    # signature, so the refusal names the smuggled algorithm rather than a
    # signature that was never reached.
    for algorithm, _key_id, _signature in entries:
        if algorithm not in (ENVELOPE_ALGORITHM_ED25519, ENVELOPE_ALGORITHM_MLDSA65):
            return False, f"the envelope names an algorithm this device does not permit ({algorithm})"
    verified = set()
    for algorithm, key_id, signature in entries:
        if algorithm == ENVELOPE_ALGORITHM_ED25519:
            if hashlib.sha256(publisher_key).digest() != key_id:
                return False, "the Ed25519 key id does not name the publisher key"
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(publisher_key).verify(signature, message)
            except Exception:
                return False, "the Ed25519 signature did not verify"
            verified.add(algorithm)
        elif algorithm == ENVELOPE_ALGORITHM_MLDSA65:
            if mldsa65_public_key is None:
                return False, "no ML-DSA-65 trust root was supplied for the post-quantum signature"
            if hashlib.sha256(mldsa65_public_key).digest() != key_id:
                return False, "the ML-DSA-65 key id does not name the trust root"
            try:
                mldsa.MLDSA65PublicKey.from_public_bytes(mldsa65_public_key).verify(signature, message)
            except Exception:
                return False, "the ML-DSA-65 signature did not verify"
            verified.add(algorithm)
        else:
            return False, f"the envelope names an algorithm this device does not permit ({algorithm})"
    if ENVELOPE_ALGORITHM_ED25519 not in verified:
        return False, "the envelope is missing the Ed25519 signature the policy requires"
    if ENVELOPE_ALGORITHM_MLDSA65 not in verified:
        return False, "the envelope is missing the ML-DSA-65 signature the policy requires"
    return True, "both signatures verified"


def _assert_rejected(check, label):
    """Asserts that a signature check refuses its input.

    WHY: a check that raises nothing would otherwise look like a pass.
    """
    try:
        check()
    except Exception:
        return
    raise AssertionError(f"{label} must be refused")


def _assert_admits(container, publisher_key, mldsa65_public_key):
    """Asserts that a container is admitted, and returns the reason it was.

    WHY THE POSITIVE CASE IS ASSERTED FIRST: a refusal assertion on its own
    proves nothing when the checker refuses everything. The same checker has
    to admit the untouched container before its refusal of a corrupted one
    means anything.
    """
    accepted, reason = _verify_v5(container, publisher_key, mldsa65_public_key)
    assert accepted, f"the untouched container must be admitted, but it was refused: {reason}"
    return reason


def _assert_refuses(container, publisher_key, mldsa65_public_key, label):
    """Asserts that a corrupted container is refused, and returns the reason."""
    accepted, reason = _verify_v5(container, publisher_key, mldsa65_public_key)
    assert not accepted, f"{label} must be refused, but the container was admitted"
    return reason


def _rust_fn_body(source, name):
    """Extracts the brace-balanced body of a Rust function by name."""
    idx = source.find(f"fn {name}(")
    assert idx != -1, f"fn {name} not found"
    open_brace = source.find("{", idx)
    assert open_brace != -1, f"fn {name} has no body"
    depth = 0
    for i in range(open_brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace:i + 1]
    raise AssertionError(f"unbalanced braces in fn {name}")


def _build_container():
    """Builds a v5 container through the host tooling and returns its keys."""
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pq_key = mldsa.MLDSA65PrivateKey.generate()
    built = interos.build_rapp_v5_container(MANIFEST, ed_key, pq_key, PAYLOAD)
    return built, ed_key, pq_key


# ---------------------------------------------------------------------------
# The host agrees with the kernel
# ---------------------------------------------------------------------------
def test_the_host_offsets_are_the_kernel_offsets():
    """The host's v5 constants must be the kernel's, read out of the kernel source."""
    source = KERNEL_RAPP.read_text(encoding="utf-8")
    for name, expected, host_value in (
        ("RAPP_V5_HEADER_SIZE", 0xDC, interos.RAPP_V5_HEADER_SIZE),
        ("RAPP_V5_ENVELOPE_LEN_OFFSET", 0xB8, interos.RAPP_V5_ENVELOPE_LEN_OFFSET),
        ("RAPP_V5_PACKAGE_DIGEST_OFFSET", 0xBC, interos.RAPP_V5_PACKAGE_DIGEST_OFFSET),
        ("RAPP_V5_PACKAGE_DIGEST_LEN", 32, interos.RAPP_V5_PACKAGE_DIGEST_LEN),
        ("RAPP_FORMAT_VERSION_V5", 5, interos.RAPP_V5_FORMAT_VERSION),
    ):
        match = re.search(rf"pub const {name}:\s*\w+\s*=\s*(0x[0-9A-Fa-f]+|\d+);", source)
        assert match, f"{name} must exist in the kernel parser"
        value = int(match.group(1), 0)
        assert value == expected, f"the kernel's {name} must be {expected}, found {value}"
        assert host_value == value, f"the host's {name} must be the kernel's {value}, found {host_value}"


def test_the_kernel_builder_writes_the_header_fields_in_the_host_order():
    """The kernel's builder must write the header in the order the host writes it."""
    source = KERNEL_RAPP.read_text(encoding="utf-8")
    body = _rust_fn_body(source, "build_rapp_v5_prefix")
    fragments = [
        "b.extend_from_slice(RAPP_MAGIC)",
        "RAPP_FORMAT_VERSION_V5.to_le_bytes()",
        "arch as u16",
        "b.extend_from_slice(publisher_key)",
        "version.0.to_le_bytes()",
        "capabilities.len() as u16",
        "b.extend_from_slice(&digest)",
        "&[0u8;RAPP_SIGNATURE_SIZE]",
        "elf_payload.len() as u32",
        "&(section.len() as u32)",
        "&(envelope_len as u32)",
        "&[0u8;RAPP_V5_PACKAGE_DIGEST_LEN]",
        "for &cap in capabilities",
        "b.extend_from_slice(&section)",
        "b.extend_from_slice(elf_payload)",
    ]
    positions = []
    for fragment in fragments:
        index = body.find(fragment)
        assert index != -1, f"the kernel's v5 builder must write {fragment!r}"
        positions.append((fragment, index))
    for (left_fragment, left_index), (right_fragment, right_index) in zip(positions, positions[1:]):
        assert left_index < right_index, (
            f"the kernel writes {left_fragment!r} after {right_fragment!r}, "
            "so the host's field order is wrong"
        )

    # The digest the kernel skips is the digest field, and nothing else.
    digest_body = _rust_fn_body(source, "v5_package_digest")
    assert "data[..RAPP_V5_PACKAGE_DIGEST_OFFSET]" in digest_body
    assert "data[RAPP_V5_PACKAGE_DIGEST_OFFSET+RAPP_V5_PACKAGE_DIGEST_LEN..covered_end]" in digest_body


# ---------------------------------------------------------------------------
# The container has the layout the kernel reads
# ---------------------------------------------------------------------------
def test_the_v5_container_has_the_layout_the_kernel_reads():
    """Every header field must sit where the kernel reads it, and the trailer must be last."""
    built, _ed_key, _pq_key = _build_container()
    data = built["package"]
    container = _parse_v5_container(data)

    assert data[:4] == b"RAPP"
    assert container["version"] == 5
    assert container["capabilities"] == [1, 17], "the capability table follows the v5 header"
    assert container["publisher_key"] == built["publisher_key"]
    # The v5 header carries the inline signature field empty: the signatures
    # live in the envelope, and a second copy would be a second thing to keep
    # in step with the first.
    assert data[RAPP_SIGNATURE_OFFSET:RAPP_SIGNATURE_OFFSET + RAPP_SIGNATURE_SIZE] == b"\0" * RAPP_SIGNATURE_SIZE
    assert container["payload_digest"] == hashlib.sha256(PAYLOAD).digest()
    assert container["envelope_len"] == len(built["envelope"]), (
        "the header must declare the envelope's real length"
    )
    assert container["envelope_start"] == container["payload_end"], (
        "the envelope trailer starts where the payload ends"
    )
    assert container["envelope_end"] == len(data), "the container ends exactly at the envelope"
    assert len(data) == container["envelope_end"], "there are no bytes after the envelope"
    # The capability table starts at the v5 header, not at the v3/v4 header.
    assert int.from_bytes(data[RAPP_V5_HEADER_SIZE:RAPP_V5_HEADER_SIZE + 2], "little") == 1


def test_the_envelope_parses_with_the_documented_format():
    """The trailer must parse as the documented version-1 envelope."""
    built, _ed_key, _pq_key = _build_container()
    container = _parse_v5_container(built["package"])
    envelope_bytes = built["package"][container["envelope_start"]:container["envelope_end"]]

    assert envelope_bytes[:4] == ENVELOPE_MAGIC
    assert envelope_bytes[4] == ENVELOPE_VERSION
    assert envelope_bytes[5] == 2, "the envelope carries one Ed25519 and one ML-DSA-65 signature"
    assert int.from_bytes(envelope_bytes[6:8], "little") == 0, "the flags field is zero"

    envelope_digest, entries = _parse_envelope(envelope_bytes)
    assert envelope_digest == container["package_digest"], (
        "the envelope's payload digest is the v5 package digest"
    )
    assert [entry[0] for entry in entries] == [ENVELOPE_ALGORITHM_ED25519, ENVELOPE_ALGORITHM_MLDSA65]
    ed_entry, pq_entry = entries
    assert ed_entry[1] == hashlib.sha256(built["publisher_key"]).digest(), (
        "the Ed25519 key id is the SHA-256 of the publisher key"
    )
    assert pq_entry[1] == hashlib.sha256(built["mldsa65_public_key"]).digest(), (
        "the ML-DSA-65 key id is the SHA-256 of the public key"
    )
    assert len(ed_entry[2]) == 64
    assert len(pq_entry[2]) == 3309

    # The envelope's payload digest is the package digest computed with the
    # documented skip rule.
    assert envelope_digest == _package_digest(built["package"], container["envelope_start"])
    assert envelope_digest == built["package_digest"]


def test_both_signatures_verify_over_the_documented_message():
    """Both signatures must cover the one message the finished envelope describes."""
    built, _ed_key, _pq_key = _build_container()
    container = _parse_v5_container(built["package"])
    envelope_digest, entries = _parse_envelope(
        built["package"][container["envelope_start"]:container["envelope_end"]]
    )
    message = _signed_message(
        envelope_digest, [(algorithm, key_id, len(signature)) for algorithm, key_id, signature in entries]
    )

    # The signature bytes are not in the message; the entry headers are.
    assert len(message) == len(ENVELOPE_SIGNING_DOMAIN) + 1 + ENVELOPE_HEADER_LEN + 2 * (2 + ENVELOPE_KEY_ID_LEN + 2)
    for _algorithm, _key_id, signature in entries:
        assert signature not in message, "the signature bytes are not part of the signed message"

    ed_entry, pq_entry = entries
    ed25519.Ed25519PublicKey.from_public_bytes(built["publisher_key"]).verify(ed_entry[2], message)
    mldsa.MLDSA65PublicKey.from_public_bytes(built["mldsa65_public_key"]).verify(pq_entry[2], message)

    # A signature over another message does not verify.
    _assert_rejected(
        lambda: ed25519.Ed25519PublicKey.from_public_bytes(built["publisher_key"]).verify(
            ed_entry[2], message + b"x"
        ),
        "an Ed25519 signature over another message",
    )
    _assert_rejected(
        lambda: mldsa.MLDSA65PublicKey.from_public_bytes(built["mldsa65_public_key"]).verify(
            pq_entry[2], message + b"x"
        ),
        "an ML-DSA-65 signature over another message",
    )


# ---------------------------------------------------------------------------
# A corrupted container is refused
# ---------------------------------------------------------------------------
def test_a_flipped_capability_byte_changes_the_package_digest_and_is_refused():
    """A capability byte is inside the covered bytes, so flipping it breaks the digest."""
    built, _ed_key, _pq_key = _build_container()
    publisher_key = built["publisher_key"]
    pq_public_key = built["mldsa65_public_key"]
    container = _parse_v5_container(built["package"])

    _assert_admits(built["package"], publisher_key, pq_public_key)

    tampered = bytearray(built["package"])
    tampered[RAPP_V5_HEADER_SIZE] ^= 0x01
    tampered = bytes(tampered)

    # The explicit non-vacuous check: the mutated container does not match the
    # digest the header carries, and the recomputed digest is a different value.
    recomputed = _package_digest(tampered, container["envelope_start"])
    assert recomputed != container["package_digest"], (
        "a flipped capability byte must change the package digest"
    )
    assert recomputed != _package_digest(built["package"], container["envelope_start"])
    _assert_refuses(tampered, publisher_key, pq_public_key, "a container with a flipped capability byte")


def test_dropping_the_mldsa65_entry_is_refused():
    """An envelope without the post-quantum signature must not satisfy the policy."""
    built, ed_key, _pq_key = _build_container()
    publisher_key = built["publisher_key"]
    pq_public_key = built["mldsa65_public_key"]
    container = _parse_v5_container(built["package"])
    _assert_admits(built["package"], publisher_key, pq_public_key)

    envelope_digest, entries = _parse_envelope(
        built["package"][container["envelope_start"]:container["envelope_end"]]
    )
    ed_entry = entries[0]

    def rebuild(envelope_entries, resign=False):
        """Lays a new envelope back into a container and re-derives its digests.

        WHY THE DIGESTS ARE RE-DERIVED: the package digest covers the header,
        and the header carries the envelope's length, so a container with a
        different envelope has a different package digest. A tamper case that
        left the old digest in place would be refused by the digest check and
        would never reach the policy this case is about.
        """
        prefix = bytearray(built["package"][:container["envelope_start"]])
        out = bytearray()
        out += ENVELOPE_MAGIC
        out += bytes([ENVELOPE_VERSION, len(envelope_entries)])
        out += (0).to_bytes(2, "little")
        out += b"\0" * 32
        for algorithm, key_id, signature in envelope_entries:
            out += algorithm.to_bytes(2, "little")
            out += key_id
            out += len(signature).to_bytes(2, "little")
            out += signature
        prefix[RAPP_V5_ENVELOPE_LEN_OFFSET:RAPP_V5_ENVELOPE_LEN_OFFSET + 4] = len(out).to_bytes(4, "little")
        digest = _package_digest(bytes(prefix), len(prefix))
        prefix[RAPP_V5_PACKAGE_DIGEST_OFFSET:
               RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN] = digest
        out[8:ENVELOPE_HEADER_LEN] = digest
        if resign:
            message = _signed_message(
                digest, [(algorithm, key_id, len(signature)) for algorithm, key_id, signature in envelope_entries]
            )
            signature = ed_key.sign(message)
            signature_offset = ENVELOPE_HEADER_LEN + 2 + ENVELOPE_KEY_ID_LEN + 2
            out[signature_offset:signature_offset + len(signature)] = signature
        return bytes(prefix) + bytes(out)

    # (a) The entry is removed without re-signing: the algorithm list is inside
    # every signature, so the classical signature no longer covers the message.
    dropped = rebuild([ed_entry])
    reason = _assert_refuses(dropped, publisher_key, pq_public_key, "an envelope without the ML-DSA-65 entry")
    assert "signature" in reason or "missing" in reason, (
        f"the refusal must name the signature, not something else: {reason}"
    )

    # (b) The entry is removed and the classical signature is re-made over the
    # reduced envelope: the policy still refuses it, because the device's
    # policy asks for both algorithms and a weaker signature is never a
    # substitute for the one that is missing.
    resigned = rebuild([ed_entry], resign=True)
    reason = _assert_refuses(resigned, publisher_key, pq_public_key, "a re-signed envelope without the ML-DSA-65 entry")
    assert "missing" in reason, (
        f"a re-signed classical-only envelope must be refused for the missing algorithm: {reason}"
    )


def test_a_swapped_algorithm_identifier_is_refused():
    """The algorithm list is inside every signature, so a swap breaks the envelope."""
    built, _ed_key, _pq_key = _build_container()
    publisher_key = built["publisher_key"]
    pq_public_key = built["mldsa65_public_key"]
    container = _parse_v5_container(built["package"])
    _assert_admits(built["package"], publisher_key, pq_public_key)

    envelope_bytes = built["package"][container["envelope_start"]:container["envelope_end"]]
    _envelope_digest, entries = _parse_envelope(envelope_bytes)

    # The second entry's algorithm identifier sits at the start of that entry.
    entry_offset = ENVELOPE_HEADER_LEN + (2 + ENVELOPE_KEY_ID_LEN + 2 + len(entries[0][2]))
    assert int.from_bytes(envelope_bytes[entry_offset:entry_offset + 2], "little") == ENVELOPE_ALGORITHM_MLDSA65

    # (a) The post-quantum entry is renamed to an algorithm the package policy
    # does not permit.
    swapped = bytearray(envelope_bytes)
    swapped[entry_offset:entry_offset + 2] = ENVELOPE_ALGORITHM_MLDSA87.to_bytes(2, "little")
    swapped_container = bytearray(built["package"])
    swapped_container[container["envelope_start"]:container["envelope_end"]] = swapped
    reason = _assert_refuses(
        bytes(swapped_container), publisher_key, pq_public_key, "an envelope with a swapped algorithm identifier"
    )
    assert "not permit" in reason, f"the refusal must name the algorithm the policy does not permit: {reason}"

    # (b) The post-quantum entry is renamed to the classical one: the envelope
    # then names one algorithm twice, which is a refusal of its own.
    duplicated = bytearray(envelope_bytes)
    duplicated[entry_offset:entry_offset + 2] = ENVELOPE_ALGORITHM_ED25519.to_bytes(2, "little")
    duplicated_container = bytearray(built["package"])
    duplicated_container[container["envelope_start"]:container["envelope_end"]] = duplicated
    reason = _assert_refuses(
        bytes(duplicated_container), publisher_key, pq_public_key, "an envelope that names one algorithm twice"
    )
    assert "twice" in reason, f"the refusal must name the duplicated algorithm: {reason}"

    # (c) The swap also breaks the signatures themselves: the signed message
    # carries the entry headers, so the classical signature no longer covers
    # the envelope that is on the wire.
    swapped_entries = [
        (algorithm, key_id, signature)
        for algorithm, key_id, signature in entries
    ]
    swapped_entries[1] = (ENVELOPE_ALGORITHM_MLDSA87, swapped_entries[1][1], swapped_entries[1][2])
    swapped_message = _signed_message(
        _envelope_digest,
        [(algorithm, key_id, len(signature)) for algorithm, key_id, signature in swapped_entries],
    )
    _assert_rejected(
        lambda: ed25519.Ed25519PublicKey.from_public_bytes(publisher_key).verify(
            entries[0][2], swapped_message
        ),
        "the classical signature over a swapped algorithm list",
    )


# ---------------------------------------------------------------------------
# The formats do not accept each other
# ---------------------------------------------------------------------------
def _build_v3_container(publisher_key, payload):
    """A structurally valid v3 container: the v3 header plus a dependency table."""
    header = bytearray()
    header += b"RAPP" + (3).to_bytes(2, "little") + (0).to_bytes(2, "little")
    header += b"org.interos.legacy".ljust(32, b"\0")
    header += publisher_key
    header += (1).to_bytes(2, "little") + (0).to_bytes(2, "little") + (0).to_bytes(2, "little")
    header += (1).to_bytes(2, "little")
    header += hashlib.sha256(payload).digest()
    header += b"\0" * 64
    header += len(payload).to_bytes(4, "little")
    header += (2).to_bytes(4, "little")
    header += (1).to_bytes(2, "little")
    header += b"\0\0"
    return bytes(header) + payload


def _legacy_reader_accepts_version(data):
    """The kernel's legacy reader's version gate (kernel/src/package/rapp.rs).

    The legacy path admits versions 2, 3 and 4; v5 has its own reader.
    """
    version = int.from_bytes(data[4:6], "little")
    return version in (2, 3, 4)


def test_a_legacy_container_is_not_accepted_as_v5():
    """A v2/v3/v4 container must not be admitted by the v5 reader."""
    built, _ed_key, _pq_key = _build_container()
    publisher_key = built["publisher_key"]
    pq_public_key = built["mldsa65_public_key"]
    legacy = {
        "v2": interos._rapp_v2_encode(MANIFEST, publisher_key, b"\0" * 64, PAYLOAD),
        "v3": _build_v3_container(publisher_key, PAYLOAD),
        "v4": interos._rapp_v4_encode(MANIFEST, publisher_key, b"\0" * 64, PAYLOAD),
    }
    for version, container in legacy.items():
        assert int.from_bytes(container[4:6], "little") == int(version[1]), (
            f"the {version} fixture must carry its own version"
        )
        # The same gate admits the legacy containers, so its refusal of the
        # v5 container below is a refusal and not a gate that refuses
        # everything.
        assert _legacy_reader_accepts_version(container), (
            f"the {version} fixture must be inside the legacy reader's gate"
        )
        try:
            _parse_v5_container(container)
            raise AssertionError(f"the {version} container must not be accepted as v5")
        except ValueError as exc:
            assert "unsupported RAPP format version" in str(exc), (
                f"the {version} container must be refused for its version: {exc}"
            )
        accepted, reason = _verify_v5(container, publisher_key, pq_public_key)
        assert not accepted, f"the {version} container must not be admitted as v5: {reason}"


def test_a_v5_container_is_not_accepted_by_the_legacy_reader():
    """A v5 container must not be admitted by the v2/v3/v4 path."""
    built, _ed_key, _pq_key = _build_container()
    publisher_key = built["publisher_key"]
    pq_public_key = built["mldsa65_public_key"]
    data = built["package"]

    # The legacy reader's own gate, read out of the kernel source: the legacy
    # branch admits versions 2, 3 and 4 only, and v5 is dispatched to its own
    # reader before that branch is reached.
    source = KERNEL_RAPP.read_text(encoding="utf-8")
    assert re.search(
        r"if format_version==RAPP_FORMAT_VERSION_V5\{return parse_rapp_v5\(data\)\}",
        source,
    ), "the kernel must dispatch a v5 container to its own reader"
    assert re.search(
        r"format_version!=RAPP_FORMAT_VERSION\s*&&\s*"
        r"format_version!=RAPP_FORMAT_VERSION_V3\s*&&\s*"
        r"format_version!=RAPP_FORMAT_VERSION_V4",
        source,
    ), "the kernel's legacy reader must admit versions 2, 3 and 4 only"

    assert not _legacy_reader_accepts_version(data), (
        "the legacy reader must not admit a v5 container"
    )

    # The tool's own verifier refuses a container it cannot check fully, and it
    # refuses a v5 container with no post-quantum root.
    accepted, reason = _verify_v5(data, publisher_key, None)
    assert not accepted, "a v5 container without a post-quantum root must not be admitted"
    assert "ML-DSA-65" in reason, f"the refusal must name the post-quantum signature: {reason}"


# ---------------------------------------------------------------------------
# The command builds what the kernel reads
# ---------------------------------------------------------------------------
def test_the_package_v5_command_builds_the_container_and_the_trust_root(tmp_path):
    """The command must produce the container and the trust-root bytes a device needs."""
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(MANIFEST), encoding="utf-8")
    payload_path = tmp_path / "app.elf"
    payload_path.write_bytes(PAYLOAD)
    output = tmp_path / "app.rapp"
    trust_root = tmp_path / "app.mldsa65.pub"
    ed_key = tmp_path / "ed25519.key"
    pq_key = tmp_path / "mldsa65.key"

    result = subprocess.run(
        [
            sys.executable, str(ROOT / "tools" / "interos.py"), "package-v5",
            "--manifest", str(manifest_path),
            "--payload", str(payload_path),
            "--output", str(output),
            "--ed-key", str(ed_key),
            "--pq-key", str(pq_key),
            "--trust-root", str(trust_root),
        ],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert result.returncode == 0, f"package-v5 failed:\n{result.stdout}\n{result.stderr}"
    assert output.is_file(), "the command must write the container"
    assert trust_root.is_file(), "the command must write the trust-root bytes"

    root_bytes = trust_root.read_bytes()
    assert len(root_bytes) == 1952, "the ML-DSA-65 public key is 1952 bytes"

    from cryptography.hazmat.primitives import serialization
    ed_private = serialization.load_pem_private_key(ed_key.read_bytes(), password=None)
    pq_private = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_key.read_bytes())
    publisher_key = ed_private.public_key().public_bytes_raw()
    assert root_bytes == pq_private.public_key().public_bytes_raw(), (
        "the trust-root file must hold the public key of the signing key"
    )

    data = output.read_bytes()
    container = _parse_v5_container(data)
    assert container["publisher_key"] == publisher_key
    _assert_admits(data, publisher_key, root_bytes)

    # The command's own verifier accepts the container against the root it wrote.
    verify = subprocess.run(
        [
            sys.executable, str(ROOT / "tools" / "interos.py"), "verify", str(output),
            "--pq-root", str(trust_root),
        ],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert verify.returncode == 0, f"verify failed:\n{verify.stdout}\n{verify.stderr}"


def test_the_command_line_verifier_refuses_a_tampered_container(tmp_path):
    """The command an operator actually runs must refuse a tampered container.

    WHY THE COMMAND AND NOT ONLY THE CHECKER: the cases above exercise an
    independent re-implementation of the kernel's admission rules. The tool
    has its own verifier, and an operator meets that one. A tool that
    verified a package the kernel would refuse would be a tool that reports
    a package as safe when the device would not install it.
    """
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(MANIFEST), encoding="utf-8")
    payload_path = tmp_path / "app.elf"
    payload_path.write_bytes(PAYLOAD)
    output = tmp_path / "app.rapp"
    trust_root = tmp_path / "app.mldsa65.pub"
    ed_key = tmp_path / "ed25519.key"
    pq_key = tmp_path / "mldsa65.key"

    built = subprocess.run(
        [
            sys.executable, str(ROOT / "tools" / "interos.py"), "package-v5",
            "--manifest", str(manifest_path),
            "--payload", str(payload_path),
            "--output", str(output),
            "--ed-key", str(ed_key),
            "--pq-key", str(pq_key),
            "--trust-root", str(trust_root),
        ],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert built.returncode == 0, f"package-v5 failed:\n{built.stdout}\n{built.stderr}"

    def verify(path):
        return subprocess.run(
            [
                sys.executable, str(ROOT / "tools" / "interos.py"), "verify", str(path),
                "--pq-root", str(trust_root),
            ],
            capture_output=True, text=True, cwd=str(ROOT),
        )

    # The untouched container is accepted, so the refusals below mean
    # something: a verifier that refused everything would pass them too.
    accepted = verify(output)
    assert accepted.returncode == 0, (
        f"the untouched container must verify:\n{accepted.stdout}\n{accepted.stderr}"
    )

    untouched = output.read_bytes()
    cases = {
        # The envelope length decides where the container ends. A byte flipped
        # there must make the container end somewhere else.
        "envelope-length": RAPP_V5_ENVELOPE_LEN_OFFSET,
        # The publisher key is inside the covered region, so a byte flipped
        # there must change the covered-package digest.
        "publisher-key": 0x28,
        # The covered-package digest is skipped from its own coverage, so it
        # is compared rather than recomputed: a byte flipped there must be a
        # mismatch.
        "package-digest": RAPP_V5_PACKAGE_DIGEST_OFFSET,
    }
    for label, offset in cases.items():
        corrupted = bytearray(untouched)
        corrupted[offset] ^= 0x01
        path = tmp_path / f"tampered-{label}.rapp"
        path.write_bytes(bytes(corrupted))
        result = verify(path)
        assert result.returncode != 0, (
            f"the command accepted a container with a flipped byte at "
            f"0x{offset:X} ({label})"
        )
        assert "Rejected" in (result.stdout + result.stderr), (
            f"the refusal for {label} must say the container was rejected:\n"
            f"{result.stdout}\n{result.stderr}"
        )


def main() -> int:
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for test in tests:
        try:
            if test.__code__.co_argcount:
                # WHY A TEMPORARY DIRECTORY: the command case needs a
                # writable directory, and the runner has to work without
                # pytest's fixture machinery.
                with tempfile.TemporaryDirectory() as tmp:
                    test(Path(tmp))
            else:
                test()
        except AssertionError as error:
            failures += 1
            print(f"FAIL {test.__name__}: {error}")
        except Exception as error:  # noqa: BLE001 - the report must name it
            failures += 1
            print(f"ERROR {test.__name__}: {error}")
        else:
            print(f"ok   {test.__name__}")
    print(f"{len(tests) - failures} passed; {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
