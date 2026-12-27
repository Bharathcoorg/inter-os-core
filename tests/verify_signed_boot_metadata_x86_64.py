#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of signed boot-integrity metadata on x86_64 (F4-1).

WHAT THIS IS FOR: the boot path verifies a signed boot-integrity metadata
pair -- `/provision/boot.metadata` (the canonical record) +
`/provision/boot.metadata.env` (the hybrid Ed25519 + ML-DSA-65 signature
envelope over SHA-256 of the record) -- against the device's OWN update
trust roots under `ArtifactClass::BootImage`, then binds the record's
inventory digest to the inventory the VFS armed. This journey observes that
whole path on a real guest: provision the update roots over the debug
console, get the Verified image to reveal its own armed inventory digest
through its bind-refusal line, upload a pair signed for THAT digest, and
watch the Verified build accept the attestation; tamper one byte of the
record and watch the Verified build refuse to boot; then watch a development
build come up unverified with the same tampered pair on disk.

WHY the Verified image reveals the digest (and the journey boots it early):
the system inventory is seeded per boot, and `/system/etc/policy.json` --
one of its objects -- carries the resolved boot profile's text
(kernel/src/fs/vfs.rs: the policy literal branches on `boot_policy()`), so
a Verified build and a development build arm DIFFERENT inventory digests by
design. A pair signed for one profile cannot bind on the other. The digest
the journey needs is therefore the VERIFIED image's own armed digest, and
the only thing that reports it is the Verified boot's bind-refusal line
(which prints `signed=... armed=...` before the verified profile stops the
boot). The journey reads that line, re-signs over the reported digest, and
hands the corrected pair to the next Verified boot through a development
boot's upload verbs.

WHAT IS OBSERVED, on the device and not on a model of it:
  * boot 1 (development image, fresh disk) starts from the never-provisioned
    state: the absent-metadata line says both files are absent and the
    kernel's own self-provisioning stands; the update trust roots are
    provisioned over OTA_TRUST + PQ_TRUST_BEGIN/CHUNK/COMMIT; a
    placeholder-digest pair (nominating the development profile, so it can
    never upgrade the boot that reads it) is uploaded through BOOT_META_*;
  * boot 2 (Verified image) verifies the placeholder pair's SIGNATURES
    (the signed-metadata-verified line), REFUSES the signed development
    nomination (a verified build cannot be talked down -- the signed-token
    downgrade rule), reports the inventory-digest mismatch -- revealing the
    Verified image's own armed digest -- and halts;
  * boot 3 (development image, same disk) verifies the placeholder pair's
    signatures, reports the mismatch as a development-boot refusal
    (verified=false, boot continues), and uploads the corrected pair signed
    for the Verified image's armed digest plus an unsigned boot-policy
    request asking for the development profile;
  * boot 4 (Verified image) accepts the corrected pair: the signed
    nomination is authoritative for the profile (the unsigned request file
    present on disk is NOT consulted -- the precedence rule), the inventory
    digest matches the armed inventory, protected-object activation
    authenticates under 'verified', and PID 1 comes up; then one byte of the
    stored record is tampered with (the envelope is left as it was);
  * boot 5 (Verified image) REFUSES the tampered pair: the refusal line
    names the broken half and the reason (the envelope names a different
    payload -- the signature caught the tamper), the kernel panics and
    halts, and PID 1 never comes up;
  * boot 6 (development image) comes up unverified with the same tampered
    pair on disk: the refusal is reported, verified=false, PID 1 comes up.

WHAT IS NOT CLAIMED: no hardware secure boot, no measured boot -- every
line above is a software-trusted check anchored at the kernel image and the
owner-installed update roots. The cross-boot generation floor is NOT
anchored in this build (no collision-free journal kind exists; see the
kind map in the F4-1 report), so this journey makes NO replay-protection
claim: the tamper case is refused by the SIGNATURE, not by a generation
floor. Equal-generation acceptance across boots is pinned by the host
canary test `equal_and_older_generations_are_accepted_until_an_anchor_is_anchored`.

HOST-SIDE SIGNING: the pair is signed with the python `cryptography`
library (the library tools/interos.py uses) over the repository's own IOSQ
envelope format (tools/interos.py's envelope writer), and the kernel
verifies it with interos-pqc -- the same cross-implementation contract the
host unit test
`storage::verified::tests::a_hybrid_envelope_signed_by_the_host_tooling_verifies`
pins over fixed bytes. Nothing is faked: if the signatures did not verify,
boot 4 would refuse and this journey would fail.

IMAGES (both debug-control-plane builds; the boot policy differs):
  * Verified image: the canonical debug-cp image, built with the default
    (verified) boot policy:
        python tools/interos.py build acceptance_dev
    -> target/verify/e2e_acceptance/inter-os-bios-tls-dev.img
  * Development-policy image: the same build under
        INTEROS_BOOT_POLICY=unverified-development python tools/interos.py build acceptance_dev
    copied to target/signed_boot_meta_verify/inter-os-bios-devpolicy.img
    (the copy is taken BEFORE the canonical verified-policy image is
    rebuilt, so the canonical artifact always ends up verified-policy).

MECHANICS REFERENCE: `tests/verify_pq_floor_reboot_qemu.py` -- the same
console verbs for trust provisioning (OTA_TRUST, PQ_TRUST_BEGIN/CHUNK/COMMIT),
the same scratch-disk hygiene (the master data disk is never touched), and
the same guest-session helpers.
"""

from __future__ import annotations

import hashlib
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "signed_boot_meta_verify"
VERIFIED_IMAGE = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
DEVPOLICY_IMAGE = WORK / "inter-os-bios-devpolicy.img"
DATA_DISK_MB = 512

# Deterministic test publisher seeds. These are test keys and are never used
# for production signing (the same posture as verify_hybrid_ota_qemu.py).
ED_SEED = bytes([0x51]) * 32
PQ_SEED = bytes([0x52]) * 32
PQ_PUBLISHER = "f41-boot-meta-owner"

# The placeholder inventory digest boot 1 signs over: deliberately NOT any
# image's inventory, so the bind-refusal lines reveal the real armed digest.
PLACEHOLDER_INVENTORY = hashlib.sha256(b"F4-1 placeholder inventory for digest discovery").digest()

# WHY the placeholder nominates the DEVELOPMENT profile: a signed nomination
# is authoritative for the profile, and an owner-signed "verified" nomination
# UPGRADES a development build to the verified profile (select_boot_policy
# allows the stricter profile). The placeholder exists only so a boot can
# reveal its armed digest through the mismatch line -- a development boot
# must stay development, or the mismatch would correctly panic the upgraded
# Verified boot and the journey would never learn the digest. The corrected
# pair boot 3 uploads nominates "verified" (the final state boot 4 asserts).
PLACEHOLDER_TOKEN = "unverified-development"
FINAL_TOKEN = "verified"

LAUNCHER_TIMEOUT = 300.0
VERB_TIMEOUT = 60.0
HALT_SETTLE_SECONDS = 15.0

# The exact markers this journey asserts on (kernel/src/main.rs and
# kernel/src/storage/verified.rs console lines).
VERIFIED_MARKER = "[BOOT] Signed boot-integrity metadata VERIFIED"
ABSENT_MARKER = "No signed boot-integrity metadata"
NOMINATION_AUTHORITATIVE = "signed boot-metadata nomination 'verified'"
NOMINATION_FILE_NOT_CONSULTED = "the unsigned device request file is not consulted"
NOMINATION_REFUSED = "REFUSED the signed boot-metadata nomination for 'unverified-development'"
DEVICE_REQUEST_REFUSED = "REFUSED the device request for 'unverified-development'"
BIND_MATCH_MARKER = "Signed boot-integrity inventory digest matches"
BIND_MISMATCH_MARKER = "Signed boot-integrity inventory digest does NOT match"
BIND_REFUSED_VERIFIED_MARKER = (
    "[BOOT] REFUSED: the signed boot-integrity inventory digest does not match"
)
REFUSED_VERIFIED_MARKER = "[BOOT] REFUSED: the signed boot-integrity metadata"
REFUSED_DEV_MARKER = "Boot integrity metadata REFUSED under profile 'unverified-development'"
PANIC_BANNER = "INTEROS CORE KERNEL PANIC"
PANIC_HALTED = "PANIC POLICY: HALT"
PID1_MARKER = "[OK] PID1 userspace service manager spawned"
PROVENANCE_PREFIX = "[BUILD_PROVENANCE]"


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_images() -> None:
    """Both images must exist, and the journey records their digests."""
    require(
        VERIFIED_IMAGE.exists(),
        f"the canonical debug-cp (verified-policy) boot image is missing: {VERIFIED_IMAGE}\n"
        "       build it with: python tools/interos.py build acceptance_dev",
    )
    require(
        DEVPOLICY_IMAGE.exists(),
        f"the development-policy debug-cp boot image is missing: {DEVPOLICY_IMAGE}\n"
        "       build it with:\n"
        "         INTEROS_BOOT_POLICY=unverified-development python tools/interos.py build acceptance_dev\n"
        f"       and copy the result to {DEVPOLICY_IMAGE} (before rebuilding the canonical image).",
    )
    log(f"  Verified image:   {VERIFIED_IMAGE}")
    log(f"    sha256={sha256_file(VERIFIED_IMAGE)}")
    log(f"  Dev-policy image: {DEVPOLICY_IMAGE}")
    log(f"    sha256={sha256_file(DEVPOLICY_IMAGE)}")


# ---------------------------------------------------------------------------
# Host-side key material and signing (the real primitives, not a model).
# ---------------------------------------------------------------------------


def derive_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (ed_priv, ed_pub, pq_priv, pq_pub) from the deterministic seeds.

    The Ed25519 derivation is cross-checked against ota-qemu-tool's
    `pubkey` (ed25519-dalek) when the tool is built: two independent
    RFC 8032 implementations must agree on the seed-to-public-key mapping,
    or the journey's trust provisioning and the device's verification would
    be talking about different keys.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ED_SEED)
    ed_pub = ed_priv.public_key().public_bytes_raw()
    require(len(ed_pub) == 32, f"the Ed25519 public key must be 32 bytes, got {len(ed_pub)}")

    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(PQ_SEED)
    pq_pub = pq_priv.public_key().public_bytes_raw()
    require(
        len(pq_pub) == 1952,
        f"the ML-DSA-65 public key must be 1952 bytes, got {len(pq_pub)}",
    )

    if ota_qemu.TOOL.exists():
        tool_pub = bytes.fromhex(ota_qemu.publisher_key(ED_SEED.hex()))
        require(
            tool_pub == ed_pub,
            "the Ed25519 public key derived by the cryptography library disagrees with "
            f"ota-qemu-tool (ed25519-dalek): {tool_pub.hex()} != {ed_pub.hex()}",
        )
        log("  [OK] Ed25519 seed->pubkey agrees across the cryptography library and ota-qemu-tool")
    else:
        log("  [WARN] ota-qemu-tool is not built; the Ed25519 cross-check is skipped "
            "(cargo build -p ota-qemu-tool)")
    return ed_priv, ed_pub, pq_priv, pq_pub


def build_record(inventory_digest: bytes, token: str, generation: int) -> bytes:
    """The canonical boot-integrity record (kernel/src/storage/verified.rs format).

    layout: u16 format_version(=1) | u8 flags(=0) | u8 token_len |
            32-byte inventory digest | token bytes | u64 generation (LE)
    """
    token_bytes = token.encode("ascii")
    require(len(token_bytes) <= 32, "the policy token must fit one length byte")
    return (
        (1).to_bytes(2, "little")
        + bytes([0])
        + bytes([len(token_bytes)])
        + inventory_digest
        + token_bytes
        + generation.to_bytes(8, "little")
    )


def sign_record(
    record: bytes,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
) -> bytes:
    """Signs the record into an IOSQ hybrid envelope with both keys.

    Uses tools/interos.py's own envelope writer (the repository's host-side
    IOSQ implementation) so the journey signs exactly the format the kernel
    parses; both signatures cover the one message the finished envelope
    describes, over SHA-256 of the record.
    """
    import interos

    record_digest = hashlib.sha256(record).digest()
    ed_key_id = hashlib.sha256(ed_pub).digest()
    pq_key_id = hashlib.sha256(pq_pub).digest()
    headers = [
        (interos.ENVELOPE_ALGORITHM_ED25519, ed_key_id, interos.ED25519_SIGNATURE_LEN),
        (interos.ENVELOPE_ALGORITHM_MLDSA65, pq_key_id, interos.MLDSA65_SIGNATURE_LEN),
    ]
    message = interos._signature_envelope_signed_message(record_digest, headers)
    ed_sig = ed_priv.sign(message)
    pq_sig = pq_priv.sign(message)
    require(len(ed_sig) == interos.ED25519_SIGNATURE_LEN, "the Ed25519 signature is not 64 bytes")
    require(len(pq_sig) == interos.MLDSA65_SIGNATURE_LEN, "the ML-DSA-65 signature is not 3309 bytes")
    return interos._signature_envelope_bytes(record_digest, [
        (interos.ENVELOPE_ALGORITHM_ED25519, ed_key_id, ed_sig),
        (interos.ENVELOPE_ALGORITHM_MLDSA65, pq_key_id, pq_sig),
    ])


# ---------------------------------------------------------------------------
# Guest-side helpers.
# ---------------------------------------------------------------------------


def ensure_boot_done(session: ota_qemu.GuestSession, timeout: float = LAUNCHER_TIMEOUT) -> None:
    session.wait_for(ota_qemu.LAUNCHER_MARKER, timeout)


def collect(lines: list[str], pattern: str) -> list[str]:
    return [line.strip() for line in lines if re.search(pattern, line)]


def provenance_of(session: ota_qemu.GuestSession) -> dict[str, str]:
    """Parses the boot's own BUILD_PROVENANCE line."""
    line = session.wait_for(PROVENANCE_PREFIX, LAUNCHER_TIMEOUT)
    values = dict(re.findall(r"(\w+)=(\S+)", line))
    require(
        values.get("debug_control_plane") == "true",
        f"the boot image is NOT a debug-control-plane build: {line}",
    )
    return values


def upload_boot_meta(session: ota_qemu.GuestSession, slot: str, data: bytes) -> str:
    """Uploads one boot-integrity provisioning file through the BOOT_META verbs.

    Returns the device's WRITTEN reply, whose sha256 the caller compares
    against the bytes it signed -- the write is proven faithful end to end.
    """
    answer = session.ask(
        f"BOOT_META_BEGIN {slot} {len(data)}", "[BOOT_META] READY", timeout=VERB_TIMEOUT
    )
    require(f"slot={slot}" in answer, f"the upload slot was refused: {answer}")
    # The console line buffer is 512 bytes and the chunk verb accepts 48 hex
    # characters, so a file arrives in 24-byte chunks (the PQ_TRUST pattern).
    for offset in range(0, len(data), 24):
        chunk = data[offset:offset + 24].hex()
        session.ask(f"BOOT_META_CHUNK {offset} {chunk}", "[BOOT_META] CHUNK", timeout=VERB_TIMEOUT)
    answer = session.ask("BOOT_META_COMMIT", "[BOOT_META]", timeout=VERB_TIMEOUT)
    require("WRITTEN" in answer, f"the commit was refused: {answer}")
    written_sha = re.search(r"sha256=([0-9a-f]{64})", answer)
    require(written_sha is not None, f"the WRITTEN reply carries no digest: {answer}")
    require(
        written_sha.group(1) == hashlib.sha256(data).hexdigest(),
        f"the device wrote bytes whose digest is not the one uploaded: {answer}",
    )
    log(f"  [OK] {answer}")
    return answer


def provision_update_roots(session: ota_qemu.GuestSession, ed_pub: bytes, pq_pub: bytes) -> None:
    """Provisions the classical update publisher key and the update-domain
    post-quantum root, exactly the way verify_pq_floor_reboot_qemu.py does."""
    key_hex = ed_pub.hex()
    answer = session.ask(f"OTA_TRUST {key_hex}", "[OTA_HOST] TRUST", timeout=VERB_TIMEOUT)
    require("TRUSTED" in answer, f"the classical update trust root was refused: {answer}")
    log(f"  [OK] {answer}")

    answer = session.ask(
        f"PQ_TRUST_BEGIN UPDATE MLDSA65 {PQ_PUBLISHER}", "[PQ_HOST]", timeout=VERB_TIMEOUT
    )
    require("READY" in answer, f"the post-quantum transfer was refused: {answer}")
    log(f"  [OK] {answer}")
    for offset in range(0, len(pq_pub), 24):
        chunk = pq_pub[offset:offset + 24].hex()
        session.ask(f"PQ_TRUST_CHUNK {offset} {chunk}", "[PQ_HOST] CHUNK", timeout=VERB_TIMEOUT)
    answer = session.ask("PQ_TRUST_COMMIT", "[PQ_HOST]", timeout=VERB_TIMEOUT)
    require("TRUSTED" in answer, f"the post-quantum root was refused: {answer}")
    log(f"  [OK] {answer}")
    floor = session.wait_for("[PQ_HOST] POLICY_FLOOR", timeout=VERB_TIMEOUT)
    require("admission=hybrid" in floor, f"provisioning did not ratchet the floor: {floor}")
    log(f"  [OK] {floor}")


def wait_no_line(session: ota_qemu.GuestSession, marker: str, settle: float) -> None:
    """Waits `settle` seconds, then fails if `marker` appears anywhere."""
    time.sleep(settle)
    hits = [line for line in session.lines if marker in line]
    require(not hits, f"{marker!r} appeared although the boot must have stopped: {hits[:2]}")


def wait_for_halt(session: ota_qemu.GuestSession, after_line: str) -> None:
    """Waits for the refusal to be followed by the panic banner and the halt."""
    session.wait_for(PANIC_BANNER, 60.0)
    halted = session.wait_for(PANIC_HALTED, 30.0)
    log(f"  [OBS] {halted}")
    del after_line  # the caller has already asserted the refusal line itself


# ---------------------------------------------------------------------------
# The journey.
# ---------------------------------------------------------------------------


def boot1_dev_provision_placeholder(
    session: ota_qemu.GuestSession,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
) -> None:
    log("\n--- [BOOT 1] Dev image, fresh disk: absent metadata, provision roots, upload placeholder pair ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "unverified-development",
        f"boot 1 is not the development-policy image: {values}",
    )
    absent = collect(session.lines, re.escape(ABSENT_MARKER))
    require(absent, f"boot 1 did not report the absent-metadata state: {absent}")
    require(
        any("both files are absent" in line for line in absent),
        f"boot 1's absent line does not say both files are absent: {absent}",
    )
    log(f"  [OBS] {absent[0]}")

    provision_update_roots(session, ed_pub, pq_pub)

    record = build_record(PLACEHOLDER_INVENTORY, PLACEHOLDER_TOKEN, 1)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    upload_boot_meta(session, "record", record)
    upload_boot_meta(session, "envelope", envelope)


def boot2_verified_learn_armed_digest(session: ota_qemu.GuestSession) -> bytes:
    log("\n--- [BOOT 2] Verified image: signatures verify, signed dev nomination refused, bind mismatch reveals the armed digest, halt ---")
    refusal = session.wait_for(BIND_REFUSED_VERIFIED_MARKER, LAUNCHER_TIMEOUT)
    match = re.search(r"signed=([0-9a-f]{64}) armed=([0-9a-f]{64})", refusal)
    require(match is not None, f"boot 2's bind refusal carries no digests: {refusal}")
    require(
        match.group(1) == PLACEHOLDER_INVENTORY.hex(),
        f"boot 2's signed digest is not the placeholder: {refusal}",
    )
    armed = bytes.fromhex(match.group(2))
    require(armed != PLACEHOLDER_INVENTORY, "the armed digest equals the placeholder; the probe is meaningless")
    log(f"  [OBS] {refusal}")
    log(f"  [OK] the Verified image's own armed inventory digest: {armed.hex()}")

    # The signed development nomination must have been refused: a verified
    # build cannot be talked out of the verified profile by a signed token.
    nomination_refused = collect(session.lines, re.escape(NOMINATION_REFUSED))
    require(
        nomination_refused,
        f"boot 2 did not report the signed development nomination as refused: {nomination_refused}",
    )
    log(f"  [OBS] {nomination_refused[0]}")

    # The placeholder pair's signatures DID verify (the trust roots were
    # provisioned in boot 1 and are journaled): the refusal is about the
    # inventory binding, not the signatures.
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 2 did not verify the placeholder pair's signatures: {verified}")
    log(f"  [OBS] {verified[0]}")

    wait_for_halt(session, refusal)
    return armed


def boot3_dev_upload_final(
    session: ota_qemu.GuestSession,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
    armed: bytes,
) -> None:
    log("\n--- [BOOT 3] Dev image, same disk: mismatch reported as dev refusal; upload the pair signed for the Verified digest ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "unverified-development",
        f"boot 3 is not the development-policy image: {values}",
    )
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 3 did not verify the placeholder pair's signatures: {verified}")
    log(f"  [OBS] {verified[0]}")

    mismatch = collect(session.lines, re.escape(BIND_MISMATCH_MARKER))
    require(mismatch, f"boot 3 did not report the inventory-digest mismatch: {mismatch}")
    require(
        any("This boot is NOT verified" in line for line in mismatch),
        f"boot 3's mismatch line does not report the boot as not verified: {mismatch}",
    )
    log(f"  [OBS] {mismatch[0]}")

    # The device's own armed digest (revealed by boot 2) is what the owner
    # signs for this build: upload the corrected pair (nominating the
    # verified profile) plus the unsigned downgrade request the Verified
    # boot must outrank.
    record = build_record(armed, FINAL_TOKEN, 2)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    upload_boot_meta(session, "record", record)
    upload_boot_meta(session, "envelope", envelope)
    upload_boot_meta(session, "policy", b"unverified-development")


def boot4_verified_accept(
    session: ota_qemu.GuestSession,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
    armed: bytes,
) -> None:
    log("\n--- [BOOT 4] Verified image: the signed nomination is authoritative, the inventory binds, activation succeeds; then tamper one byte ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "verified",
        f"boot 4 is not the verified-policy image: {values}",
    )
    nomination = collect(session.lines, re.escape(NOMINATION_AUTHORITATIVE))
    require(nomination, f"boot 4 did not report the signed nomination as authoritative: {nomination}")
    require(
        any(NOMINATION_FILE_NOT_CONSULTED in line for line in nomination),
        f"boot 4's profile line does not say the unsigned request was not consulted: {nomination}",
    )
    log(f"  [OBS] {nomination[0]}")

    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 4 did not verify the signed metadata: {verified}")
    require(
        any("generation=2" in line for line in verified),
        f"boot 4 did not report generation 2: {verified}",
    )
    require(
        any("protection=hybrid classical and post-quantum" in line for line in verified),
        f"boot 4 did not report hybrid protection: {verified}",
    )
    log(f"  [OBS] {verified[0]}")

    bind = collect(session.lines, re.escape(BIND_MATCH_MARKER))
    require(bind, f"boot 4 did not bind the signed inventory digest: {bind}")
    log(f"  [OBS] {bind[0]}")

    activation = collect(session.lines, r"Protected object activation: \d+ system object\(s\) authenticated under profile 'verified'")
    require(activation, f"boot 4 did not activate the protected objects under 'verified': {activation}")
    log(f"  [OBS] {activation[0]}")

    stale = collect(session.lines, re.escape(BIND_MISMATCH_MARKER))
    require(not stale, f"boot 4 still reports a digest mismatch: {stale}")

    # Tamper one byte of the stored record: flip the low byte of the
    # generation field. The record still parses, so the refusal must come
    # from the SIGNATURE (the envelope names a different payload), not from
    # a generation floor -- this build has none. The envelope is left as it
    # was: the tamper is a one-byte change to the metadata on disk.
    record = build_record(armed, FINAL_TOKEN, 2)
    token_len = record[3]
    generation_offset = 36 + token_len
    tampered = bytearray(record)
    tampered[generation_offset] ^= 0x01
    tampered = bytes(tampered)
    require(tampered != record, "the tamper did not change the record")
    upload_boot_meta(session, "record", tampered)
    # The envelope on disk is the one signed over the UNtampered record
    # (uploaded in boot 3); only the record byte changed.


def boot5_verified_refuses(session: ota_qemu.GuestSession) -> None:
    log("\n--- [BOOT 5] Verified image, tampered pair: refusal, halt, no PID 1 ---")
    refusal = session.wait_for(REFUSED_VERIFIED_MARKER, LAUNCHER_TIMEOUT)
    require(
        "present but invalid" in refusal,
        f"boot 5's refusal does not say the metadata is present but invalid: {refusal}",
    )
    require(
        "the envelope names a different payload" in refusal,
        f"boot 5's refusal does not name the broken binding: {refusal}",
    )
    log(f"  [OBS] {refusal}")

    # The unsigned device request file (present since boot 3) was consulted
    # and refused: with no valid signed nomination, the build-default
    # downgrade rule is what keeps this boot verified.
    device_request_refused = collect(session.lines, re.escape(DEVICE_REQUEST_REFUSED))
    require(
        device_request_refused,
        f"boot 5 did not report the unsigned device request as refused: {device_request_refused}",
    )
    log(f"  [OBS] {device_request_refused[0]}")

    wait_for_halt(session, refusal)

    # The boot stopped before userspace: PID 1 and the protected-object
    # activation must never appear, however long the (halted) guest is left.
    wait_no_line(session, PID1_MARKER, HALT_SETTLE_SECONDS)
    wait_no_line(session, "Protected object activation", 0.0)


def boot6_development_boots_unverified(session: ota_qemu.GuestSession) -> None:
    log("\n--- [BOOT 6] Dev image, same tampered pair: comes up unverified and says so ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "unverified-development",
        f"boot 6 is not the development-policy image: {values}",
    )
    refusal = collect(session.lines, re.escape(REFUSED_DEV_MARKER))
    require(refusal, f"boot 6 did not report the refused metadata: {refusal}")
    require(
        any("NOT verified" in line for line in refusal),
        f"boot 6's refusal does not report the boot as not verified: {refusal}",
    )
    log(f"  [OBS] {refusal[0]}")

    activation = collect(session.lines, r"Protected object activation: \d+ system object\(s\) authenticated under profile 'unverified-development'")
    require(activation, f"boot 6 did not activate the protected objects under 'unverified-development': {activation}")
    log(f"  [OBS] {activation[0]}")
    require(
        any("NOT reported as verified" in line for line in activation),
        f"boot 6's activation does not report the boot as not verified: {activation}",
    )


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU Signed Boot-Integrity Metadata Journey (F4-1)")
    log("=" * 72)

    try:
        check_images()
    except AssertionError as exc:
        log(f"[FAIL] {exc}")
        return 1
    try:
        qemu_bin = ota_qemu.find_qemu()
    except ota_qemu.OtaError as exc:
        log(f"[BLOCKED] {exc}")
        return 2
    log(f"QEMU: {qemu_bin}")

    log("Deriving host-side test keys ...")
    ed_priv, ed_pub, pq_priv, pq_pub = derive_keys()
    log(f"  [OK] Ed25519 publisher key: {ed_pub.hex()}")
    log(f"  [OK] ML-DSA-65 root (1952 bytes), key_id={hashlib.sha256(pq_pub).hexdigest()}")

    WORK.mkdir(parents=True, exist_ok=True)
    scratch_data = WORK / "data_scratch.img"
    if scratch_data.exists():
        scratch_data.unlink()
    # A fresh zero-filled disk: the journey starts from a device that was
    # never provisioned, and the master data disk is never touched.
    ota_qemu.create_raw_disk(scratch_data, size_mb=DATA_DISK_MB)

    try:
        session = ota_qemu.GuestSession(DEVPOLICY_IMAGE, data_disk=scratch_data)
        try:
            boot1_dev_provision_placeholder(session, ed_priv, ed_pub, pq_priv, pq_pub)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        armed = None
        try:
            armed = boot2_verified_learn_armed_digest(session)
        finally:
            session.close()
        require(armed is not None, "boot 2 never reported the armed digest")

        session = ota_qemu.GuestSession(DEVPOLICY_IMAGE, data_disk=scratch_data)
        try:
            boot3_dev_upload_final(session, ed_priv, ed_pub, pq_priv, pq_pub, armed)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        try:
            boot4_verified_accept(session, ed_priv, ed_pub, pq_priv, pq_pub, armed)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        try:
            boot5_verified_refuses(session)
        finally:
            session.close()

        session = ota_qemu.GuestSession(DEVPOLICY_IMAGE, data_disk=scratch_data)
        try:
            boot6_development_boots_unverified(session)
        finally:
            session.close()
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        return 1
    finally:
        # Hermetic exit: the scratch disk carries this journey's trust roots
        # and metadata, and nothing else may inherit them.
        try:
            scratch_data.unlink()
            log(f"[CLEANUP] deleted scratch disk {scratch_data.name}")
        except OSError:
            pass

    log("\n" + "=" * 72)
    log("  Signed Boot-Integrity Metadata Journey (F4-1): PASS")
    log("  Observed: absent->provision->verified->bind-refusal(armed digest)->")
    log("            corrected pair->authoritative nomination->bind->activation->")
    log("            tamper-refusal->halt, and the development boot coming up")
    log("            unverified on the same tampered disk.")
    log("  NOT claimed: hardware secure boot, measured boot, cross-boot generation")
    log("  replay protection (the floor is not anchored; the tamper refusal is the signature).")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ota_qemu.OtaError as exc:
        log(f"[FAIL] {exc}")
        sys.exit(1)