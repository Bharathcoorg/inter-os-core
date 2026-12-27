#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of the anchored cross-boot generation floor (F4-1b).

WHAT THIS IS FOR: F4-1 shipped verified signed boot-integrity metadata whose
generation was parsed and reported but NOT enforced -- every boot line honestly
stated replay was NOT refused, because no collision-free journal anchor existed.
F4-1b anchors that floor: the highest generation ever accepted is ratcheted into
journal kind 12 (the IOBG record, a keyed-MAC journal entry) after a signed
record verifies AND its inventory digest binds, and a boot that presents a
record BELOW that floor is refused as a replay. This journey proves both
directions on a real guest:

  * equal generation is ACCEPTED across a reboot (the second boot of identical
    legitimate metadata must not be refused -- the floor only advances when the
    owner re-signs);
  * an OLDER generation, signed by the SAME host tooling over the SAME inventory
    digest, is REFUSED by a Verified boot (halt, no PID 1) and merely reported
    by a development boot (which comes up unverified).

WHAT IS OBSERVED, on the device and not on a model of it:
  * boot 1 (development image, fresh disk) starts never-provisioned: the
    absent-metadata line stands, the update trust roots are provisioned over
    OTA_TRUST + PQ_TRUST_BEGIN/CHUNK/COMMIT, and a placeholder-digest pair
    (nominating the development profile, so it can never upgrade the boot that
    reads it) is uploaded through BOOT_META_*;
  * boot 2 (Verified image) verifies the placeholder's SIGNATURES, accepts the
    generation against the not-yet-anchored floor, REFUSES the signed
    development nomination (a verified build cannot be talked down), reports the
    inventory-digest mismatch -- revealing the Verified image's own armed digest
    -- and halts. The bind failure means the floor is NOT ratcheted here;
  * boot 3 (development image, same disk) verifies the placeholder, reports the
    mismatch as a development-boot refusal, and uploads the corrected pair
    signed for the Verified image's armed digest at GENERATION 2;
  * boot 4 (Verified image) accepts generation 2 against the floor (no floor
    anchored yet, so it is accepted and becomes the floor), the inventory binds,
    activation authenticates under 'verified', the floor RATCHETS to 2 and is
    committed to journal kind 12, and PID 1 comes up;
  * boot 5 (Verified image, same disk) presents the SAME generation-2 pair: the
    floor check accepts the EQUAL generation, the bind succeeds, the ratchet
    finds nothing to advance and writes NOTHING, and PID 1 comes up. This is the
    equal-accept direction;
  * boot 5 then uploads a GENERATION-1 pair signed by the same host tooling over
    the same armed digest (nominating the development profile, so the following
    development boot stays development);
  * boot 6 (Verified image) presents generation 1: the signatures verify, but
    generation 1 is BELOW the anchored floor 2, so the Verified boot REFUSES it
    as a generation rollback, panics and halts, and PID 1 never comes up. This
    is the older-refuse direction;
  * boot 7 (development image, same disk) presents the same generation-1 pair:
    the refusal is reported as a development-boot refusal (verified=false), the
    boot continues unverified, and PID 1 comes up.

WHY there is no old-geometry migration boot: F4-1b does NOT change the journal
geometry. The floor is anchored on journal kind 12, whose slot pair (slots
22-23) has existed since the kind-9 disaster fix and is pinned by
tests/test_storage_contract.py; EXTENSION_SLOT_COUNT and TOTAL_SLOT_COUNT are
unchanged, so every existing record -- including every sealed vault envelope,
whose base is derived from TOTAL_SLOT_COUNT -- keeps its address. There is no
migration to prove because nothing moved.

WHAT IS NOT CLAIMED: no hardware secure boot, no measured boot. The floor is a
keyed-MAC journal record -- a SOFTWARE-trusted anchor. This journey proves
replay refusal against rollback and tampering of the metadata pair and against
re-presentation of an older signed record; it does NOT claim protection against
an attacker who can rewrite the entire disk (which includes the journal itself).
Every console line below says so on the device.

HOST-SIDE SIGNING: identical to the F4-1 journey -- the python `cryptography`
library over the repository's own IOSQ envelope format (tools/interos.py's
envelope writer), verified by the kernel with interos-pqc. Nothing is faked: if
the signatures did not verify, the boots would refuse and this journey would
fail.

IMAGES (both debug-control-plane builds; the boot policy differs):
  * Verified image: the canonical debug-cp image, default (verified) policy:
        python tools/interos.py build acceptance_dev
    -> target/verify/e2e_acceptance/inter-os-bios-tls-dev.img
  * Development-policy image: the same build under
        INTEROS_BOOT_POLICY=unverified-development python tools/interos.py build acceptance_dev
    copied to target/boot_meta_generation_verify/inter-os-bios-devpolicy.img
    (the copy is taken BEFORE the canonical verified-policy image is rebuilt).

MECHANICS REFERENCE: tests/verify_signed_boot_metadata_x86_64.py (F4-1) -- the
same console verbs, scratch-disk hygiene and guest-session helpers.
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

WORK = ROOT / "target" / "boot_meta_generation_verify"
VERIFIED_IMAGE = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
DEVPOLICY_IMAGE = WORK / "inter-os-bios-devpolicy.img"
DATA_DISK_MB = 512

# Deterministic test publisher seeds, distinct from the F4-1 journey's so the
# two journeys never share key material. Test keys only; never production.
ED_SEED = bytes([0x61]) * 32
PQ_SEED = bytes([0x62]) * 32
PQ_PUBLISHER = "f41b-boot-generation-owner"

# The placeholder inventory digest boot 1 signs over: deliberately NOT any
# image's inventory, so the bind-refusal lines reveal the real armed digest.
PLACEHOLDER_INVENTORY = hashlib.sha256(b"F4-1b placeholder inventory for digest discovery").digest()

# WHY the placeholder nominates the DEVELOPMENT profile: a signed nomination is
# authoritative for the profile, and an owner-signed "verified" nomination
# UPGRADES a development build. The placeholder exists only so a boot can reveal
# its armed digest through the mismatch line. The corrected pair boot 3 uploads
# (generation 2) nominates "verified"; the generation-1 replay pair boot 5
# uploads nominates "unverified-development" so the development boot stays
# development and comes up unverified instead of being upgraded and panicking.
PLACEHOLDER_TOKEN = "unverified-development"
FINAL_TOKEN = "verified"
REPLAY_TOKEN = "unverified-development"

GENERATION_FLOOR = 2
REPLAY_GENERATION = 1

LAUNCHER_TIMEOUT = 300.0
VERB_TIMEOUT = 60.0
HALT_SETTLE_SECONDS = 15.0

# The exact markers this journey asserts on (kernel/src/main.rs console lines).
VERIFIED_MARKER = "[BOOT] Signed boot-integrity metadata VERIFIED"
ABSENT_MARKER = "No signed boot-integrity metadata"
NOMINATION_REFUSED = "REFUSED the signed boot-metadata nomination for 'unverified-development'"
BIND_MISMATCH_MARKER = "Signed boot-integrity inventory digest does NOT match"
BIND_REFUSED_VERIFIED_MARKER = (
    "[BOOT] REFUSED: the signed boot-integrity inventory digest does not match"
)
BIND_MATCH_MARKER = "Signed boot-integrity inventory digest matches"

# The anchored-floor markers (F4-1b).
FLOOR_INITIAL_MARKER = "[BOOT] Boot-integrity generation floor: no floor was anchored yet"
FLOOR_ACCEPTED_MARKER = "[BOOT] Boot-integrity generation floor: generation"
FLOOR_RATCHETED_MARKER = "[BOOT] Boot-integrity generation floor: ratcheted"
FLOOR_UNCHANGED_MARKER = "nothing advanced and nothing was written"
FLOOR_REFUSED_VERIFIED_MARKER = (
    "[BOOT] REFUSED: the signed boot-integrity metadata generation"
)
FLOOR_REFUSED_DEV_MARKER = (
    "[BOOT] Boot integrity metadata REFUSED under profile 'unverified-development': generation"
)
FLOOR_SOFTWARE_TRUSTED = "software-trusted"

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
# Identical to the F4-1 journey's signing path.
# ---------------------------------------------------------------------------


def derive_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (ed_priv, ed_pub, pq_priv, pq_pub) from the deterministic seeds."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ED_SEED)
    ed_pub = ed_priv.public_key().public_bytes_raw()
    require(len(ed_pub) == 32, f"the Ed25519 public key must be 32 bytes, got {len(ed_pub)}")

    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(PQ_SEED)
    pq_pub = pq_priv.public_key().public_bytes_raw()
    require(len(pq_pub) == 1952, f"the ML-DSA-65 public key must be 1952 bytes, got {len(pq_pub)}")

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
    """The canonical boot-integrity record (kernel-core BootMetadata format).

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


def upload_pair(
    session: ota_qemu.GuestSession,
    record: bytes,
    envelope: bytes,
) -> None:
    upload_boot_meta(session, "record", record)
    upload_boot_meta(session, "envelope", envelope)


def provision_update_roots(session: ota_qemu.GuestSession, ed_pub: bytes, pq_pub: bytes) -> None:
    """Provisions the classical update publisher key and the update-domain
    post-quantum root, exactly the way the F4-1 journey does."""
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


def wait_for_halt(session: ota_qemu.GuestSession) -> None:
    """Waits for the refusal to be followed by the panic banner and the halt."""
    session.wait_for(PANIC_BANNER, 60.0)
    halted = session.wait_for(PANIC_HALTED, 30.0)
    log(f"  [OBS] {halted}")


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

    record = build_record(PLACEHOLDER_INVENTORY, PLACEHOLDER_TOKEN, REPLAY_GENERATION)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    upload_pair(session, record, envelope)


def boot2_verified_learn_armed_digest(session: ota_qemu.GuestSession) -> bytes:
    log("\n--- [BOOT 2] Verified image: signatures verify, floor accepts (no floor yet), dev nomination refused, bind mismatch reveals the armed digest, halt ---")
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

    # The signed development nomination must have been refused.
    nomination_refused = collect(session.lines, re.escape(NOMINATION_REFUSED))
    require(nomination_refused, f"boot 2 did not report the signed development nomination as refused: {nomination_refused}")
    log(f"  [OBS] {nomination_refused[0]}")

    # The placeholder's signatures DID verify and the floor accepted the
    # generation (no floor anchored yet), so the halt is the BIND mismatch, not
    # the floor. The floor is NOT ratcheted here (the bind never succeeded).
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 2 did not verify the placeholder pair's signatures: {verified}")
    log(f"  [OBS] {verified[0]}")
    floor_initial = collect(session.lines, re.escape(FLOOR_INITIAL_MARKER))
    require(floor_initial, f"boot 2 did not report the floor as not-yet-anchored: {floor_initial}")
    log(f"  [OBS] {floor_initial[0]}")

    wait_for_halt(session)
    return armed


def boot3_dev_upload_generation2(
    session: ota_qemu.GuestSession,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
    armed: bytes,
) -> None:
    log("\n--- [BOOT 3] Dev image, same disk: mismatch reported as dev refusal; upload the generation-2 pair signed for the Verified digest ---")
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

    # The generation-2 pair nominates the verified profile and attests the
    # Verified image's armed digest: the pair boot 4 must accept and ratchet.
    record = build_record(armed, FINAL_TOKEN, GENERATION_FLOOR)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    upload_pair(session, record, envelope)


def boot4_verified_ratchets(
    session: ota_qemu.GuestSession,
    armed: bytes,
) -> None:
    log("\n--- [BOOT 4] Verified image: generation 2 accepted against the not-yet-anchored floor, binds, RATCHETS the floor to 2, PID 1 ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "verified",
        f"boot 4 is not the verified-policy image: {values}",
    )
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 4 did not verify the signed metadata: {verified}")
    require(
        any(f"generation={GENERATION_FLOOR}" in line for line in verified),
        f"boot 4 did not report generation {GENERATION_FLOOR}: {verified}",
    )
    require(
        any("anchored in the persistent journal (kind 12, software-trusted)" in line for line in verified),
        f"boot 4's VERIFIED line does not report the anchored floor: {verified}",
    )
    log(f"  [OBS] {verified[0]}")

    floor_initial = collect(session.lines, re.escape(FLOOR_INITIAL_MARKER))
    require(floor_initial, f"boot 4 did not report the floor as not-yet-anchored: {floor_initial}")
    require(
        any(f"generation {GENERATION_FLOOR} is accepted against an empty floor" in line for line in floor_initial),
        f"boot 4's floor line does not accept generation {GENERATION_FLOOR}: {floor_initial}",
    )
    log(f"  [OBS] {floor_initial[0]}")

    bind = collect(session.lines, re.escape(BIND_MATCH_MARKER))
    require(bind, f"boot 4 did not bind the signed inventory digest: {bind}")
    log(f"  [OBS] {bind[0]}")

    ratcheted = collect(session.lines, re.escape(FLOOR_RATCHETED_MARKER))
    require(ratcheted, f"boot 4 did not ratchet the floor: {ratcheted}")
    require(
        any(f"-> {GENERATION_FLOOR} and committed to journal kind 12" in line for line in ratcheted),
        f"boot 4's ratchet line does not commit generation {GENERATION_FLOOR} to kind 12: {ratcheted}",
    )
    require(
        all(FLOOR_SOFTWARE_TRUSTED in line for line in ratcheted),
        f"boot 4's ratchet line does not label the floor software-trusted: {ratcheted}",
    )
    log(f"  [OBS] {ratcheted[0]}")

    activation = collect(session.lines, r"Protected object activation: \d+ system object\(s\) authenticated under profile 'verified'")
    require(activation, f"boot 4 did not activate the protected objects under 'verified': {activation}")
    log(f"  [OBS] {activation[0]}")

    pid1 = collect(session.lines, re.escape(PID1_MARKER))
    require(pid1, f"boot 4 did not reach PID 1: {pid1}")


def boot5_verified_equal_accept_then_upload_replay(
    session: ota_qemu.GuestSession,
    ed_priv,
    ed_pub: bytes,
    pq_priv,
    pq_pub: bytes,
    armed: bytes,
) -> None:
    log("\n--- [BOOT 5] Verified image, same generation-2 pair: EQUAL generation accepted, ratchet writes nothing, PID 1; then upload the generation-1 replay pair ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "verified",
        f"boot 5 is not the verified-policy image: {values}",
    )
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 5 did not verify the signed metadata: {verified}")
    log(f"  [OBS] {verified[0]}")

    # The EQUAL-generation acceptance: generation 2 against the anchored floor 2.
    accepted = collect(session.lines, re.escape(FLOOR_ACCEPTED_MARKER))
    require(accepted, f"boot 5 did not report the floor acceptance: {accepted}")
    require(
        any(
            f"generation {GENERATION_FLOOR} accepted against the anchored floor {GENERATION_FLOOR}"
            in line
            for line in accepted
        ),
        f"boot 5 did not accept the equal generation against the floor: {accepted}",
    )
    log(f"  [OBS] {accepted[0]}")

    bind = collect(session.lines, re.escape(BIND_MATCH_MARKER))
    require(bind, f"boot 5 did not bind the signed inventory digest: {bind}")

    # The ratchet found nothing to advance and wrote NOTHING.
    unchanged = collect(session.lines, re.escape(FLOOR_UNCHANGED_MARKER))
    require(unchanged, f"boot 5 did not report the ratchet as unchanged: {unchanged}")
    require(
        any(
            f"generation {GENERATION_FLOOR} is at or below the anchored floor {GENERATION_FLOOR}"
            in line
            for line in unchanged
        ),
        f"boot 5's unchanged line does not name the generation and floor: {unchanged}",
    )
    log(f"  [OBS] {unchanged[0]}")

    pid1 = collect(session.lines, re.escape(PID1_MARKER))
    require(pid1, f"boot 5 did not reach PID 1: {pid1}")

    # Now present the REPLAY: a generation-1 pair signed by the SAME host
    # tooling over the SAME armed digest, nominating the development profile so
    # the following development boot stays development. The floor is 2, so this
    # pair is below it.
    record = build_record(armed, REPLAY_TOKEN, REPLAY_GENERATION)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    upload_pair(session, record, envelope)


def boot6_verified_refuses_replay(session: ota_qemu.GuestSession) -> None:
    log("\n--- [BOOT 6] Verified image, generation-1 replay: signatures verify, floor REFUSES the rollback, halt, no PID 1 ---")
    refusal = session.wait_for(FLOOR_REFUSED_VERIFIED_MARKER, LAUNCHER_TIMEOUT)
    require(
        f"generation {REPLAY_GENERATION} is below the anchored boot-integrity generation floor {GENERATION_FLOOR}"
        in refusal,
        f"boot 6's refusal does not name the generation and floor: {refusal}",
    )
    require(
        "replay refused" in refusal,
        f"boot 6's refusal does not cite the generation-rollback refusal: {refusal}",
    )
    require(
        "The verified profile will not boot on replayed metadata" in refusal,
        f"boot 6's refusal does not say the verified profile stops: {refusal}",
    )
    log(f"  [OBS] {refusal}")

    # The signatures DID verify (the refusal is the FLOOR, not the signature):
    # the VERIFIED line and the generation-1 nomination refusal both appear
    # before the halt.
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 6 did not verify the replay pair's signatures: {verified}")
    require(
        any(f"generation={REPLAY_GENERATION}" in line for line in verified),
        f"boot 6 did not report generation {REPLAY_GENERATION}: {verified}",
    )
    log(f"  [OBS] {verified[0]}")

    wait_for_halt(session)

    # The boot stopped before userspace: PID 1 and activation must never appear.
    wait_no_line(session, PID1_MARKER, HALT_SETTLE_SECONDS)
    wait_no_line(session, "Protected object activation", 0.0)


def boot7_development_continues_unverified(session: ota_qemu.GuestSession) -> None:
    log("\n--- [BOOT 7] Dev image, same generation-1 replay: refusal reported, boot continues UNVERIFIED, PID 1 ---")
    ensure_boot_done(session)
    values = provenance_of(session)
    require(
        values.get("boot_integrity_profile_default") == "unverified-development",
        f"boot 7 is not the development-policy image: {values}",
    )
    refusal = collect(session.lines, re.escape(FLOOR_REFUSED_DEV_MARKER))
    require(refusal, f"boot 7 did not report the generation-floor refusal: {refusal}")
    require(
        any(
            f"generation {REPLAY_GENERATION} is below the anchored boot-integrity generation floor {GENERATION_FLOOR}"
            in line
            for line in refusal
        ),
        f"boot 7's refusal does not name the generation and floor: {refusal}",
    )
    require(
        any("This boot is NOT verified" in line for line in refusal),
        f"boot 7's refusal does not report the boot as not verified: {refusal}",
    )
    log(f"  [OBS] {refusal[0]}")

    # The signatures still verified; the floor is what refused.
    verified = collect(session.lines, re.escape(VERIFIED_MARKER))
    require(verified, f"boot 7 did not verify the replay pair's signatures: {verified}")
    log(f"  [OBS] {verified[0]}")

    activation = collect(session.lines, r"Protected object activation: \d+ system object\(s\) authenticated under profile 'unverified-development'")
    require(activation, f"boot 7 did not activate the protected objects under 'unverified-development': {activation}")
    log(f"  [OBS] {activation[0]}")
    require(
        any("NOT reported as verified" in line for line in activation),
        f"boot 7's activation does not report the boot as not verified: {activation}",
    )

    pid1 = collect(session.lines, re.escape(PID1_MARKER))
    require(pid1, f"boot 7 did not reach PID 1: {pid1}")


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU Boot-Generation Floor Journey (F4-1b)")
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
            boot3_dev_upload_generation2(session, ed_priv, ed_pub, pq_priv, pq_pub, armed)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        try:
            boot4_verified_ratchets(session, armed)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        try:
            boot5_verified_equal_accept_then_upload_replay(session, ed_priv, ed_pub, pq_priv, pq_pub, armed)
        finally:
            session.close()

        session = ota_qemu.GuestSession(VERIFIED_IMAGE, data_disk=scratch_data)
        try:
            boot6_verified_refuses_replay(session)
        finally:
            session.close()

        session = ota_qemu.GuestSession(DEVPOLICY_IMAGE, data_disk=scratch_data)
        try:
            boot7_development_continues_unverified(session)
        finally:
            session.close()
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        return 1
    finally:
        # Hermetic exit: the scratch disk carries this journey's trust roots,
        # metadata and anchored floor, and nothing else may inherit them.
        try:
            scratch_data.unlink()
            log(f"[CLEANUP] deleted scratch disk {scratch_data.name}")
        except OSError:
            pass

    log("\n" + "=" * 72)
    log("  Boot-Generation Floor Journey (F4-1b): PASS")
    log("  Observed: equal generation ACCEPTED across a reboot (floor 2, gen 2),")
    log("            the ratchet committing generation 2 to journal kind 12 and")
    log("            writing NOTHING when the generation did not advance, and an")
    log("            OLDER generation-1 pair signed by the same tooling REFUSED by")
    log("            the Verified boot (halt, no PID 1) while the development boot")
    log("            came up unverified on the same disk.")
    log("  NOT claimed: hardware secure boot, measured boot, or replay protection")
    log("  against a full-disk rewrite. The floor is a keyed-MAC journal record --")
    log("  a software-trusted anchor; the refusal is against rollback and replay")
    log("  of the metadata pair, anchored at the kernel image and the")
    log("  owner-installed update roots.")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ota_qemu.OtaError as exc:
        log(f"[FAIL] {exc}")
        sys.exit(1)