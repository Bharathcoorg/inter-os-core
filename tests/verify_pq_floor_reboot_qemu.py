#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of the durable PQ admission floor across a reboot.

WHAT THIS IS FOR: the PQT2 record (journal kind 11, `kernel/src/package/
revocation.rs`) carries the update-domain post-quantum trust roots AND the
device's admission-policy floor in one commit, so "provisioned" and "floor
raised" are one fact that cannot half-land. The floor's restore path is
unit-tested over journal images; this probe observes the same path on a real
guest: provision a root on a live device, reboot that device's own data disk,
and watch the device come back enforcing the ratcheted floor.

WHAT IS OBSERVED, on the device and not on a model of it:
  * boot 1 starts from the never-provisioned state and says so
    (`[PQ] admission_policy_floor=absent admission_defers=classical_staged`,
    `[OTA] admission_policy_floor=absent`);
  * provisioning the update-domain PQ root over the console verbs ratchets the
    floor and the device reports it (`[PQ_HOST] POLICY_FLOOR
    admission=hybrid registry_raised=true`);
  * boot 2 on the SAME data disk restores the floor from the PQT2 record: the
    PQ seed reports the restored root and a hybrid floor, the OTA admission
    report reads hybrid, and no absent/corrupt token reappears anywhere;
  * the registry-side re-assert line (`[PACKAGE] minimum protection floor
    raised to Hybrid: ...`) is captured if it emits -- it only prints when the
    floor actually raises at boot, so its absence on boot 2 is the expected
    evidence that boot 1's registry persist succeeded;
  * and (when the host tool is available) a classical-only OTA package signed
    by the publisher this device trusts is still refused on boot 2, so the
    restored floor is enforced by admission, not just reported.

The journey runs on a SCRATCH copy of the canonical data disk, attached
writable (durability requires real writes); the scratch disk is deleted on
exit and `target/inter-os-data-master.img` is never touched. The boot image is
attached snapshot=on by the shared helper, as in every other QEMU journey.

MECHANICS REFERENCE: `tests/verify_hybrid_ota_qemu.py` -- the same console
verbs (OTA_TRUST, PQ_TRUST_BEGIN/CHUNK/COMMIT), the same evidence keys, the
same package-build and guest-file-transfer helpers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "pq_floor_reboot_verify"
DEV_IMAGE = Path(
    os.environ.get(
        "INTEROS_DEV_IMAGE",
        str(ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"),
    )
)
# The canonical data disk is copied, never attached and never written: the
# journey provisions trust roots, and a device that holds them is not a device
# the next journey may start from.
MASTER_DATA_DISK = ROOT / "target" / "inter-os-data-master.img"
MASTER_DATA_DISK_MB = 512

# Deterministic test publisher seeds. These are test keys and are never used
# for production signing (the same evidence keys verify_hybrid_ota_qemu.py
# uses).
PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
PQ_SEED = "0101010101010101010101010101010101010101010101010101010101010101"
PQ_PUBLISHER = "hybrid-ota-publisher"

# crates/interos-pqc/src/mldsa.rs: ML_DSA_65_PUBLIC_KEY_LEN. The kernel's
# trust path length-checks the key it installs
# (grant_pq_trust_root -> pq_public_key_len), so this is the only shape
# constraint the provisioning verbs impose.
ML_DSA_65_PUBLIC_KEY_LEN = 1952

STAGED_PATH = "/data/ota/update.iota"

# The exact seed lines the kernel prints (kernel/src/package/revocation.rs).
FLOOR_ABSENT_SEED = "[PQ] admission_policy_floor=absent admission_defers=classical_staged"
FLOOR_HYBRID_SEED = "[PQ] admission_policy_floor=hybrid"
OTA_FLOOR_ABSENT = "[OTA] admission_policy_floor=absent"
OTA_FLOOR_HYBRID = "[OTA] admission_policy_floor=hybrid"
REGISTRY_REASSERT = "[PACKAGE] minimum protection floor"

LAUNCHER_TIMEOUT = 300.0
VERB_TIMEOUT = 60.0


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def make_payload(path: Path, tag: bytes, size: int = 4096) -> Path:
    data = (tag * ((size // len(tag)) + 1))[:size]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def check_dev_image() -> None:
    """The PQ_TRUST verbs are compiled in only with `debug-control-plane`."""
    require(
        DEV_IMAGE.exists(),
        f"the debug-control-plane boot image is missing: {DEV_IMAGE}\n"
        "       build it with INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build x86_64",
    )
    provenance = Path(str(DEV_IMAGE) + ".provenance.json")
    if provenance.exists():
        try:
            manifest = json.loads(provenance.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log(f"  [WARN] the boot image's provenance manifest could not be read: {exc}")
            return
        features = manifest.get("build", {}).get("features", [])
        require(
            "debug-control-plane" in features,
            f"{DEV_IMAGE} was NOT built with the debug-control-plane feature; the "
            "PQ_TRUST verbs are not compiled into it and the journey cannot provision. "
            "Rebuild with INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build x86_64",
        )
        head = manifest.get("git", {}).get("head_sha", "?")
        log(f"  [OK] boot image provenance: debug-control-plane, git {head[:12]}")
    else:
        log("  [WARN] no provenance manifest next to the boot image; assuming it carries "
            "the debug-control-plane feature (a production image would fail the first verb)")


def derive_pq_public_key(work: Path) -> tuple[str, str]:
    """Returns (pq_key_hex, source_description).

    The reference journey learns the post-quantum public key by building a
    hybrid package with `ota-qemu-tool`; this probe does the same when the tool
    is present, so the provisioned root is the real key of the test seed. When
    the tool is absent, deterministic synthetic bytes stand in: the trust path
    length-checks the key and nothing more, and the floor ratchets on the root
    being installed at all.
    """
    if ota_qemu.TOOL.exists():
        payload = make_payload(work / "pqfloor_keyderive.bin", b"INTEROS_PQ_FLOOR_")
        out = work / "pqfloor_keyderive.iota"
        # The tool requires an explicit publisher anchor (increment O2): the
        # journey declares the publisher key it provisions, and the tool
        # cross-checks it against the seed.
        result = ota_qemu.run_tool(
            "package",
            "--out", str(out),
            "--sign-seed", PUBLISHER_SEED,
            "--publisher-key", ota_qemu.publisher_key(PUBLISHER_SEED),
            "--pq-seed", PQ_SEED,
            str(payload), "2",
        )
        values = ota_qemu.parse_tool_output(result.stdout)
        pq_key = values.get("pq_key", "")
        if len(pq_key) == 2 * ML_DSA_65_PUBLIC_KEY_LEN:
            return pq_key, "ota-qemu-tool derivation from the test PQ seed (the reference journey's key material)"
        log("  [WARN] ota-qemu-tool did not emit a full pq_key; falling back to synthetic bytes")
    # Synthetic fallback: a deterministic SHA-256 expansion of the test seed to
    # the exact key length the trust path accepts.
    digest = bytes.fromhex(PQ_SEED)
    material = b""
    counter = 0
    while len(material) < ML_DSA_65_PUBLIC_KEY_LEN:
        material += hashlib.sha256(digest + counter.to_bytes(4, "little")).digest()
        counter += 1
    return material[:ML_DSA_65_PUBLIC_KEY_LEN].hex(), "synthetic fixed bytes (the trust path length-checks only)"


def collect(lines: list[str], pattern: str) -> list[str]:
    return [line.strip() for line in lines if re.search(pattern, line)]


def print_observed(title: str, lines: list[str]) -> None:
    log(f"  [OBS] {title}:")
    for line in lines:
        log(f"        {line}")


def ensure_boot_done(session: ota_qemu.GuestSession, timeout: float = LAUNCHER_TIMEOUT) -> None:
    """Waits for the guest to be past its boot phase before any command is sent
    (the same gate verify_hybrid_ota_qemu.py uses: a command sent before the
    boot finishes queues behind a boot that has not reached its dispatch loop)."""
    session.wait_for(ota_qemu.LAUNCHER_MARKER, timeout)


def setting(session: ota_qemu.GuestSession, key: str) -> str:
    """Reads one settings value from the guest's own settings store."""
    answer = session.ask(f"SETTINGS_GET {key}", "[SETTINGS]", timeout=VERB_TIMEOUT)
    if "status=ABSENT" in answer:
        return ""
    marker = "value="
    if marker not in answer:
        raise AssertionError(f"the settings read of {key} failed: {answer}")
    return answer.split(marker, 1)[1].strip()


def wait_for_update_service(session: ota_qemu.GuestSession, timeout: float = 180.0) -> None:
    """Waits for the update daemon to publish its own status into the store
    (the same observation verify_hybrid_ota_qemu.py uses: the daemon holds no
    SerialOutput authority, so its liveness is the published settings key)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if setting(session, "ota.status"):
            return
        time.sleep(1.0)
    raise AssertionError("the update service never published a status")


def wait_for_status(session: ota_qemu.GuestSession, wanted: str, timeout: float = 120.0) -> str:
    """Polls `ota.status` until the update service reports `wanted` and holds it
    (two consecutive identical observations: the publish has converged)."""
    deadline = time.time() + timeout
    seen = ""
    while time.time() < deadline:
        seen = setting(session, "ota.status")
        if seen == wanted:
            time.sleep(1.5)
            if setting(session, "ota.status") == wanted:
                return seen
        else:
            time.sleep(1.0)
    reason = setting(session, "ota.failure_reason")
    raise AssertionError(
        f"ota.status never became {wanted!r} (last={seen!r}, reason={reason!r})"
    )


def provision_update_pq_root(session: ota_qemu.GuestSession, pq_key_hex: str) -> dict[str, str]:
    """Provisions the classical update publisher key and the update-domain
    post-quantum root, exactly the way verify_hybrid_ota_qemu.py does, and
    records the device's own report of the ratchet."""
    observed: dict[str, str] = {}

    key_hex = ota_qemu.publisher_key(PUBLISHER_SEED)
    answer = session.ask(f"OTA_TRUST {key_hex}", "[OTA_HOST] TRUST", timeout=VERB_TIMEOUT)
    require("TRUSTED" in answer, f"the classical trust root was refused: {answer}")
    observed["ota_trust"] = answer
    log(f"  [OK] {answer}")

    answer = session.ask(
        f"PQ_TRUST_BEGIN UPDATE MLDSA65 {PQ_PUBLISHER}", "[PQ_HOST]", timeout=VERB_TIMEOUT
    )
    require("READY" in answer, f"the post-quantum transfer was refused: {answer}")
    observed["pq_begin"] = answer
    log(f"  [OK] {answer}")

    raw = bytes.fromhex(pq_key_hex)
    # The console line buffer is 512 bytes and the chunk verb accepts 48 hex
    # characters, so a key of ~2 KiB arrives in 24-byte chunks.
    for offset in range(0, len(raw), 24):
        chunk = raw[offset:offset + 24].hex()
        session.ask(f"PQ_TRUST_CHUNK {offset} {chunk}", "[PQ_HOST] CHUNK", timeout=VERB_TIMEOUT)

    answer = session.ask("PQ_TRUST_COMMIT", "[PQ_HOST]", timeout=VERB_TIMEOUT)
    require("TRUSTED" in answer, f"the post-quantum root was refused: {answer}")
    observed["pq_commit"] = answer
    log(f"  [OK] {answer}")

    floor = session.wait_for("[PQ_HOST] POLICY_FLOOR", timeout=VERB_TIMEOUT)
    observed["policy_floor"] = floor
    log(f"  [OK] {floor}")
    match = re.search(r"admission=(\S+)\s+registry_raised=(\S+)", floor)
    require(match is not None, f"the POLICY_FLOOR reply did not carry the floor tokens: {floor}")
    require(
        match.group(1) == "hybrid",
        f"provisioning did not ratchet the admission floor to hybrid: {floor}",
    )
    require(
        match.group(2) == "true",
        f"the package registry did not raise its floor on provisioning: {floor}",
    )
    return observed


def write_package(session: ota_qemu.GuestSession, package: Path) -> None:
    """Writes a binary package into the guest's filesystem, in hex chunks
    (the reference journey's transfer: 192 payload bytes per console line)."""
    data = package.read_bytes()
    for offset in range(0, len(data), 192):
        chunk = data[offset:offset + 192].hex()
        session.ask(f"FILE_WRITE_HEX {STAGED_PATH} {chunk}", "[FILE_HEX]", timeout=VERB_TIMEOUT)
    answer = session.ask(f"READ_FILE {STAGED_PATH}", "[FILE_READ]", timeout=VERB_TIMEOUT)
    log(f"  [OK] package delivered ({len(data)} bytes); {answer.strip()[:90]}")


def boot1_provision(
    work: Path,
    scratch_data: Path,
    scratch_ota: Path,
    observations: dict[str, dict],
) -> None:
    """Boot 1: the device starts unprovisioned, is handed an update-domain PQ
    root, and reports the ratchet. Observations are recorded into `observations`
    as they are captured, so a mid-journey failure stays diagnosable."""
    log("\n--- [BOOT 1] Provision the update-domain PQ root on a never-provisioned device ---")
    pq_key_hex, pq_source = derive_pq_public_key(work)
    log(f"  [OK] PQ root key material: {pq_source}")

    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=scratch_ota, data_disk=scratch_data)
    try:
        ensure_boot_done(session)
        boot_lines = list(session.lines)

        seed_lines = collect(boot_lines, r"\[PQ\] ")
        ota_floor_lines = collect(boot_lines, r"\[OTA\] admission_policy_floor=")
        observations["boot 1"] = {
            "seed_lines": seed_lines,
            "ota_floor_lines": ota_floor_lines,
        }
        print_observed("boot 1 PQ seed lines", seed_lines)
        print_observed("boot 1 OTA floor report", ota_floor_lines)
        require(
            any(FLOOR_ABSENT_SEED in line for line in seed_lines),
            "boot 1 did not start from the never-provisioned state; the scratch disk is "
            f"not a clean device. Seed lines: {seed_lines}",
        )
        require(
            any(OTA_FLOOR_ABSENT in line for line in ota_floor_lines),
            f"boot 1 did not report an absent OTA admission floor. Lines: {ota_floor_lines}",
        )

        registry_boot1 = collect(boot_lines, re.escape(REGISTRY_REASSERT))
        if registry_boot1:
            print_observed("boot 1 registry floor lines (unexpected this early)", registry_boot1)

        provisioning = provision_update_pq_root(session, pq_key_hex)
        registry_after = collect(session.lines, re.escape(REGISTRY_REASSERT))
        if registry_after:
            print_observed("registry floor lines after COMMIT (persist-failure path)", registry_after)
        observations["boot 1"].update(  # type: ignore[union-attr]
            {
                "provisioning": provisioning,
                "registry_lines": registry_boot1 + registry_after,
            }
        )
    finally:
        session.close()


def run_classical_refusal_check(session: ota_qemu.GuestSession, work: Path) -> str:
    """On boot 2, a classical-only package signed by the publisher this device
    trusts is still refused: the floor restored from the PQT2 record enforces
    hybrid admission after the reboot. Mirrors verify_hybrid_ota_qemu.py
    journey 2 (fresh OTA media, version 2, reason names the device's policy)."""
    log("\n--- [BOOT 2, EXTRA] Classical-only package after the reboot: still refused ---")
    payload = make_payload(work / "classical_v2.bin", b"INTEROS_CLASSICAL_V2_")
    package = work / "classical_v2.iota"
    # The tool requires an explicit publisher anchor (increment O2).
    ota_qemu.run_tool(
        "package",
        "--out", str(package),
        "--sign-seed", PUBLISHER_SEED,
        "--publisher-key", ota_qemu.publisher_key(PUBLISHER_SEED),
        str(payload), "2",
    )
    require(package.exists(), "the classical package was not written by the tool")

    wait_for_update_service(session)
    log("  [OK] the update service is running in the guest")
    write_package(session, package)

    session.ask("SETTINGS_SET ota.command check", "[SETTINGS]", timeout=VERB_TIMEOUT)
    wait_for_status(session, "failed")
    reason = setting(session, "ota.failure_reason")
    require("device" in reason, f"the refusal must name the device's policy: {reason!r}")
    require(
        setting(session, "ota.available_version") == "0",
        "a refused package must not leave an available version published",
    )
    log(f"  [OK] refused on the restored floor; reason: {reason}")
    return reason


def boot2_verify_restore(
    work: Path,
    scratch_data: Path,
    scratch_ota: Path,
    run_refusal: bool,
    observations: dict[str, dict],
) -> None:
    """Boot 2 on the SAME scratch data disk: the floor must be restored from
    the PQT2 record and still enforced. Observations are recorded into
    `observations` as they are captured."""
    log("\n--- [BOOT 2] Reboot the same disk: the floor must come back from the PQT2 record ---")
    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=scratch_ota, data_disk=scratch_data)
    try:
        ensure_boot_done(session)
        boot_lines = list(session.lines)

        seed_lines = collect(boot_lines, r"\[PQ\] ")
        ota_floor_lines = collect(boot_lines, r"\[OTA\] admission_policy_floor=")
        registry_lines = collect(boot_lines, re.escape(REGISTRY_REASSERT))
        observations["boot 2"] = {
            "seed_lines": seed_lines,
            "ota_floor_lines": ota_floor_lines,
            "registry_lines": registry_lines,
            "refusal_reason": "",
        }
        print_observed("boot 2 PQ seed lines", seed_lines)
        print_observed("boot 2 OTA floor report", ota_floor_lines)

        # The journey provisions exactly one root, in the update domain, so the
        # seed reports 0 application-package roots and 1 update root
        # (kernel/src/package/revocation.rs: the first count is the package
        # domain, the second the update domain).
        require(
            any(re.search(r"\[PQ\] 0 post-quantum publisher root\(s\) restored \(1 for updates\)\.", line)
                for line in seed_lines),
            "the PQ seed did not report the provisioned root restored on boot 2. "
            f"Seed lines: {seed_lines}",
        )
        require(
            any(FLOOR_HYBRID_SEED in line for line in seed_lines),
            f"the PQ seed did not report a hybrid floor on boot 2 (the ratchet did not survive "
            f"the reboot). Seed lines: {seed_lines}",
        )
        require(
            any(OTA_FLOOR_HYBRID in line for line in ota_floor_lines),
            f"the OTA admission report did not read hybrid on boot 2. Lines: {ota_floor_lines}",
        )
        stale = [
            line for line in boot_lines
            if "admission_policy_floor=absent" in line or "admission_policy_floor=corrupt" in line
        ]
        require(
            not stale,
            "an absent/corrupt floor token reappeared on boot 2; the ratchet did not hold. "
            f"Lines: {stale}",
        )
        if registry_lines:
            print_observed(
                "boot 2 registry re-assert (fired: boot 1's registry persist had failed)",
                registry_lines,
            )
        else:
            log("  [OBS] boot 2 registry re-assert: absent (expected -- boot 1's registry floor "
                "persist succeeded, so the floor was already Hybrid at boot; the line only prints "
                "when it actually raises)")

        if run_refusal:
            observations["boot 2"]["refusal_reason"] = run_classical_refusal_check(session, work)  # type: ignore[index]
        else:
            log("\n  [OBS] classical-refusal check skipped (host tool unavailable or --skip-refusal); "
                "this run covers floor restore only")
    finally:
        session.close()


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU PQT2 Provision-then-Reboot Admission-Floor Probe")
    log("=" * 72)

    skip_refusal = "--skip-refusal" in sys.argv[1:]
    try:
        check_dev_image()
    except AssertionError as exc:
        log(f"[FAIL] {exc}")
        return 1
    try:
        qemu_bin = ota_qemu.find_qemu()
    except ota_qemu.OtaError as exc:
        log(f"[BLOCKED] {exc}")
        return 2

    log(f"QEMU:       {qemu_bin}")
    log(f"Boot image: {DEV_IMAGE}")
    run_refusal = ota_qemu.TOOL.exists() and not skip_refusal
    if skip_refusal:
        log("Refusal check: skipped (--skip-refusal)")
    elif not ota_qemu.TOOL.exists():
        log("Refusal check: unavailable (ota-qemu-tool not built; floor restore only)")
        log("               build it with cargo build -p ota-qemu-tool")

    WORK.mkdir(parents=True, exist_ok=True)
    scratch_data = WORK / "data_scratch.img"
    scratch_ota = WORK / "ota_scratch.img"
    for stale_disk in (scratch_data, scratch_ota):
        if stale_disk.exists():
            stale_disk.unlink()

    if MASTER_DATA_DISK.exists():
        log(f"Scratch data disk: copy of {MASTER_DATA_DISK.name} (the master is never attached)")
        shutil.copy2(MASTER_DATA_DISK, scratch_data)
    else:
        log("Scratch data disk: fresh zero-filled disk (no canonical master on this host)")
        ota_qemu.create_raw_disk(scratch_data, size_mb=MASTER_DATA_DISK_MB)
    ota_qemu.create_raw_disk(scratch_ota, size_mb=64)

    observations: dict[str, dict] = {}
    try:
        boot1_provision(WORK, scratch_data, scratch_ota, observations)
        boot2_verify_restore(WORK, scratch_data, scratch_ota, run_refusal, observations)
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        log("\n--- Observed so far ---")
        for label in ("boot 1", "boot 2"):
            phase = observations.get(label)
            if not phase:
                continue
            print_observed(f"{label} PQ seed lines", phase.get("seed_lines", []))
            print_observed(f"{label} OTA floor report", phase.get("ota_floor_lines", []))
            provisioning = phase.get("provisioning")
            if provisioning:
                log(f"  [OBS] {label} provisioning replies:")
                for key, value in provisioning.items():
                    log(f"        {key}: {value}")
        return 1
    finally:
        # Hermetic exit: the scratch disks carry this journey's trust roots and
        # nothing else may inherit them. The master data disk was never opened.
        for disk in (scratch_data, scratch_ota):
            try:
                disk.unlink()
                log(f"[CLEANUP] deleted scratch disk {disk.name}")
            except OSError:
                pass

    log("\n--- Summary of observed device lines ---")
    boot1 = observations["boot 1"]
    boot2 = observations["boot 2"]
    print_observed("boot 1 (never provisioned)", boot1["seed_lines"] + boot1["ota_floor_lines"])
    log("  [OBS] boot 1 provisioning replies:")
    for key, value in boot1["provisioning"].items():
        log(f"        {key}: {value}")
    print_observed("boot 2 (floor restored from the PQT2 record)", boot2["seed_lines"] + boot2["ota_floor_lines"])
    if boot2["registry_lines"]:
        print_observed("boot 2 registry re-assert", boot2["registry_lines"])
    else:
        log("  [OBS] boot 2 registry re-assert: absent (expected; boot 1's persist succeeded)")
    if boot2["refusal_reason"]:
        log(f"  [OBS] boot 2 classical-only refusal reason: {boot2['refusal_reason']}")

    log("\n" + "=" * 72)
    log("  PQT2 Provision-then-Reboot Admission-Floor Probe: PASS")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ota_qemu.OtaError as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)