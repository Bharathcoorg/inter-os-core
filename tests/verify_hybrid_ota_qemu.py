#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of the hybrid (Ed25519 + ML-DSA-65) OTA path.

WHAT THIS IS FOR: the device owns the signature policy for an update package,
and that policy requires a classical *and* a post-quantum signature once the
device holds a post-quantum trust root. The production `updated` daemon asks
the device whether it would admit a package before it reports one as
available, and the kernel is what answers. This test hands a real guest a real
package and watches what the real daemon and the real kernel do with it.

WHAT IS OBSERVED, on the device and not on a model of it:
  * a hybrid package is reported available, is staged into the inactive slot
    by the kernel, and the guest then boots that slot;
  * a classical-only package on a device that holds a post-quantum trust root
    is refused, and nothing is staged;
  * the same classical-only package on a device with no post-quantum trust
    root is admitted, so the refusal above is the policy and not a daemon that
    simply never works;
  * a hybrid trial boot that is never confirmed spends its attempts and rolls
    back to the previous slot, so the recovery path also verifies under the
    hybrid policy.

The staged image is a small synthetic payload, not a bootable kernel: the
x86_64 boot path selects and attests a slot from the durable A/B metadata, and
that is the behaviour under test. The host never stages the package onto the
OTA disk itself here -- the guest's own daemon does, through the kernel's
admission path.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_qemu  # noqa: E402

WORK = ROOT / "target" / "ota_hybrid_verify"
DEV_IMAGE = Path(
    os.environ.get(
        "INTEROS_DEV_IMAGE",
        str(ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"),
    )
)

# Deterministic test publisher seeds. These are test keys and are never used
# for production signing.
PUBLISHER_SEED = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
PQ_SEED = "0101010101010101010101010101010101010101010101010101010101010101"
PQ_PUBLISHER = "hybrid-ota-publisher"

STAGED_PATH = "/data/ota/update.iota"
UPDATE_ONLINE = "the update service publishes a status"


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def make_payload(path: Path, tag: bytes, size: int = 4096) -> Path:
    data = (tag * ((size // len(tag)) + 1))[:size]
    path.write_bytes(data)
    return path


def build_package(work: Path, name: str, image: Path, version: int, pq: bool) -> dict:
    """Builds a signed package with `ota-qemu-tool package`.

    The tool requires an explicit publisher anchor (increment O2): the
    journey declares the publisher key it is about to provision on the
    device, and the tool cross-checks the declaration against the seed. The
    declaration is an attribution, not a trust grant — the device decides
    trust, and only a key the owner installed in the device's update trust
    registry can admit a package.
    """
    out = work / f"{name}.iota"
    publisher = ota_qemu.publisher_key(PUBLISHER_SEED)
    args = [
        "package",
        "--out", str(out),
        "--sign-seed", PUBLISHER_SEED,
        "--publisher-key", publisher,
    ]
    if pq:
        args += ["--pq-seed", PQ_SEED]
    args += [str(image), str(version)]
    result = ota_qemu.run_tool(*args)
    values = ota_qemu.parse_tool_output(result.stdout)
    values["path"] = str(out)
    require(out.exists(), f"the package {name} was not written")
    return values


def provision_trust_roots(session: ota_qemu.GuestSession, pq_key_hex: str | None) -> None:
    """Installs the classical and (optionally) post-quantum update trust roots."""
    key_hex = ota_qemu.publisher_key(PUBLISHER_SEED)
    answer = session.ask(f"OTA_TRUST {key_hex}", "[OTA_HOST] TRUST", timeout=60)
    require("TRUSTED" in answer, f"the classical trust root was refused: {answer}")

    if pq_key_hex is None:
        return

    answer = session.ask(
        f"PQ_TRUST_BEGIN UPDATE MLDSA65 {PQ_PUBLISHER}", "[PQ_HOST]", timeout=60
    )
    require("READY" in answer, f"the post-quantum transfer was refused: {answer}")

    raw = bytes.fromhex(pq_key_hex)
    # The console line buffer is 512 bytes and the chunk verb accepts 48 hex
    # characters, so a key of ~2 KiB arrives in 24-byte chunks.
    for offset in range(0, len(raw), 24):
        chunk = raw[offset:offset + 24].hex()
        session.ask(f"PQ_TRUST_CHUNK {offset} {chunk}", "[PQ_HOST] CHUNK", timeout=60)

    answer = session.ask("PQ_TRUST_COMMIT", "[PQ_HOST]", timeout=60)
    require("TRUSTED" in answer, f"the post-quantum root was refused: {answer}")
    log(f"  [OK] {answer}")


def write_package(session: ota_qemu.GuestSession, package: Path) -> None:
    """Writes a binary package into the guest's filesystem, in hex chunks."""
    data = package.read_bytes()
    # 192 bytes of payload per console line: 384 hex characters plus the verb
    # and the path stays inside the guest's 512-byte console line buffer.
    for offset in range(0, len(data), 192):
        chunk = data[offset:offset + 192].hex()
        session.ask(f"FILE_WRITE_HEX {STAGED_PATH} {chunk}", "[FILE_HEX]", timeout=60)
    answer = session.ask("READ_FILE /data/ota/update.iota", "[FILE_READ]", timeout=60)
    log(f"  [OK] staged package delivered ({len(data)} bytes); {answer.strip()[:90]}")


def setting(session: ota_qemu.GuestSession, key: str) -> str:
    """Reads one settings value from the guest's own settings store."""
    answer = session.ask(f"SETTINGS_GET {key}", "[SETTINGS]", timeout=60)
    if "status=ABSENT" in answer:
        return ""
    marker = "value="
    if marker not in answer:
        raise AssertionError(f"the settings read of {key} failed: {answer}")
    return answer.split(marker, 1)[1].strip()


def ensure_boot_done(session: ota_qemu.GuestSession, timeout: float = 180.0) -> None:
    """Waits for the guest to be past its boot phase before any command is sent.

    WHY A GATE: a command sent before the boot has finished waits on the
    command queue behind a boot that has not reached its dispatch loop, and
    its answer does not arrive within the wait that follows the send. The
    host sends nothing until the guest has reached the launcher, which is the
    same milestone the existing OTA journeys wait for.
    """
    session.wait_for(ota_qemu.LAUNCHER_MARKER, timeout)


def wait_for_update_service(session: ota_qemu.GuestSession, timeout: float = 180.0) -> None:
    """Waits for the update daemon to publish its own status into the store.

    WHY THE SETTINGS STORE AND NOT A LOG LINE: the update service holds no
    SerialOutput authority by design -- the kernel mints it exactly the
    authorities it needs, and a service that could print is a service that
    could spam the console. What it publishes is the observable fact of the
    service being alive: the Settings screen reads the same key.
    """
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        value = setting(session, "ota.status")
        if value:
            return
        time.sleep(1.0)
    raise AssertionError("the update service never published a status")


def command(session: ota_qemu.GuestSession, verb: str) -> None:
    session.ask(f"SETTINGS_SET ota.command {verb}", "[SETTINGS]", timeout=60)


def wait_for_status(session: ota_qemu.GuestSession, wanted: str, timeout: float = 120.0) -> str:
    """Polls `ota.status` until the update service reports `wanted` and holds it.

    WHY TEMPERATURE: the daemon publishes its state key by key -- the status
    first, the version a few milliseconds later. A poll that lands between
    the two publishes reports the state before its facts, and the caller then
    reads a version that the service has not written yet. Two consecutive
    identical observations are the point at which the publish has converged.
    """
    import time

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


def journey_hybrid_admitted_and_staged(work: Path, data_disk: Path) -> None:
    """A hybrid package is admitted, staged by the kernel, and then booted."""
    log("\n--- [JOURNEY 1] Hybrid package: admitted, staged, and the new slot boots ---")
    ota_disk = ota_qemu.create_raw_disk(work / "hybrid_ota.img", size_mb=64)
    payload = make_payload(work / "hybrid_v2.bin", b"INTEROS_HYBRID_V2_")
    package = build_package(work, "hybrid_v2", payload, 2, pq=True)

    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    try:
        ensure_boot_done(session)
        wait_for_update_service(session)
        log("  [OK] the update service is running in the guest")
        provision_trust_roots(session, package["pq_key"])
        write_package(session, Path(package["path"]))

        command(session, "check")
        require(wait_for_status(session, "available") == "available", "not available")
        log(
            f"  [OK] device admitted the hybrid package: "
            f"status={setting(session, 'ota.status')} "
            f"available_version={setting(session, 'ota.available_version')} "
            f"current_version={setting(session, 'ota.current_version')}"
        )
        require(
            setting(session, "ota.available_version") == "2",
            "the available version is not the package's version",
        )

        command(session, "apply")
        wait_for_status(session, "succeeded")
        log("  [OK] the update service staged the package")
    finally:
        session.close()

    reference = ota_qemu.read_reference_state(ota_disk)
    staged = reference.slot("B") if reference.slot("B") and reference.slot("B").version == 2 else reference.slot("A")
    require(staged is not None and staged.version == 2, f"no slot holds version 2: {reference.raw}")
    require(staged.status == "testing", f"the staged slot is not in a trial: {staged}")
    # WHY THE PROVENANCE IS ASSERTED TOO: the kernel's staging commit is the
    # device's own authenticated commit — a sealed (version-2) record. The
    # host holds no device key and verifies no seal; `record_auth=sealed` is
    # the media saying so, and the journey checks the device wrote what the
    # forward-only rule says the device must write.
    require(
        reference.raw.get("record_auth") == "sealed",
        f"the kernel's staging commit must be a sealed (version-2) record: {reference.raw}",
    )
    log(
        f"  [OK] the OTA media holds the staged slot {staged.slot} version=2 status={staged.status} "
        f"record_auth={reference.raw.get('record_auth')} (sealed by the device key; the host verifies nothing by it)"
    )

    evidence = ota_qemu.boot_guest(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    require(evidence.booted and evidence.launcher, "the trial boot did not reach the launcher")
    require(evidence.ota.version == 2, f"the guest did not boot version 2: {evidence.ota.raw_lines}")
    log(f"  [OK] the guest booted slot={evidence.ota.selected_slot} version={evidence.ota.version}")


def journey_classical_only_refused(work: Path, data_disk: Path) -> None:
    """A classical-only package is refused once the device holds a PQ root."""
    log("\n--- [JOURNEY 2] Classical-only package on a device with a PQ root: refused ---")
    ota_disk = ota_qemu.create_raw_disk(work / "classical_refused_ota.img", size_mb=64)
    payload = make_payload(work / "classical_v2.bin", b"INTEROS_CLASSICAL_V2_")
    package = build_package(work, "classical_v2", payload, 2, pq=False)

    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    try:
        ensure_boot_done(session)
        wait_for_update_service(session)
        # The post-quantum root is derived from the same seed as the hybrid
        # package's, so this is the root a device that admits hybrid packages
        # holds. Building the hybrid package is how the host learns the public
        # key it has to provision.
        hybrid = build_package(work, "hybrid_for_root", payload, 2, pq=True)
        provision_trust_roots(session, hybrid["pq_key"])
        write_package(session, Path(package["path"]))

        command(session, "check")
        wait_for_status(session, "failed")
        reason = setting(session, "ota.failure_reason")
        require("device" in reason, f"the refusal must name the device's policy: {reason!r}")
        require(
            setting(session, "ota.available_version") == "0",
            "a refused package must not leave an available version published",
        )
        log(f"  [OK] refused with reason: {reason}")

        command(session, "apply")
        wait_for_status(session, "failed")
        require(
            setting(session, "ota.installed_version") == "0",
            "a refused package must not report an installed version",
        )
        log("  [OK] applying the refused package failed as well")
    finally:
        session.close()

    reference = ota_qemu.read_reference_state(ota_disk)
    for slot in (reference.slot_a, reference.slot_b):
        if slot is not None:
            require(slot.version == 0, f"a refused package was staged anyway: {slot}")
    log("  [OK] nothing was staged onto the OTA media")


def journey_classical_only_without_pq_root(work: Path, data_disk: Path) -> None:
    """Control: the same package is admitted when the device has no PQ root."""
    log("\n--- [JOURNEY 3] Control: classical-only package with no PQ root ---")
    ota_disk = ota_qemu.create_raw_disk(work / "classical_control_ota.img", size_mb=64)
    payload = make_payload(work / "control_v2.bin", b"INTEROS_CONTROL_V2_")
    package = build_package(work, "control_v2", payload, 2, pq=False)

    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    try:
        ensure_boot_done(session)
        wait_for_update_service(session)
        provision_trust_roots(session, None)
        write_package(session, Path(package["path"]))
        command(session, "check")
        wait_for_status(session, "available")
        log("  [OK] the classical-only package is admitted without a PQ root")
    finally:
        session.close()


def journey_hybrid_trial_rollback(work: Path, data_disk: Path) -> None:
    """An unconfirmed hybrid trial boot rolls back to the previous slot.

    WHY THIS JOURNEY: a rollback target is verified at boot exactly like a
    candidate is, so the recovery path is a second place the hybrid policy must
    hold. A trial that never gets confirmed spends its attempts and the device
    must land back on the slot it was already running -- and the rollback must
    not be a silent fallback to a broken image.
    """
    log("\n--- [JOURNEY 4] Unconfirmed hybrid trial -> automatic rollback ---")
    ota_disk = ota_qemu.create_raw_disk(work / "hybrid_rollback_ota.img", size_mb=64)
    baseline = make_payload(work / "rollback_v1.bin", b"INTEROS_ROLLBACK_V1_")
    candidate = make_payload(work / "rollback_v2.bin", b"INTEROS_ROLLBACK_V2_")
    # WHY THE VERSIONS START AT TWO: a device with no committed state records
    # version 1, and the policy refuses a candidate that is not strictly newer
    # than the version already running. The baseline is therefore 2 and the
    # candidate 3, so both are real upgrades rather than replays.
    v1 = build_package(work, "rollback_v1", baseline, 2, pq=True)
    v2 = build_package(work, "rollback_v2", candidate, 3, pq=True)

    # The PQ root is installed once, on the same disk the journeys share, so
    # the baseline and the candidate are both admitted under the hybrid policy.
    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    try:
        ensure_boot_done(session)
        wait_for_update_service(session)
        provision_trust_roots(session, v1["pq_key"])
        write_package(session, Path(v1["path"]))
        command(session, "apply")
        wait_for_status(session, "succeeded")
    finally:
        session.close()

    # WHY THE SLOT COMES FROM THE MEDIA AND NOT FROM THE SETTINGS: the daemon
    # reports the slot it knew before it applied, and the kernel is what
    # decided where the package went. The durable metadata is the authority,
    # and the host reads it without choosing anything.
    baseline_slot = ota_qemu.read_reference_state(ota_disk).active_slot
    log(f"  [OK] baseline v2 staged on slot {baseline_slot}")

    session = ota_qemu.GuestSession(DEV_IMAGE, ota_disk=ota_disk, data_disk=data_disk)
    try:
        ensure_boot_done(session)
        wait_for_update_service(session)
        write_package(session, Path(v2["path"]))
        command(session, "check")
        wait_for_status(session, "available")
        command(session, "apply")
        wait_for_status(session, "succeeded")
    finally:
        session.close()

    # Boot repeatedly without ever confirming: the trial attempts run out and
    # the device must roll back to the baseline slot.
    rolled_back = False
    for attempt in range(1, 6):
        evidence = ota_qemu.boot_guest(
            DEV_IMAGE,
            ota_disk=ota_disk,
            data_disk=data_disk,
            wait_for_launcher=False,
        )
        require(evidence.booted, f"trial boot {attempt} did not reach COM1 online")
        log(
            f"  [TRIAL {attempt}] selected_slot={evidence.ota.selected_slot} "
            f"version={evidence.ota.version} status={evidence.ota.status}"
        )
        if evidence.ota.version == 2 and evidence.ota.selected_slot == baseline_slot:
            rolled_back = True
            break

    require(rolled_back, "the unconfirmed hybrid trial did not roll back to the baseline slot")
    log(f"  [OK] the device rolled back to slot={baseline_slot} version=2")


def main() -> int:
    log("=" * 72)
    log("  InterOS Core — Live QEMU Hybrid (Ed25519 + ML-DSA-65) OTA Verification")
    log("=" * 72)

    if not DEV_IMAGE.exists():
        log(f"[FAIL] the development boot image is missing: {DEV_IMAGE}")
        log("       build it with INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build x86_64")
        return 1
    if not ota_qemu.TOOL.exists():
        log(f"[FAIL] the OTA tool is missing: {ota_qemu.TOOL}")
        log("       build it with cargo build -p ota-qemu-tool")
        return 1
    try:
        qemu_bin = ota_qemu.find_qemu()
    except ota_qemu.OtaError as exc:
        log(f"[BLOCKED] {exc}")
        return 2

    log(f"QEMU:       {qemu_bin}")
    log(f"Boot image: {DEV_IMAGE}")

    WORK.mkdir(parents=True, exist_ok=True)
    selected = {int(arg) for arg in sys.argv[1:] if arg.isdigit()}

    # WHY EACH JOURNEY GETS ITS OWN DATA DISK: the trust roots and the settings
    # store are both durable, and they live on the data disk. A journey that
    # installed a post-quantum root would otherwise change what the next
    # journey's device is -- and the control journey only means anything on a
    # device that has never held one.
    journeys = [
        (1, journey_hybrid_admitted_and_staged, "data_hybrid.img"),
        (2, journey_classical_only_refused, "data_refused.img"),
        (3, journey_classical_only_without_pq_root, "data_control.img"),
        (4, journey_hybrid_trial_rollback, "data_rollback.img"),
    ]
    for number, journey, disk_name in journeys:
        if selected and number not in selected:
            continue
        data_disk = WORK / disk_name
        if data_disk.exists():
            data_disk.unlink()
        journey(WORK, ota_qemu.create_raw_disk(data_disk, size_mb=64))

    log("\n" + "=" * 72)
    log("  Live QEMU Hybrid OTA Verification: ALL PASS")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ota_qemu.OtaError) as exc:
        log(f"\n[FAIL] {exc}")
        sys.exit(1)
