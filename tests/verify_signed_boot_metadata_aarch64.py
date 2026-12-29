#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Live QEMU verification of signed boot-integrity metadata on AArch64 (F6).

WHAT THIS IS FOR: the AArch64 boot path verifies a signed boot-integrity
metadata pair -- the canonical record + its hybrid Ed25519 + ML-DSA-65
signature envelope -- against the device's OWN update trust roots under the
boot-image class, binds the record's inventory digest to the armed inventory,
and enforces the anchored cross-boot generation floor (journal kind 12, IOBG).
This journey observes that whole path on a real guest: provision the update
roots over the debug console, upload a pair signed for the image's own armed
inventory digest, watch the boot accept and bind it, reboot to watch the
equal generation accepted against the anchored floor, replay an older
generation and watch the boot refuse and halt, tamper one byte and watch the
signature refuse, and watch a fresh disk boot unattested with the kernel's own
self-provisioning standing.

CARRIER NOTE (platform truth): on this architecture the provisioning records
persist through the VFS snapshot (journal kind 4, DTA1) under
/data/provision/, NOT through journal kinds 9/11 -- kind 9 is occupied by the
journal selftest's per-boot generation counter, so a UTK1 record committed
there is shadowed before any consumer reads it. The record BYTES are
byte-identical to x86's (UTK1/PQT2 grammars, hybrid IOSQ envelope); only the
carrier moved. The revocation view is read from the kind-2 RVK1 CRL the
publisher trust store already writes.

WHAT IS OBSERVED, on the device and not on a model of it:
  * boot 1 (fresh scratch disk): the absent-metadata line says both files are
    absent and the kernel's own self-provisioning stands (armed, 2 objects);
    the update roots are provisioned over OTA_TRUST + PQ_TRUST_BEGIN/CHUNK/
    COMMIT; the pair (signed for the image's own precomputable armed inventory
    digest, nominating the verified profile, generation 1) is uploaded through
    BOOT_META_*;
  * boot 2: the pair's signatures VERIFY (the signed-metadata-verified line,
    generation 1, hybrid protection), the empty floor accepts generation 1,
    the inventory digest BINDS (2 system objects), the floor ratchets
    none -> 1, and PID 1 comes up;
  * boot 3 (reboot, same disk): the EQUAL generation is accepted against the
    anchored floor 1, the bind repeats, the floor is unchanged, PID 1 comes
    up; then an OLDER pair (generation 0, valid signatures) is uploaded;
  * boot 4: the replayed generation 0 is REFUSED -- the refusal line names
    the anchored floor, the kernel panics and halts, and PID 1 never comes up;
  * boot 1b/2b (second fresh scratch disk): a TAMPERED pair (one byte of the
    record flipped after signing; the envelope left as it was) is refused by
    the SIGNATURE -- the refusal line says the envelope did not verify against
    the device's update trust roots -- the kernel panics and halts, and PID 1
    never comes up.

WHAT IS NOT CLAIMED: no hardware secure boot, no measured boot -- every line
above is a software-trusted check anchored at the kernel image and the
owner-installed update roots. The generation floor is a keyed-MAC journal
record (journal kind 12): software-trusted replay refusal, not a hardware
anchor.

HOST-SIDE SIGNING: the pair is signed with the python `cryptography` library
(ML-DSA-65 + Ed25519) over the repository's own IOSQ envelope format
(tools/interos.py's envelope writer), and the kernel verifies it with
interos-pqc -- the same cross-implementation contract the x86 journey
(verify_signed_boot_metadata_x86_64.py) pins. Nothing is faked: if the
signatures did not verify, boot 2 would refuse and this journey would fail.

IMAGE (debug-control-plane build):
    CARGO_TARGET_DIR=target/verify_signed_boot_metadata_aarch64/cargo \
      cargo build --manifest-path kernel-aarch64/Cargo.toml \
      --target aarch64-unknown-none --features debug-control-plane
    then packed with tools/interos.py's pack_aarch64_flat_image into
    target/verify_signed_boot_metadata_aarch64/kernel-aarch64-debugcp.img
    (a SEPARATE target dir, so a production build never clobbers it and the
    canonical artifact is untouched).

MECHANICS REFERENCE: tests/verify_staged_rapp_crash_window_aarch64.py -- the
same guest-session helpers, scratch-disk hygiene (the master data disk is
never touched) and console-verb pacing.

RUN
    python tests/verify_signed_boot_metadata_aarch64.py

Exit codes: 0 = every case passed, 1 = at least one case failed,
2 = blocked (missing image, missing QEMU).
"""

import hashlib
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa  # noqa: E402

from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    get_free_port,
    kill_proc_on_port,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, "target", "verify_signed_boot_metadata_aarch64")
DEBUG_IMG = os.path.join(WORK, "kernel-aarch64-debugcp.img")

DEBUG_REBUILD = (
    "CARGO_TARGET_DIR=target/verify_signed_boot_metadata_aarch64/cargo "
    "cargo build --manifest-path kernel-aarch64/Cargo.toml "
    "--target aarch64-unknown-none --features debug-control-plane && "
    "python -c \"import sys; from pathlib import Path; "
    "sys.path.insert(0,'tools'); import interos; "
    "interos.pack_aarch64_flat_image("
    "Path('target/verify_signed_boot_metadata_aarch64/cargo/aarch64-unknown-none/debug/kernel-aarch64'), "
    "Path('target/verify_signed_boot_metadata_aarch64/kernel-aarch64-debugcp.img'))\""
)

# The freshness gate watches every source the boot gate and its verbs are
# made of.
SOURCES = [
    os.path.join(ROOT, "kernel-aarch64", "linker.ld"),
    os.path.join(ROOT, "kernel-aarch64", "src", "main.rs"),
    os.path.join(ROOT, "kernel-aarch64", "src", "input_queue.rs"),
    os.path.join(ROOT, "kernel-aarch64", "src", "vfs.rs"),
    os.path.join(ROOT, "kernel-aarch64", "kernel-core", "src", "boot_trust.rs"),
    os.path.join(ROOT, "kernel-aarch64", "kernel-core", "src", "storage", "verified.rs"),
    os.path.join(ROOT, "kernel-aarch64", "kernel-core", "Cargo.toml"),
    os.path.join(ROOT, "kernel-aarch64", "Cargo.toml"),
]

# Deterministic test publisher seeds (test keys only; the same posture as the
# x86 journey and verify_pq_floor_reboot_qemu.py).
ED_SEED = bytes([0x51]) * 32
PQ_SEED = bytes([0x52]) * 32
PQ_PUBLISHER = "f6-boot-meta-owner"

# WHY the digest is precomputed and not discovered: this architecture has no
# development-policy boot that continues past a refused pair, so the journey
# cannot learn the armed digest from a bind-refusal line. The armed inventory
# is the kernel's own embedded read-only system tree (two objects with fixed
# content), and its digest is deterministic -- computed here over exactly the
# shared core's encoding (u64 name_len || name || digest, canonical path
# order) and pinned by the bind line the boot must print.
INVENTORY = [
    ("/system/etc/hostname", b"interos-phone\n"),
    ("/system/etc/os-release", b'NAME="InterOS"\nVERSION="1.0"\nID=interos\n'),
]


def armed_inventory_digest() -> bytes:
    entries = sorted((path, hashlib.sha256(content).digest()) for path, content in INVENTORY)
    buf = b""
    for path, digest in entries:
        buf += struct.pack("<Q", len(path)) + path.encode("utf-8") + digest
    return hashlib.sha256(buf).digest()


# The exact markers this journey asserts on (kernel-aarch64 kernel-core
# boot_trust console lines and the kernel's panic banner).
VERIFIED_MARKER = "[BOOT] Signed boot-integrity metadata VERIFIED"
ABSENT_MARKER = "No signed boot-integrity metadata"
ARMED_MARKER = "Protected-read enforcement ARMED: 2 authenticated system objects."
FLOOR_EMPTY_MARKER = "no floor was anchored yet"
FLOOR_ACCEPTED_MARKER = "accepted against the anchored floor 1"
FLOOR_UNCHANGED_MARKER = "floor unchanged at 1"
FLOOR_RATCHETED_MARKER = "generation floor ratcheted none -> 1"
BIND_MATCH_MARKER = "Signed boot-integrity inventory digest matches armed inventory (2 system object(s)"
REPLAY_REFUSED_MARKER = "REFUSED: the signed boot-integrity metadata generation 0 is below the anchored boot-integrity generation floor 1"
INVALID_REFUSED_MARKER = "REFUSED: the signed boot-integrity metadata at"
INVALID_REASON_MARKER = "the envelope did not verify against the device's update trust roots"
PANIC_BANNER = "[AArch64 KERNEL PANIC]"
PID1_MARKER = "[PID1] Service registry observed; userspace lifecycle loop active."
BOOT_DONE_TIMEOUT = 180.0
VERB_TIMEOUT = 60.0
HALT_SETTLE_SECONDS = 10.0


def log(message: str) -> None:
    print(message, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def find_qemu():
    for candidate in (
        os.environ.get("QEMU_AARCH64"),
        shutil.which("qemu-system-aarch64"),
        shutil.which("qemu-system-aarch64.exe"),
        r"C:\Program Files\qemu\qemu-system-aarch64.exe",
        os.path.expanduser(r"~\qemu\qemu-system-aarch64.exe"),
        "/usr/bin/qemu-system-aarch64",
        "/usr/local/bin/qemu-system-aarch64",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def require_image():
    require(
        os.path.exists(DEBUG_IMG),
        f"the debug-control-plane boot image is missing: {DEBUG_IMG}\n"
        f"       build it with:\n         {DEBUG_REBUILD}",
    )
    image_mtime = os.path.getmtime(DEBUG_IMG)
    stale = [s for s in SOURCES if os.path.exists(s) and os.path.getmtime(s) > image_mtime]
    require(
        not stale,
        "the debug-control-plane boot image is STALE relative to its sources "
        f"({[os.path.relpath(s, ROOT) for s in stale]}); rebuild with:\n"
        f"         {DEBUG_REBUILD}",
    )
    with open(DEBUG_IMG, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    log(f"  debug-cp image: {DEBUG_IMG}")
    log(f"    sha256={digest}")


# ---------------------------------------------------------------------------
# Host-side key material and signing (the real primitives, not a model).
# ---------------------------------------------------------------------------


def derive_keys():
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ED_SEED)
    ed_pub = ed_priv.public_key().public_bytes_raw()
    require(len(ed_pub) == 32, f"the Ed25519 public key must be 32 bytes, got {len(ed_pub)}")
    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(PQ_SEED)
    pq_pub = pq_priv.public_key().public_bytes_raw()
    require(len(pq_pub) == 1952, f"the ML-DSA-65 public key must be 1952 bytes, got {len(pq_pub)}")
    return ed_priv, ed_pub, pq_priv, pq_pub


def build_record(inventory_digest: bytes, token: str, generation: int) -> bytes:
    """The canonical boot-integrity record (shared-core format, byte-identical
    to the x86 journey's writer): u16 version(=1) | u8 flags(=0) | u8
    token_len | 32-byte inventory digest | token bytes | u64 generation."""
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


def sign_record(record: bytes, ed_priv, ed_pub: bytes, pq_priv, pq_pub: bytes) -> bytes:
    """Signs the record into an IOSQ hybrid envelope with both keys, using
    tools/interos.py's own envelope writer so the journey signs exactly the
    format the kernel parses."""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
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
    return interos._signature_envelope_bytes(record_digest, [
        (interos.ENVELOPE_ALGORITHM_ED25519, ed_key_id, ed_sig),
        (interos.ENVELOPE_ALGORITHM_MLDSA65, pq_key_id, pq_sig),
    ])


# ---------------------------------------------------------------------------
# Guest session (the crash-window journey's mechanics).
# ---------------------------------------------------------------------------


class Guest:
    def __init__(self, kernel_img: str, data_disk: str, log_name: str):
        self.kernel_img = kernel_img
        self.data_disk = data_disk
        self.log_name = log_name
        self.ser_port = get_free_port()
        self.mon_port = get_free_port()
        self.proc = None
        self.ser = None
        self.reader = None

    def start(self, boot_marker=PID1_MARKER, boot_timeout=BOOT_DONE_TIMEOUT):
        qemu = find_qemu()
        require(qemu is not None, "qemu-system-aarch64 not found")
        # Flat Image, never the ELF (ELF boot loses the DTB). The data drive
        # is the run's OWN fresh scratch file, writable so the journey's
        # reboots share durable state. The canonical master image is not
        # attached.
        args = [
            qemu, "-M", "virt", "-cpu", "cortex-a53", "-m", "1024M", "-smp", "1",
            "-kernel", self.kernel_img,
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad,cache=directsync",
            "-device", "virtio-blk-device,drive=datad",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={self.ser_port},server=on,wait=off,logfile={os.path.join(WORK, 'serial_full_' + self.log_name)}",
            "-serial", "chardev:ser0",
            "-chardev", f"socket,id=mon0,host=127.0.0.1,port={self.mon_port},server=on,wait=off",
            "-mon", "chardev=mon0,mode=readline", "-no-reboot",
        ]
        kill_proc_on_port(self.ser_port)
        kill_proc_on_port(self.mon_port)
        time.sleep(0.5)
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(0.5)
        self.ser = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.ser.settimeout(5.0)
        for _ in range(60):
            try:
                self.ser.connect(("127.0.0.1", self.ser_port))
                break
            except OSError:
                if self.proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                time.sleep(0.5)
        else:
            raise AssertionError("could not connect to the guest serial socket")
        self.ser.settimeout(0.5)
        self.reader = SerialReader(self.ser)
        if boot_marker is not None:
            if not self.reader.wait_for(boot_marker, timeout=boot_timeout):
                self.reader.drain_for(3.0)
                raise AssertionError(
                    f"guest did not reach {boot_marker!r}; captured tail: "
                    f"{self.reader.captured_logs[-5:]}"
                )
            self.reader.drain_for(2.0)
        return self

    def send(self, line):
        self.reader.send(line + "\n")

    def ask(self, line, needle, timeout=VERB_TIMEOUT):
        """Sends one verb line and waits for the reply containing `needle`.
        Returns the guest lines observed since the verb was sent."""
        start = len(self.reader.captured_logs)
        self.send(line)
        if not self.reader.wait_for(needle, timeout=timeout):
            tail = self.reader.captured_logs[start:][-5:]
            raise AssertionError(f"verb {line.split(' ')[0]!r} never answered {needle!r}; tail: {tail}")
        # The reply marker may share a line with neighbours; return everything
        # from the send point so callers can match precisely.
        return self.reader.captured_logs[start:]

    def wait_line(self, needle, timeout=VERB_TIMEOUT):
        """Waits for `needle` and returns the first matching line."""
        if not self.reader.wait_for(needle, timeout=timeout):
            return None
        for line in self.reader.captured_logs:
            if needle in line:
                return line
        return None

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def logs(self):
        return list(self.reader.captured_logs)


def full_log_text(guest):
    path = os.path.join(WORK, "serial_full_" + guest.log_name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def provision_update_roots(guest, ed_pub: bytes, pq_pub: bytes):
    """Provisions the classical update publisher key and the update-domain
    post-quantum root, exactly the way the x86 journey does."""
    answer = guest.ask(f"OTA_TRUST {ed_pub.hex()}", "[OTA_HOST] TRUST")
    require(any("TRUSTED" in line for line in answer), f"the classical update trust root was refused: {answer}")
    log(f"  [OK] {[line for line in answer if 'TRUSTED' in line][0].strip()}")

    answer = guest.ask(
        f"PQ_TRUST_BEGIN UPDATE MLDSA65 {PQ_PUBLISHER}", "[PQ_HOST]"
    )
    require(any("READY" in line for line in answer), f"the post-quantum transfer was refused: {answer}")
    log(f"  [OK] {[line for line in answer if 'READY' in line][0].strip()}")
    for offset in range(0, len(pq_pub), 24):
        chunk = pq_pub[offset:offset + 24].hex()
        guest.ask(f"PQ_TRUST_CHUNK {offset} {chunk}", "[PQ_HOST] CHUNK")
    answer = guest.ask("PQ_TRUST_COMMIT", "[PQ_HOST]")
    require(any("TRUSTED" in line for line in answer), f"the post-quantum root was refused: {answer}")
    log(f"  [OK] {[line for line in answer if 'TRUSTED' in line][0].strip()}")
    floor = guest.wait_line("[PQ_HOST] POLICY_FLOOR", timeout=VERB_TIMEOUT)
    require(floor is not None and "admission=hybrid" in floor,
            f"provisioning did not ratchet the floor: {floor}")
    log(f"  [OK] {floor.strip()}")


def upload_boot_meta(guest, slot: str, data: bytes):
    """Uploads one boot-integrity provisioning file through the BOOT_META
    verbs; returns the device's WRITTEN reply, whose sha256 the caller
    compares against the bytes it signed."""
    answer = guest.ask(
        f"BOOT_META_BEGIN {slot} {len(data)}", "[BOOT_META] READY"
    )
    require(
        any(f"slot={slot}" in line for line in answer),
        f"the upload slot was refused: {answer}",
    )
    # The console line buffer is 128 bytes and the chunk verb accepts 48 hex
    # characters, so a file arrives in 24-byte chunks (the PQ_TRUST pattern).
    for offset in range(0, len(data), 24):
        chunk = data[offset:offset + 24].hex()
        guest.ask(f"BOOT_META_CHUNK {offset} {chunk}", "[BOOT_META] CHUNK")
    answer = guest.ask("BOOT_META_COMMIT", "[BOOT_META]")
    written = [line for line in answer if "WRITTEN" in line]
    require(written, f"the commit was refused: {answer}")
    written_sha = re.search(r"sha256=([0-9a-f]{64})", written[0])
    require(written_sha is not None, f"the WRITTEN reply carries no digest: {answer}")
    require(
        written_sha.group(1) == hashlib.sha256(data).hexdigest(),
        f"the device wrote bytes whose digest is not the one uploaded: {answer}",
    )
    log(f"  [OK] {written[0].strip()}")
    return written[0]


def collect(lines, marker):
    return [line.strip() for line in lines if marker in line]


def wait_for_halt(guest, what):
    """Waits for the refusal to be followed by the panic banner, then proves
    the guest is halted (silent) and PID 1 never came up."""
    banner = guest.wait_line(PANIC_BANNER, timeout=60.0)
    require(banner is not None, f"{what}: the refusal was not followed by the panic banner")
    time.sleep(HALT_SETTLE_SECONDS)
    guest.reader.drain_for(2.0)
    hits = collect(guest.logs(), PID1_MARKER)
    require(not hits, f"{what}: PID 1 came up on a refused boot: {hits[:2]}")
    log(f"  [OBS] panic banner observed; guest halted, PID 1 never spawned ({what})")


def main():
    os.makedirs(WORK, exist_ok=True)
    log("=" * 72)
    log("  InterOS Core -- Live QEMU Signed Boot-Integrity Metadata Journey (AArch64, F6)")
    log("=" * 72)
    try:
        require_image()
    except AssertionError as exc:
        log(f"[BLOCKED] {exc}")
        return 2
    log(f"QEMU: {find_qemu()}")

    log("Deriving host-side test keys ...")
    ed_priv, ed_pub, pq_priv, pq_pub = derive_keys()
    log(f"  [OK] Ed25519 publisher key: {ed_pub.hex()}")
    log(f"  [OK] ML-DSA-65 root (1952 bytes), key_id={hashlib.sha256(pq_pub).hexdigest()}")
    armed = armed_inventory_digest()
    log(f"  [OK] precomputed armed inventory digest (2 objects): {armed.hex()}")

    disk_a = os.path.join(WORK, f"data-gen-{os.getpid()}.img")
    disk_b = os.path.join(WORK, f"data-tamper-{os.getpid()}.img")
    for disk in (disk_a, disk_b):
        with open(disk, "wb") as handle:
            handle.truncate(512 * 1024 * 1024)

    record = build_record(armed, "verified", 1)
    envelope = sign_record(record, ed_priv, ed_pub, pq_priv, pq_pub)
    older = build_record(armed, "verified", 0)
    older_envelope = sign_record(older, ed_priv, ed_pub, pq_priv, pq_pub)
    # The tamper: flip one byte of the generation field AFTER signing; the
    # record still parses, so the refusal must come from the SIGNATURE (the
    # envelope names the untampered payload). The envelope is left as it was.
    token_len = record[3]
    tampered = bytearray(record)
    tampered[36 + token_len] ^= 0x01
    tampered = bytes(tampered)
    require(tampered != record, "the tamper did not change the record")

    guest = None
    try:
        # ------------------------------------------------------------------
        log("\n--- [BOOT 1] Fresh disk: absent metadata, provision roots, upload the pair ---")
        guest = Guest(DEBUG_IMG, disk_a, "boot1.log")
        guest.start()
        logs = full_log_text(guest) or "\n".join(guest.logs())
        absent = collect(guest.logs(), ABSENT_MARKER) or collect(logs.splitlines(), ABSENT_MARKER)
        require(absent, f"boot 1 did not report the absent-metadata state")
        require(any("both files are absent" in line for line in absent),
                f"boot 1's absent line does not say both files are absent: {absent}")
        log(f"  [OBS] {absent[0].strip()}")
        armed_line = collect(guest.logs(), ARMED_MARKER)
        require(armed_line, f"boot 1 did not arm the 2-object inventory: {guest.logs()[-20:]}")
        log(f"  [OBS] {armed_line[0].strip()}")

        provision_update_roots(guest, ed_pub, pq_pub)
        upload_boot_meta(guest, "record", record)
        upload_boot_meta(guest, "envelope", envelope)
        guest.stop()
        guest = None

        # ------------------------------------------------------------------
        log("\n--- [BOOT 2] Same disk: signatures verify, empty floor accepts, inventory binds (2 objects), floor ratchets ---")
        guest = Guest(DEBUG_IMG, disk_a, "boot2.log")
        guest.start()
        logs = full_log_text(guest) or "\n".join(guest.logs())
        lines = logs.splitlines()
        verified = collect(lines, VERIFIED_MARKER)
        require(verified, "boot 2 did not verify the signed metadata")
        require(any("generation=1" in line for line in verified),
                f"boot 2 did not report generation 1: {verified}")
        require(any("protection=hybrid classical and post-quantum" in line for line in verified),
                f"boot 2 did not report hybrid protection: {verified}")
        log(f"  [OBS] {verified[0].strip()}")
        require(collect(lines, FLOOR_EMPTY_MARKER),
                f"boot 2 did not accept against the empty floor: {lines[-40:]}")
        bind = collect(lines, BIND_MATCH_MARKER)
        require(bind, f"boot 2 did not bind the signed inventory digest: {lines[-40:]}")
        log(f"  [OBS] {bind[0].strip()}")
        require(collect(lines, FLOOR_RATCHETED_MARKER),
                f"boot 2 did not ratchet the floor none -> 1: {lines[-40:]}")
        log("  [OBS] floor ratcheted none -> 1 (journal kind 12, IOBG)")
        guest.stop()
        guest = None

        # ------------------------------------------------------------------
        log("\n--- [BOOT 3] Reboot: the EQUAL generation is accepted against the anchored floor 1 ---")
        guest = Guest(DEBUG_IMG, disk_a, "boot3.log")
        guest.start()
        logs = full_log_text(guest) or "\n".join(guest.logs())
        lines = logs.splitlines()
        verified = collect(lines, VERIFIED_MARKER)
        require(verified and any("generation=1" in line for line in verified),
                f"boot 3 did not re-verify generation 1: {verified}")
        floor = collect(lines, FLOOR_ACCEPTED_MARKER)
        require(floor, f"boot 3 did not accept the equal generation against the floor: {lines[-40:]}")
        log(f"  [OBS] {floor[0].strip()}")
        require(collect(lines, BIND_MATCH_MARKER), "boot 3 did not bind again")
        require(collect(lines, FLOOR_UNCHANGED_MARKER),
                f"boot 3 did not report the floor unchanged: {lines[-40:]}")
        log("  [OBS] floor unchanged at 1 (the floor only moves upward)")
        # Now stage the replay: upload the OLDER, validly-signed pair.
        upload_boot_meta(guest, "record", older)
        upload_boot_meta(guest, "envelope", older_envelope)
        guest.stop()
        guest = None

        # ------------------------------------------------------------------
        log("\n--- [BOOT 4] Replayed generation 0: REFUSED, panic, halt, no PID 1 ---")
        guest = Guest(DEBUG_IMG, disk_a, "boot4.log")
        guest.start(boot_marker=None)
        refusal = guest.wait_line(REPLAY_REFUSED_MARKER, timeout=BOOT_DONE_TIMEOUT)
        require(refusal is not None,
                f"boot 4 did not refuse the replayed generation: {guest.logs()[-20:]}")
        log(f"  [OBS] {refusal.strip()}")
        wait_for_halt(guest, "boot 4 (replayed generation)")
        guest.stop()
        guest = None

        # ------------------------------------------------------------------
        log("\n--- [BOOT 1b] Second fresh disk: tampered pair uploaded (record byte flipped after signing) ---")
        guest = Guest(DEBUG_IMG, disk_b, "boot1b.log")
        guest.start()
        logs = full_log_text(guest) or "\n".join(guest.logs())
        absent = collect(guest.logs(), ABSENT_MARKER) or collect(logs.splitlines(), ABSENT_MARKER)
        require(absent, "boot 1b did not report the absent-metadata state")
        log(f"  [OBS] {absent[0].strip()}")
        provision_update_roots(guest, ed_pub, pq_pub)
        upload_boot_meta(guest, "record", tampered)
        upload_boot_meta(guest, "envelope", envelope)
        guest.stop()
        guest = None

        # ------------------------------------------------------------------
        log("\n--- [BOOT 2b] Tampered pair: the SIGNATURE refuses, panic, halt, no PID 1 ---")
        guest = Guest(DEBUG_IMG, disk_b, "boot2b.log")
        guest.start(boot_marker=None)
        refusal = guest.wait_line(INVALID_REFUSED_MARKER, timeout=BOOT_DONE_TIMEOUT)
        require(refusal is not None,
                f"boot 2b did not refuse the tampered pair: {guest.logs()[-20:]}")
        require("present but invalid" in refusal,
                f"boot 2b's refusal does not say the metadata is present but invalid: {refusal}")
        require(INVALID_REASON_MARKER in refusal,
                f"boot 2b's refusal does not name the broken binding: {refusal}")
        log(f"  [OBS] {refusal.strip()}")
        wait_for_halt(guest, "boot 2b (tampered pair)")
        guest.stop()
        guest = None
    except AssertionError as exc:
        log(f"\n[FAIL] {exc}")
        if guest is not None:
            guest.stop()
        for disk in (disk_a, disk_b):
            try:
                os.unlink(disk)
            except OSError:
                pass
        return 1
    finally:
        # Hermetic exit: the scratch disks carry this journey's trust roots
        # and metadata, and nothing else may inherit them.
        for disk in (disk_a, disk_b):
            try:
                os.unlink(disk)
                log(f"[CLEANUP] deleted scratch disk {os.path.basename(disk)}")
            except OSError:
                pass

    log("\n" + "=" * 72)
    log("  Signed Boot-Integrity Metadata Journey (AArch64, F6): PASS")
    log("  Observed: absent->provision->verified->bind(2 objects)->ratchet->")
    log("            equal-accept->replay-refuse->halt, and the tamper refused")
    log("            by the signature on a second disk.")
    log("  NOT claimed: hardware secure boot, measured boot. The generation")
    log("  floor is a keyed-MAC journal record (kind 12): software-trusted.")
    log("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())