#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Workstream A adversarial QEMU battery: the signed-package admission boundary.

WHAT THIS IS
    Workstream A ("Signed update security") requires adversarial tests for the
    complete signed package path: invalid signatures, modified payloads, wrong
    signing keys, malformed manifests, replayed packages and interrupted
    updates, plus fail-closed edge cases and honest refusals. This script is
    the admission-boundary half of that scope. Replay and interrupted-update
    coverage are separate and are NOT exercised by this script, so a PASS here
    is not replay coverage.

    Every case drives the REAL kernel over the REAL COM1 console of a booted
    x86_64 guest -- the same RAPP_TRUST / RAPP_STAGE* / RAPP_COMMIT verbs the
    owner's host uses -- with genuinely Ed25519-signed RAPP v2 containers built
    by this script, then tampered or malformed in one specific way. Each case
    pins the exact refusal the kernel must emit and asserts the refusal left
    the device state untouched (STUDIO_PKG_LIST is the authoritative registry
    view; staging never touches it, and a refused commit must never install).

WHAT IT PROVES (on the debug-control-plane acceptance image)
    * A trusted publisher's channel works (RAPP_TRUST positive control), so a
      later refusal is the kernel deciding, not a dead console.
    * Invalid trust provisioning is refused by name (missing publisher, bad key
      dimensions, non-hex key, system publisher identity).
    * Forged / tampered containers are refused with the SPECIFIC fault:
      SignatureInvalid (signature byte, signed-manifest byte), DigestMismatch
      (payload byte), PublisherUntrusted (authentic signature by an untrusted
      key), InvalidMagic, UnsupportedVersion, UnsupportedArch,
      InvalidPublisherKey, TooManyCapabilities, UnknownCapability,
      PayloadOverflow (truncation and oversized length field), and the stage-id
      vs container-id mismatch.
    * Zero ambient authority: a trusted third-party publisher declaring a
      platform-gated capability (41, package.install) is refused at staging.
    * The empty-payload container is refused by the install path (legacy
      commit). NOTE: the staging path is observed to accept it as an inert
      artifact -- an asymmetry with the staging design intent ("the device
      should not show a row that verifies fine and then fails the install")
      that this script records but does NOT endorse; reported to the parent.
    * The transfer state machine refuses malformed chunk protocol input (no
      transfer, odd/oversized/non-hex chunks, out-of-bounds offsets, incomplete
      transfers, id path traversal, zero/oversized lengths) and every refusal
      leaves the guest serving.
    * RESURRECTION: after the whole refusal battery, a fully valid package
      still stages cleanly -- no refusal poisoned the transfer state.
    * Uninstalling an id that is not installed fails honestly (UNINSTALL_FAILED),
      never a fake success.

    And on the PRODUCTION image (target/inter-os-bios.img, debug-control-plane
    OFF):
    * RAPP_TRUST mints nothing (no TRUSTED reply -- the verb is compiled out).
    * RAPP_STAGE / RAPP_STAGE_CHUNK / RAPP_STAGE_COMMIT / RAPP_COMMIT /
      RAPP_UNINSTALL are refused by name.
    * Malformed and oversized console input (including a 600-char line past the
      512-byte line buffer) does not wedge the guest: STUDIO_PKG_LIST still
      answers, no panic markers appear, nothing installed or staged.

WHAT IT DOES NOT PROVE
    * Hardware power-cut durability (that is the sibling script's simulated
      interruption, itself a QEMU-level simulation, not a hardware proof).
    * The app-driven install journey (verify_agent_store_update_uninstall.py
      owns that slice) and hardware-verified signing (host Ed25519 keys
      trusted out-of-band over RAPP_TRUST, exactly as the sibling journeys do).
    * v3/v4/v5 container shapes: this battery pins the v2 shape the Agent
      Store supply path emits; the v3/v4/v5 parser shapes are pinned by the
      in-kernel adversarial parser suite (kernel/src/package/rapp.rs,
      Workstream C/G2) and tests/test_parser_fuzz_contract.py.

IMAGE POLICY (platform truth)
    Both images are consumed AS BUILT; this gate never rebuilds. A missing or
    stale image (older than any kernel source under test) is BLOCKED (exit 2)
    with the exact rebuild command -- a stale image would verify a previous
    build, and rebuilding here could mix uncommitted work into the image.
    Both drives are snapshotted (snapshot=on) and the data drive is a fresh
    scratch file per phase: target/inter-os-data-master.img is never attached,
    let alone written.

LABELS
    QEMU-verified (simulated guest, real kernel): everything below runs on
    qemu-system-x86_64 against target/inter-os-bios-tls-dev.img (debug) and
    target/inter-os-bios.img (production). Source-only claims are labelled as
    such in the sibling reports; nothing here is source-only.

RUN
    python tests/verify_signed_package_adversarial.py

    Exit codes: 0 = every case passed, 1 = at least one case failed,
    2 = blocked (missing/stale image, missing QEMU).
"""

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from test_interactive_lifecycle import (  # noqa: E402
    SerialReader,
    find_qemu,
    get_free_port,
    kill_proc_on_port,
    take_screendump,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_IMG = os.path.join(ROOT, "target", "verify", "e2e_acceptance", "inter-os-bios-tls-dev.img")
PROD_IMG = os.path.join(ROOT, "target", "inter-os-bios.img")
OUT_DIR = os.path.abspath(os.path.join("target", "verify_signed_package_adversarial"))

DEBUG_REBUILD = "set INTEROS_DEBUG_CONTROL_PLANE=1 && python tools/interos.py build acceptance_dev"
PROD_REBUILD = "python tools/interos.py build demo"

# Kernel sources whose edits must be inside the image before it is booted.
SOURCES = [
    os.path.join(ROOT, "kernel", "src", "package", "rapp.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "registry.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "revocation.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "store.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "transaction.rs"),
    os.path.join(ROOT, "kernel", "src", "package", "dependency.rs"),
    os.path.join(ROOT, "kernel", "src", "serial.rs"),
    os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"),
    os.path.join(ROOT, "kernel", "src", "fs", "vfs.rs"),
    os.path.join(ROOT, "kernel", "src", "main.rs"),
    os.path.join(ROOT, "kernel", "src", "crypto", "sha256.rs"),
    os.path.join(ROOT, "kernel", "src", "crypto", "signature_envelope.rs"),
    os.path.join(ROOT, "kernel", "Cargo.toml"),
    os.path.join(ROOT, "Cargo.lock"),
    os.path.join(ROOT, "kernel", "Cargo.lock"),
    os.path.join(ROOT, "tools", "interos.py"),
]

SIG_OFFSET = 0x70
SIG_END = 0xB0
MAX_BLOB_SIZE = 60000  # kernel/src/package/store.rs MAX_BLOB_SIZE

# Panic-signature markers (the same keywords the boot gate watches for).
PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault", "[DOUBLE FAULT]", "TRIPLE FAULT")

# Exact refusal lines the kernel must emit (kernel/src/serial.rs).
R_STAGE_REJECT_VERIF = "[RAPP_STAGE] REJECT verification failed: "
R_STAGE_NO_TRANSFER = "[RAPP_STAGE] REJECT no transfer"
R_STAGE_INCOMPLETE = "[RAPP_STAGE] REJECT incomplete transfer"
R_STAGE_CHUNK_BOUNDS = "[RAPP_STAGE] REJECT chunk bounds"
R_STAGE_CHUNK = "[RAPP_STAGE] REJECT chunk"
R_STAGE_HEX = "[RAPP_STAGE] REJECT hex"
R_STAGE_DIMS = "[RAPP_STAGE] REJECT invalid package dimensions"
R_STAGE_ID_MISMATCH = "[RAPP_STAGE] REJECT package id mismatch"
R_STAGE_PLATFORM = "[RAPP_STAGE] REJECT manifest requires a platform publisher"
R_HOST_NO_TRANSFER = "[RAPP_HOST] REJECT no transfer"
R_HOST_DIMS = "[RAPP_HOST] REJECT invalid package dimensions"
R_HOST_EMPTY_PAYLOAD = "[RAPP_HOST] REJECT empty payload"
R_HOST_LEGACY_REJECT = "[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature"
R_HOST_UNINSTALL_REJECT = "[RAPP_HOST] REJECT uninstall: production uninstall control requires the debug-control-plane feature"
R_STAGE_PROD_REJECT = "[RAPP_STAGE] REJECT production staging requires the debug-control-plane feature"
R_STAGE_CHUNK_PROD_REJECT = "[RAPP_STAGE] REJECT production chunk upload requires the debug-control-plane feature"
R_STAGE_COMMIT_PROD_REJECT = "[RAPP_STAGE] REJECT production stage commit requires the debug-control-plane feature"
R_HOST_TRUST_DIMS = "[RAPP_HOST] REJECT trust key dimensions"
R_HOST_TRUST_HEX = "[RAPP_HOST] REJECT trust hex"
R_HOST_TRUST_PUB_MISSING = "[RAPP_HOST] REJECT trust publisher missing"
R_HOST_TRUST_SYSTEM = "[RAPP_HOST] REJECT system publisher cannot be provisioned via serial"


# ---------------------------------------------------------------------------
# Container building (the layout kernel/src/package/rapp.rs parse_rapp reads)
# ---------------------------------------------------------------------------

def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_rapp(package_id, version, priv, *, arch=0, caps=(15,),
              payload=b"\x7fELF_PROBE_SIGNED", fmt=2, magic=b"RAPP",
              cap_count=None, payload_len_field=None, zero_pubkey=False):
    """Build a RAPP v2 container signed exactly the way the production tool
    signs: the canonical message is the container with the 64-byte signature
    field zeroed (canonical_signed_message in rapp.rs). Every adversarial case
    starts from a genuinely authentic container and then changes ONE thing, so
    a refusal can only be the kernel deciding, never a builder artefact.

    The keyword overrides exist for the malformed-manifest cases; a container
    built with them is deliberately NOT authentic where that is the point
    (bad magic, lying length fields), and the case docstrings say so.
    """
    pub = pub_of(priv)
    pkg = bytearray()
    pkg += magic                                    # 0x00 magic
    pkg += fmt.to_bytes(2, "little")                # 0x04 format version
    pkg += arch.to_bytes(2, "little")               # 0x06 arch (0=x86_64)
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]  # 0x08 id
    pkg += b"\0" * 32 if zero_pubkey else pub       # 0x28 publisher key
    for part in version:                            # 0x48 version triple
        pkg += part.to_bytes(2, "little")
    cc = len(caps) if cap_count is None else cap_count
    pkg += cc.to_bytes(2, "little")                 # 0x4E capability count
    pkg += hashlib.sha256(payload).digest()         # 0x50 payload digest
    pkg += b"\0" * 64                               # 0x70 signature field
    pl = len(payload) if payload_len_field is None else payload_len_field
    pkg += pl.to_bytes(4, "little")                 # 0xB0 payload length
    for c in caps:                                  # 0xB4 capability table
        pkg += c.to_bytes(2, "little")
    pkg += payload
    sig = priv.sign(bytes(pkg))                     # over the zeroed-sig bytes
    pkg[SIG_OFFSET:SIG_END] = sig
    return bytes(pkg)


def flip(data, offset, mask=0xFF):
    out = bytearray(data)
    out[offset] ^= mask
    return bytes(out)


# ---------------------------------------------------------------------------
# QEMU / serial helpers
# ---------------------------------------------------------------------------

def require_image(path, rebuild_cmd):
    """Refuse a missing or stale image instead of testing a previous build."""
    if not os.path.isfile(path):
        print(f"[ADV] BLOCKED: boot image missing: {path}")
        print(f"[ADV]        build it with: {rebuild_cmd}")
        sys.exit(2)
    img_mtime = os.path.getmtime(path)
    newer = sorted(
        (os.path.getmtime(s), s) for s in SOURCES if os.path.isfile(s)
    )
    stale = [p for m, p in newer if m > img_mtime]
    if stale:
        newest = max(newer)[1]
        print(f"[ADV] BLOCKED: {os.path.relpath(path, ROOT)} is older than "
              f"{len(stale)} kernel sources under test (newest: {newest}).")
        print("[ADV]        Booting it would verify a previous build, and this gate")
        print("[ADV]        never rebuilds (a rebuild could mix uncommitted work in).")
        print(f"[ADV]        Rebuild deliberately with: {rebuild_cmd}")
        sys.exit(2)
    print(f"[ADV] image freshness OK: {os.path.relpath(path, ROOT)}")


def boot(image, data_disk, ser_port, mon_port, boot_timeout=240.0):
    qemu = find_qemu("qemu-system-x86_64.exe")
    if not os.path.exists(qemu) and not shutil.which(qemu):
        print("[ADV] BLOCKED: qemu-system-x86_64 not found (PATH, QEMU_PATH, "
              "~/qemu, C:\\Program Files\\qemu, C:\\qemu).")
        sys.exit(2)
    args = [
        qemu, "-machine", "q35", "-cpu", "qemu64,+rdrand",
        "-device", "piix3-ide,id=ide",
        # WHY snapshot=on on both drives: the boot image is never written, and
        # the data drive is a scratch file for this run, so nothing this guest
        # does can reach the canonical master image (which is not attached).
        "-drive", f"file={image},format=raw,if=none,id=bootd,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1",
        "-drive", f"file={data_disk},format=raw,if=none,id=datad,snapshot=on",
        "-device", "ide-hd,bus=ide.0,unit=1,drive=datad",
        "-m", "1024M", "-display", "none",
        "-chardev", f"socket,id=ser0,host=127.0.0.1,port={ser_port},server=on,wait=off",
        "-serial", "chardev:ser0",
        "-chardev", f"socket,id=mon0,host=127.0.0.1,port={mon_port},server=on,wait=off",
        "-mon", "chardev=mon0,mode=readline", "-no-reboot",
    ]
    kill_proc_on_port(ser_port)
    kill_proc_on_port(mon_port)
    time.sleep(0.5)
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(0.5)

    def connect(port, attempts=60):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        for _ in range(attempts):
            try:
                sock.connect(("127.0.0.1", port))
                sock.settimeout(0.5)
                return sock
            except OSError:
                if proc.poll() is not None:
                    raise AssertionError("QEMU exited during boot")
                time.sleep(0.5)
        sock.close()
        raise AssertionError(f"could not connect to QEMU socket on port {port}")

    try:
        ser = connect(ser_port)
        mon = connect(mon_port)
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        raise
    reader = SerialReader(ser)
    if not reader.wait_for("[LAUNCHER USERSPACE] Live launcher online", timeout=boot_timeout):
        reader.drain_for(3.0)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        ser.close()
        mon.close()
        raise AssertionError("guest did not reach the live-launcher prompt")
    reader.drain_for(2.0)
    return proc, ser, mon, reader


def shutdown(proc, ser, mon, reader, log_name):
    try:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    except Exception:
        pass
    for s in (ser, mon):
        try:
            s.close()
        except Exception:
            pass
    path = os.path.join(OUT_DIR, log_name)
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write("\n".join(reader.captured_logs) + "\n")
    print(f"[ADV] serial log: {path}")


def ppm_geometry(path):
    """(width, height) of a P6 PPM header, or None."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
        if not head.startswith(b"P6"):
            return None
        fields = []
        i = 0
        while len(fields) < 3:
            while i < len(head) and head[i:i + 1].isspace():
                i += 1
            j = i
            while j < len(head) and not head[j:j + 1].isspace():
                j += 1
            fields.append(head[i:j])
            i = j
        return int(fields[1]), int(fields[2])
    except (OSError, ValueError):
        return None


def studio_rows(reader, timeout=25.0):
    """Registry view via the studio channel: [(id, version, state), ...]."""
    start = len(reader.captured_logs)
    reader.send("STUDIO_PKG_LIST\n")
    if not reader.wait_for("[STUDIO_PKG] END", timeout=timeout):
        return None
    rows = []
    for line in reader.captured_logs[start:]:
        if "[STUDIO_PKG] id=" not in line or " version=" not in line or " state=" not in line:
            continue
        try:
            pkg_id = line.split("[STUDIO_PKG] id=", 1)[1].split(" ", 1)[0]
            version = line.split("version=", 1)[1].split(" ", 1)[0]
            state = line.split("state=", 1)[1].split()[0].rstrip("]")
            rows.append((pkg_id, version, state))
        except (IndexError, ValueError):
            continue
    return rows


# ---------------------------------------------------------------------------
# Serial verb flows
# ---------------------------------------------------------------------------

def stage_open(reader, pid, nbytes):
    reader.send(f"RAPP_STAGE {pid} {nbytes}\n")
    return reader.wait_for(f"READY package={pid}", timeout=25.0)


def stage_chunks(reader, pkg, start=0, count=None):
    end = len(pkg) if count is None else start + count
    for off in range(start, end, 24):
        c = pkg[off:off + 24]
        reader.send(f"RAPP_STAGE_CHUNK {off} {c.hex()}\n")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
            return False
    return True


def stage_commit(reader):
    reader.send("RAPP_STAGE_COMMIT\n")


def legacy_install(reader, pid, pkg):
    reader.send(f"RAPP_BEGIN {pid} {len(pkg)}\n")
    if not reader.wait_for(f"READY package={pid}", timeout=25.0):
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        reader.send(f"RAPP_CHUNK {off} {c.hex()}\n")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=25.0):
            return False
    reader.send("RAPP_COMMIT\n")
    return True


def trust(reader, key_hex, publisher):
    reader.send(f"RAPP_TRUST {key_hex} {publisher}\n")


class Battery:
    def __init__(self):
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"[ADV] PASS: {msg}", flush=True)
        else:
            print(f"[ADV] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond

    def expect(self, reader, needle, msg, timeout=25.0):
        """Wait for a refusal line that MUST arrive (a fake success would
        never produce it, and the wait bounds the case instead of hanging)."""
        ok = reader.wait_for(needle, timeout=timeout)
        return self.check(ok, msg + f" (expected {needle!r})")

    def window(self, reader, seconds=4.0):
        """Observe the guest for a window and return the new log lines."""
        start = len(reader.captured_logs)
        reader.drain_for(seconds)
        return reader.captured_logs[start:]

    def expect_absent(self, reader, needle, msg, seconds=4.0):
        lines = self.window(reader, seconds)
        return self.check(
            not any(needle in l for l in lines),
            msg + f" (no {needle!r} within the window)",
        )


# ---------------------------------------------------------------------------
# Debug-image phase: the admission boundary decides every adversarial shape
# ---------------------------------------------------------------------------

def run_debug_phase(bat, qemu_note):
    print("\n=== [ADV] DEBUG IMAGE: admission-boundary adversarial battery ===")
    data_disk = os.path.join(OUT_DIR, "debug_data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)
    ser_port = get_free_port()
    mon_port = get_free_port()
    proc, ser, mon, reader = boot(DEBUG_IMG, data_disk, ser_port, mon_port)
    key1 = ed25519.Ed25519PrivateKey.generate()
    key2 = ed25519.Ed25519PrivateKey.generate()  # stays untrusted on purpose
    try:
        # -- positive control: the trust channel works -----------------------
        trust(reader, pub_of(key1).hex(), "adv-dev")
        bat.expect(reader, "[RAPP_HOST] TRUSTED publisher=adv-dev",
                   "RAPP_TRUST installs the owner's publisher root (positive control)")

        # -- malformed trust provisioning is refused by name -----------------
        reader.send(f"RAPP_TRUST {pub_of(key1).hex()}\n")
        bat.expect(reader, R_HOST_TRUST_PUB_MISSING, "trust with a key but no publisher refused")
        trust(reader, "00" * 31, "adv-dims")  # 62 hex chars, not 64
        bat.expect(reader, R_HOST_TRUST_DIMS, "trust with a wrong-dimension key refused")
        trust(reader, "zz" * 32, "adv-hex")  # 64 chars, not hex
        bat.expect(reader, R_HOST_TRUST_HEX, "trust with a non-hex key refused")
        trust(reader, pub_of(key1).hex(), "platform")
        bat.expect(reader, R_HOST_TRUST_SYSTEM,
                   "a system publisher identity cannot be provisioned via serial")

        # -- forged / tampered containers: the SPECIFIC fault ----------------
        # Each case stages a full container and commits; the kernel must name
        # the exact RappError and must not stage or install anything.
        sig_flipped = flip(sign_rapp("com.example.adv.sigflip", (1, 0, 0), key1),
                           SIG_OFFSET + 3)
        payload_tampered = flip(sign_rapp("com.example.adv.payload", (1, 0, 0), key1),
                                len(sign_rapp("com.example.adv.payload", (1, 0, 0), key1)) - 1)
        manifest_tampered = flip(sign_rapp("com.example.adv.manifest", (1, 0, 0), key1), 72)
        wrong_key = sign_rapp("com.example.adv.wrongkey", (1, 0, 0), key2)
        bad_magic = sign_rapp("com.example.adv.magic", (1, 0, 0), key1, magic=b"RAXX")
        truncated = sign_rapp("com.example.adv.trunc", (1, 0, 0), key1)[:-10]
        bad_version = sign_rapp("com.example.adv.version", (1, 0, 0), key1, fmt=99)
        bad_arch = sign_rapp("com.example.adv.arch", (1, 0, 0), key1, arch=7)
        lying_cap_count = sign_rapp("com.example.adv.capcount", (1, 0, 0), key1,
                                    cap_count=2000)
        unknown_cap = sign_rapp("com.example.adv.unknowncap", (1, 0, 0), key1, caps=(999,))
        zero_key = sign_rapp("com.example.adv.zerokey", (1, 0, 0), key1, zero_pubkey=True)
        lying_payload_len = sign_rapp("com.example.adv.paylen", (1, 0, 0), key1,
                                      payload_len_field=0xFFFFFFFF)

        cases = [
            ("com.example.adv.sigflip", sig_flipped, "SignatureInvalid",
             "a flipped signature byte is refused as SignatureInvalid"),
            ("com.example.adv.payload", payload_tampered, "DigestMismatch",
             "a flipped payload byte is refused as DigestMismatch (digest before signature)"),
            ("com.example.adv.manifest", manifest_tampered, "SignatureInvalid",
             "a tampered signed-manifest byte is refused as SignatureInvalid"),
            ("com.example.adv.wrongkey", wrong_key, "PublisherUntrusted",
             "an authentic signature by an UNTRUSTED key is refused as PublisherUntrusted"),
            ("com.example.adv.magic", bad_magic, "InvalidMagic",
             "a bad magic is refused as InvalidMagic"),
            ("com.example.adv.trunc", truncated, "PayloadOverflow",
             "a truncated container is refused as PayloadOverflow"),
            ("com.example.adv.version", bad_version, "UnsupportedVersion",
             "an unknown format version is refused as UnsupportedVersion"),
            ("com.example.adv.arch", bad_arch, "UnsupportedArch",
             "an unknown arch field is refused as UnsupportedArch"),
            ("com.example.adv.capcount", lying_cap_count, "TooManyCapabilities",
             "a lying capability count is refused as TooManyCapabilities"),
            ("com.example.adv.unknowncap", unknown_cap, "UnknownCapability",
             "an undeclarable capability id is refused as UnknownCapability"),
            ("com.example.adv.zerokey", zero_key, "InvalidPublisherKey",
             "an all-zero publisher key is refused as InvalidPublisherKey"),
            ("com.example.adv.paylen", lying_payload_len, "PayloadOverflow",
             "an oversized payload length field is refused as PayloadOverflow"),
        ]
        for stage_id, pkg, needle, msg in cases:
            if not stage_open(reader, stage_id, len(pkg)):
                bat.check(False, f"{msg}: RAPP_STAGE never became READY")
                continue
            if not stage_chunks(reader, pkg):
                bat.check(False, f"{msg}: chunk transfer incomplete")
                continue
            stage_commit(reader)
            bat.expect(reader, R_STAGE_REJECT_VERIF + needle, msg)
            bat.expect_absent(reader, f"STAGED id={stage_id} ",
                              f"{msg}: nothing was staged")

        # -- id mismatch: the host-named id is not the container's id --------
        id_a = "com.example.adv.stageid"
        id_b = "com.example.adv.containerid"
        mismatch_pkg = sign_rapp(id_b, (1, 0, 0), key1)
        if stage_open(reader, id_a, len(mismatch_pkg)) and stage_chunks(reader, mismatch_pkg):
            stage_commit(reader)
            bat.expect(reader, R_STAGE_ID_MISMATCH,
                       "a container whose id differs from the staged id is refused")
        else:
            bat.check(False, "id-mismatch case: transfer never completed")

        # -- zero ambient authority: platform-gated capability ---------------
        cap41 = sign_rapp("com.example.adv.cap41", (1, 0, 0), key1, caps=(41,))
        if stage_open(reader, "com.example.adv.cap41", len(cap41)) and stage_chunks(reader, cap41):
            stage_commit(reader)
            bat.expect(reader, R_STAGE_PLATFORM,
                       "a third-party publisher declaring capability 41 (package.install) "
                       "is refused by the platform-publisher gate")
        else:
            bat.check(False, "cap-41 case: transfer never completed")

        # -- empty payload: staging AND install must both refuse (fail-closed) -----
        empty_pkg = sign_rapp("com.example.adv.empty", (1, 0, 0), key1, payload=b"")
        if stage_open(reader, "com.example.adv.empty", len(empty_pkg)) and stage_chunks(reader, empty_pkg):
            stage_commit(reader)
            bat.expect(reader, "[RAPP_STAGE] REJECT empty payload",
                       "staging refuses an empty-payload container (matches the install gate)")
        else:
            bat.check(False, "empty-payload staging case: transfer never completed")
        reader.send("RAPP_BEGIN com.example.adv.empty " + str(len(empty_pkg)) + "\n")
        if reader.wait_for("READY package=com.example.adv.empty", timeout=25.0):
            for off in range(0, len(empty_pkg), 24):
                c = empty_pkg[off:off + 24]
                reader.send(f"RAPP_CHUNK {off} {c.hex()}\n")
                reader.wait_for(f"CHUNK offset={off}", timeout=25.0)
            reader.send("RAPP_COMMIT\n")
            bat.expect(reader, R_HOST_EMPTY_PAYLOAD,
                       "the install path refuses an empty-payload container")
        else:
            bat.check(False, "empty-payload legacy case: RAPP_BEGIN never became READY")

        # -- transfer state-machine abuse (order keeps state clean) ----------
        reader.send("RAPP_STAGE_CHUNK 0 41\n")  # no transfer open
        bat.expect(reader, R_STAGE_NO_TRANSFER, "a chunk with no open transfer is refused")

        oob_pid = "com.example.adv.oob"
        if stage_open(reader, oob_pid, 100):
            reader.send(f"RAPP_STAGE_CHUNK 96 {'41' * 12}\n")  # 96+12 > 100
            bat.expect(reader, R_STAGE_CHUNK_BOUNDS, "an out-of-bounds chunk offset is refused")
            reader.send("RAPP_STAGE_CHUNK 0 41f\n")  # odd hex length
            bat.expect(reader, R_STAGE_CHUNK, "an odd-length chunk is refused")
            reader.send("RAPP_STAGE_CHUNK 0 zz\n")  # non-hex characters
            bat.expect(reader, R_STAGE_HEX, "a non-hex chunk is refused")
            reader.send(f"RAPP_STAGE_CHUNK 0 {'41' * 25}\n")  # 50 hex > 48
            bat.expect(reader, R_STAGE_CHUNK, "an oversized chunk is refused")
            stage_commit(reader)
            bat.expect(reader, R_STAGE_INCOMPLETE,
                       "committing an incomplete transfer is refused (and consumes it)")
        else:
            bat.check(False, "chunk-abuse case: RAPP_STAGE never became READY")

        stage_commit(reader)  # the previous commit consumed the transfer
        bat.expect(reader, R_STAGE_NO_TRANSFER,
                   "a second commit with no transfer is refused")

        # WHY no empty-id case: the line parser splits on ASCII whitespace, so
        # an empty field can never reach the id check -- the kernel's own
        # is_empty() guard is unreachable from this channel (defence in depth,
        # pinned by the Rust unit suite instead).
        for bad_id in ("com.example.adv..trav", "com/example/adv", "com\\example\\adv"):
            reader.send(f"RAPP_STAGE {bad_id} 100\n")
            bat.expect(reader, R_STAGE_DIMS,
                       f"a stage id {bad_id!r} (traversal/separator) is refused")
        reader.send("RAPP_STAGE com.example.adv.zerolen 0\n")
        bat.expect(reader, R_STAGE_DIMS, "a zero-length stage is refused")
        reader.send(f"RAPP_STAGE com.example.adv.big {MAX_BLOB_SIZE + 1}\n")
        bat.expect(reader, R_STAGE_DIMS, "an over-bound stage length is refused")

        reader.send("RAPP_CHUNK 0 41\n")  # legacy path, no transfer open
        bat.expect(reader, R_HOST_NO_TRANSFER, "a legacy chunk with no transfer is refused")
        reader.send("RAPP_BEGIN com.example.adv.legacy0 0\n")
        bat.expect(reader, R_HOST_DIMS, "a legacy zero-length begin is refused")
        reader.send(f"RAPP_BEGIN com.example.adv.legacybig {MAX_BLOB_SIZE + 1}\n")
        bat.expect(reader, R_HOST_DIMS, "a legacy over-bound begin is refused")

        # -- resurrection: the state machine is not poisoned -----------------
        valid_pkg = sign_rapp("com.example.adv.valid", (1, 0, 0), key1)
        if stage_open(reader, "com.example.adv.valid", len(valid_pkg)) and stage_chunks(reader, valid_pkg):
            stage_commit(reader)
            bat.expect(reader, "[RAPP_STAGE] STAGED id=com.example.adv.valid version=1.0.0",
                       "RESURRECTION: a valid package still stages after the whole battery")
        else:
            bat.check(False, "resurrection case: transfer never completed")

        # -- honest failure: uninstall of an id that was never installed -----
        reader.send("RAPP_UNINSTALL com.example.adv.neverinstalled\n")
        bat.expect(reader, "[RAPP_HOST] UNINSTALL_FAILED id=com.example.adv.neverinstalled",
                   "uninstalling a non-installed id fails honestly (no fake success)")

        # -- state neutrality: nothing in this battery installed --------------
        rows = studio_rows(reader)
        bat.check(rows is not None, "the guest still answers STUDIO_PKG_LIST after the battery")
        if rows is not None:
            adv_ids = [r for r in rows if r[0].startswith("com.example.adv.")]
            bat.check(not adv_ids, f"no adversarial id entered the registry (found {adv_ids})")
        installed_lines = [l for l in reader.captured_logs if "[RAPP_HOST] INSTALLED" in l]
        bat.check(not installed_lines,
                  f"no package was installed during the battery (lines: {installed_lines[:3]})")
        panic_lines = [l for l in reader.captured_logs
                       if any(m in l for m in PANIC_MARKERS)]
        bat.check(not panic_lines, f"no panic markers in the debug log ({panic_lines[:3]})")

        # screendump evidence: the guest is still presenting a frame
        ppm = os.path.join(OUT_DIR, "debug_end.ppm")
        take_screendump(reader, mon, ppm)
        geo = ppm_geometry(ppm)
        bat.check(geo == (720, 1440),
                  f"debug guest still presents the 720x1440 scanout at end (got {geo})")
        print(f"[ADV] {qemu_note}")
    finally:
        shutdown(proc, ser, mon, reader, "serial_debug.txt")


# ---------------------------------------------------------------------------
# Production-image phase: honest refusals, no wedge, no state
# ---------------------------------------------------------------------------

def run_production_phase(bat, qemu_note):
    print("\n=== [ADV] PRODUCTION IMAGE: honest refusals and no wedge ===")
    data_disk = os.path.join(OUT_DIR, "prod_data.img")
    open(data_disk, "wb").truncate(512 * 1024 * 1024)  # 512 MiB scratch
    ser_port = get_free_port()
    mon_port = get_free_port()
    proc, ser, mon, reader = boot(PROD_IMG, data_disk, ser_port, mon_port)
    key1 = ed25519.Ed25519PrivateKey.generate()
    try:
        # -- trust mints nothing on a production image ------------------------
        trust(reader, pub_of(key1).hex(), "prod-adv")
        lines = bat.window(reader, 5.0)
        bat.check(not any("TRUSTED" in l for l in lines),
                  "RAPP_TRUST mints no publisher root on production (verb compiled out)")
        bat.check(not any("REJECT trust" in l for l in lines),
                  "RAPP_TRUST produces no trust reply of any kind on production")

        # -- the whole supply family is refused by name -----------------------
        reader.send("RAPP_STAGE com.example.prod.x 100\n")
        bat.expect(reader, R_STAGE_PROD_REJECT, "production refuses RAPP_STAGE by name")
        reader.send("RAPP_STAGE_CHUNK 0 41\n")
        bat.expect(reader, R_STAGE_CHUNK_PROD_REJECT,
                   "production refuses RAPP_STAGE_CHUNK by name")
        reader.send("RAPP_STAGE_COMMIT\n")
        bat.expect(reader, R_STAGE_COMMIT_PROD_REJECT,
                   "production refuses RAPP_STAGE_COMMIT by name")
        reader.send("RAPP_BEGIN com.example.prod.x 100\n")
        # RAPP_BEGIN is not feature-gated (it only opens a buffer); the refusal
        # lands at COMMIT, exactly as the negative-arch journey pins.
        if reader.wait_for("READY package=com.example.prod.x", timeout=25.0):
            reader.send(f"RAPP_CHUNK 0 {('41' * 24)}\n")
            reader.wait_for("CHUNK offset=0", timeout=25.0)
            reader.send("RAPP_COMMIT\n")
            bat.expect(reader, R_HOST_LEGACY_REJECT,
                       "production refuses RAPP_COMMIT by name")
        else:
            bat.check(False, "production legacy case: RAPP_BEGIN never became READY")
        reader.send("RAPP_UNINSTALL com.example.prod.x\n")
        bat.expect(reader, R_HOST_UNINSTALL_REJECT,
                   "production refuses RAPP_UNINSTALL by name")

        # -- malformed / oversized console input does not wedge the guest -----
        garbage = [
            "RAPP_BEGIN",                       # verb with no arguments
            "RAPP_CHUNK",                       # verb with no arguments
            "RAPP_CHUNK 99999999999999999999999999 zz",  # unparseable offset + non-hex
            "RAPP_STAGE",                       # production refusal path, no args
            "????????",                         # unknown verb
            "A" * 600,                          # past the 512-byte line buffer
            "RAPP_TRUST",                       # compiled out, no arguments
        ]
        for line in garbage:
            reader.send(line + "\n")
            reader.drain_for(1.0)
        rows = studio_rows(reader)
        bat.check(rows is not None,
                  "the production guest still answers STUDIO_PKG_LIST after the garbage battery")

        # -- state neutrality -------------------------------------------------
        all_lines = reader.captured_logs
        for needle in ("[RAPP_HOST] INSTALLED", "[RAPP_STAGE] STAGED",
                       "[RAPP_HOST] UNINSTALLED", "[RAPP_HOST] TRUSTED"):
            hits = [l for l in all_lines if needle in l]
            bat.check(not hits, f"production performed no {needle!r} action ({hits[:2]})")
        panic_lines = [l for l in all_lines if any(m in l for m in PANIC_MARKERS)]
        bat.check(not panic_lines,
                  f"no panic markers in the production log ({panic_lines[:3]})")
        if rows is not None:
            prod_ids = [r for r in rows if r[0].startswith("com.example.prod.")]
            bat.check(not prod_ids, f"no production test id in the registry ({prod_ids})")

        ppm = os.path.join(OUT_DIR, "production_end.ppm")
        take_screendump(reader, mon, ppm)
        geo = ppm_geometry(ppm)
        bat.check(geo == (720, 1440),
                  f"production guest still presents the 720x1440 scanout at end (got {geo})")
        print(f"[ADV] {qemu_note}")
    finally:
        shutdown(proc, ser, mon, reader, "serial_production.txt")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    require_image(DEBUG_IMG, DEBUG_REBUILD)
    require_image(PROD_IMG, PROD_REBUILD)
    bat = Battery()
    note = ("QEMU-verified on qemu-system-x86_64 (simulated guest, real kernel); "
            "scratch data disks, both drives snapshotted; the canonical master "
            "image was never attached.")
    run_debug_phase(bat, note)
    run_production_phase(bat, note)
    print()
    if bat.failures:
        print(f"[ADV] FAILED ({len(bat.failures)}): " + "; ".join(bat.failures))
        return 1
    print("[ADV] PASSED: every adversarial admission case was refused with its "
          "specific fault, the state machine resurrected, the registry stayed "
          "empty, and the production image refused the whole supply family by "
          "name while still serving.")
    return 0


if __name__ == "__main__":
    sys.exit(main())