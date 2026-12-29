#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Shared helpers for the host-side storage-transaction attack journeys
(`tests/verify_storage_attack_aarch64.py`, `tests/verify_storage_attack_riscv64.py`).

WHAT THIS IS
    A corruption-instrumented disk model plus the console-journey harness the
    attack journeys share. The subject of every journey is the same contract:
    a host-side attacker scribbles on the data disk WHILE THE GUEST IS OFF,
    the next boot must recover fail-closed, and the last valid committed state
    must survive.

WHAT THIS MODULE KNOWS ABOUT THE LAYOUT (and where each fact is pinned)
    The journal is anchored at the TAIL of the bound block device
    (`kernel-aarch64/kernel-core/src/storage/persistent.rs`, consumed by both
    the aarch64 and riscv64 kernels):

      * SLOT_SECTORS = 128, SLOT_COUNT = 16, EXTENSION_SLOT_COUNT = 10,
        TOTAL_SLOT_COUNT = 26  ->  reserved = 128 * 26 = 3328 sectors;
      * `slot_base(total, slot)` mirrors persistent.rs:197-229 exactly:
        primary slots keep `total - reserved + 10*128 + slot*128`; the
        extension pairs are pinned to fixed distances from the top;
      * a kind owns an alternating two-slot pair (`pair_start_for_kind`,
        persistent.rs:486): kind 1 (registry, payload magic `PRA1`) owns
        slots 0-1, kind 5 (package payload store, payload magic `PKG1`/`PKG2`)
        owns slots 8-9;
      * header sector: `IOSJ`[0..4], version u32@4 (=1), generation u64@8,
        length u32@16, kind u8@20, keyed tag@24..56; payload sectors follow
        at base+1.. and the slot holds (128-1)*512 = 65024 payload bytes;
      * the record tag is a KEYED HMAC over the header fields and the FULL
        payload, so any scribble on a published record's payload or header
        destroys its validity -- these helpers only ever DESTROY validity,
        they never forge a record (forging would require the keystore-derived
        key; see the journey docstrings for what that rules out).

SELF-VALIDATION CONTRACT (the trap this module exists to prevent)
    Every corruption operation re-parses the target slot from the file FIRST:
    it asserts the `IOSJ` magic, format version, kind byte, a plausible length
    and the expected payload magic / contained ids at the COMPUTED offsets,
    prints the parsed evidence (LBA, generation, length), and only then
    writes. If the computed layout does not match what is on the disk, it
    raises `LayoutMismatchError` and the journey FAILS LOUDLY -- it never
    corrupts blind.

KNOWN GAP (D2, documented, NOT fixed here)
    Orphan block-backed payload files: `pending_reclaim_digests` in the blob
    store is RAM-only, so a crash between a backing-file write and the kind-5
    journal commit leaks the content-addressed InterFS file across boots (no
    cross-boot sweep exists; fixing it needs an InterFS directory-listing
    API). The aarch64/riscv64 console install path only ever commits inline
    (<= MAX_BLOB_SIZE) payloads, so these journeys cannot even reach the
    block-backed write window from the console; the gap is recorded here and
    in the driver docstrings for honesty, not exercised.
"""

import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# Journal layout constants (mirrored from kernel-core storage/persistent.rs)
# ---------------------------------------------------------------------------

JOURNAL_MAGIC = b"IOSJ"
JOURNAL_VERSION = 1
SECTOR_SIZE = 512
SLOT_SECTORS = 128
SLOT_COUNT = 16
EXTENSION_SLOT_COUNT = 10
TOTAL_SLOT_COUNT = SLOT_COUNT + EXTENSION_SLOT_COUNT

#: The journal's real payload capacity: (SLOT_SECTORS - 1) * SECTOR_SIZE.
PAYLOAD_CAPACITY = (SLOT_SECTORS - 1) * SECTOR_SIZE  # 65024

KIND_PACKAGE_REGISTRY = 1   # payload magic PRA1
KIND_PACKAGE_PAYLOAD = 5    # payload magic PKG1 / PKG2

_PAIR_START = {
    1: 0, 2: 2, 3: 4, 4: 6, 5: 8, 6: 10, 7: 12, 8: 14,
    9: 18, 10: 16, 11: 20, 12: 22, 13: 24,
}

# Registry record (PRA1) facts, pinned by
# kernel-aarch64/src/package/registry.rs: HEADER 20 bytes, ENTRY 127 bytes,
# FLOOR 38 bytes, states 0=Staged 1=Active 2=RolledBack.
PRA1_MAGIC = b"PRA1"
PRA1_HEADER_SIZE = 20
PRA1_ENTRY_SIZE = 127
PRA1_FLOOR_SIZE = 38
PRA1_STATE_STAGED = 0
PRA1_STATE_ACTIVE = 1
PRA1_STATE_ROLLED_BACK = 2


class LayoutMismatchError(AssertionError):
    """The on-disk layout did not match the computed journal geometry, or the
    target record was not what the journey believed it was. Raised INSTEAD of
    corrupting: a journey must never scribble at an offset it has not proven."""


def pair_start_for_kind(kind):
    return _PAIR_START.get(kind)


def journal_reserved():
    return SLOT_SECTORS * TOTAL_SLOT_COUNT


def slot_base(total, slot):
    """Mirror of kernel-core storage/persistent.rs `slot_base` (lines 197-229).

    Returns None exactly where the kernel returns None (device too small, or
    no such slot), so a geometry mismatch surfaces as LayoutMismatchError at
    the call site instead of a wrong-offset write.
    """
    reserved = journal_reserved()
    if total < reserved + 1 or slot >= TOTAL_SLOT_COUNT:
        return None
    region_base = total - reserved
    if slot < SLOT_COUNT:
        return region_base + EXTENSION_SLOT_COUNT * SLOT_SECTORS + slot * SLOT_SECTORS
    if slot in (16, 17):
        return total - 20 * SLOT_SECTORS + (slot - 16) * SLOT_SECTORS
    if slot in (18, 19):
        return total - 18 * SLOT_SECTORS + (slot - 18) * SLOT_SECTORS
    if slot in (20, 21):
        return total - 22 * SLOT_SECTORS + (slot - 20) * SLOT_SECTORS
    if slot in (22, 23):
        return total - 24 * SLOT_SECTORS + (slot - 22) * SLOT_SECTORS
    if slot in (24, 25):
        return total - 26 * SLOT_SECTORS + (slot - 24) * SLOT_SECTORS
    return None


# ---------------------------------------------------------------------------
# Record parsers (self-validation payloads)
# ---------------------------------------------------------------------------

def parse_pra1(payload):
    """Parse a kind-1 registry image. Raises LayoutMismatchError if the magic
    or the declared structure does not fit the payload."""
    if len(payload) < PRA1_HEADER_SIZE or payload[:4] != PRA1_MAGIC:
        raise LayoutMismatchError(
            f"payload does not open with {PRA1_MAGIC!r}: {payload[:8]!r}")
    entry_count = struct.unpack_from("<H", payload, 4)[0]
    next_app_uid = struct.unpack_from("<I", payload, 8)[0]
    next_principal_id = struct.unpack_from("<Q", payload, 12)[0]
    floor_count = struct.unpack_from("<H", payload, 16)[0]
    pos = PRA1_HEADER_SIZE
    entries = []
    for i in range(entry_count):
        if pos + PRA1_ENTRY_SIZE > len(payload):
            raise LayoutMismatchError(
                f"PRA1 entry {i} runs past the payload (pos={pos}, len={len(payload)})")
        raw_id = payload[pos:pos + 32]
        id_len = raw_id.index(0) if 0 in raw_id else 32
        pkg_id = raw_id[:id_len].decode("utf-8")
        state = payload[pos + 32]
        kind = payload[pos + 33]
        version = struct.unpack_from("<HHH", payload, pos + 34)
        entries.append({
            "id": pkg_id, "state": state, "kind": kind, "version": version,
            "pos": pos,
        })
        pos += PRA1_ENTRY_SIZE
    floors = []
    for i in range(floor_count):
        if pos + PRA1_FLOOR_SIZE > len(payload):
            raise LayoutMismatchError(
                f"PRA1 floor {i} runs past the payload (pos={pos}, len={len(payload)})")
        raw_id = payload[pos:pos + 32]
        id_len = raw_id.index(0) if 0 in raw_id else 32
        floors.append({
            "id": raw_id[:id_len].decode("utf-8"),
            "version": struct.unpack_from("<HHH", payload, pos + 32),
        })
        pos += PRA1_FLOOR_SIZE
    return {
        "entry_count": entry_count,
        "next_app_uid": next_app_uid,
        "next_principal_id": next_principal_id,
        "floor_count": floor_count,
        "entries": entries,
        "floors": floors,
        "trailing": payload[pos:],
    }


def parse_pkg_record(payload):
    """Parse a kind-5 PKG1/PKG2 blob-store record. Raises LayoutMismatchError
    on a magic or structure mismatch."""
    if len(payload) < 5 or payload[:4] not in (b"PKG1", b"PKG2"):
        raise LayoutMismatchError(
            f"payload does not open with PKG1/PKG2: {payload[:8]!r}")
    is_pkg2 = payload[:4] == b"PKG2"
    count = payload[4]
    pos = 5
    blobs = []
    for i in range(count):
        if pos + 1 > len(payload):
            raise LayoutMismatchError(f"PKG blob {i}: id length byte missing")
        id_len = payload[pos]
        pos += 1
        if pos + id_len + 6 > len(payload):
            raise LayoutMismatchError(f"PKG blob {i}: id/version run past the payload")
        pkg_id = payload[pos:pos + id_len].decode("utf-8")
        pos += id_len
        version = struct.unpack_from("<HHH", payload, pos)
        pos += 6
        kind_byte = None
        if is_pkg2:
            if pos + 1 > len(payload):
                raise LayoutMismatchError(f"PKG blob {i}: storage kind byte missing")
            kind_byte = payload[pos]
            pos += 1
        if pos + 4 > len(payload):
            raise LayoutMismatchError(f"PKG blob {i}: data length missing")
        data_len = struct.unpack_from("<I", payload, pos)[0]
        pos += 4
        if kind_byte == 1:
            # Block-backed entry: length + 32-byte digest, no inline bytes.
            if pos + 32 > len(payload):
                raise LayoutMismatchError(f"PKG blob {i}: digest missing")
            digest = payload[pos:pos + 32]
            pos += 32
            blobs.append({"id": pkg_id, "version": version, "len": data_len,
                          "digest": digest, "block_backed": True})
        else:
            if pos + data_len > len(payload):
                raise LayoutMismatchError(
                    f"PKG blob {i}: inline data ({data_len} B) runs past the payload")
            blobs.append({"id": pkg_id, "version": version, "len": data_len,
                          "data": payload[pos:pos + data_len], "block_backed": False})
            pos += data_len
    return {"magic": payload[:4], "count": count, "blobs": blobs,
            "trailing": payload[pos:], "is_pkg2": is_pkg2}


# ---------------------------------------------------------------------------
# The corruption-instrumented disk
# ---------------------------------------------------------------------------

class HeaderInfo:
    __slots__ = ("slot", "base", "generation", "length", "kind", "tag", "raw")

    def __init__(self, slot, base, generation, length, kind, tag, raw):
        self.slot = slot
        self.base = base
        self.generation = generation
        self.length = length
        self.kind = kind
        self.tag = tag
        self.raw = raw

    def describe(self):
        return (f"slot={self.slot} base_lba={self.base} gen={self.generation} "
                f"len={self.length} kind={self.kind} tag={self.tag[:8].hex()}...")


class RecordRef:
    __slots__ = ("header", "payload")

    def __init__(self, header, payload):
        self.header = header
        self.payload = payload


class JournalDisk:
    """A scratch data-disk file opened for host-side surgical corruption.

    Every operation that writes re-parses and asserts its target first and
    prints the evidence (computed LBA, parsed magic, generation, length).
    """

    def __init__(self, path, log=print):
        self.path = path
        self.log = log
        self.fh = open(path, "r+b")
        size = os.fstat(self.fh.fileno()).st_size
        if size == 0 or size % SECTOR_SIZE != 0:
            self.fh.close()
            raise LayoutMismatchError(
                f"scratch disk {path} is not a non-empty multiple of {SECTOR_SIZE} bytes ({size})")
        self.total = size // SECTOR_SIZE
        if self.total < journal_reserved() + 1:
            self.fh.close()
            raise LayoutMismatchError(
                f"scratch disk {path} has {self.total} sectors; the journal alone needs "
                f"{journal_reserved() + 1}")

    def close(self):
        try:
            self.fh.close()
        except OSError:
            pass

    # -- raw sector I/O ------------------------------------------------------

    def read_sector(self, lba):
        if lba >= self.total:
            raise LayoutMismatchError(f"LBA {lba} is past the device end ({self.total})")
        self.fh.seek(lba * SECTOR_SIZE)
        return self.fh.read(SECTOR_SIZE)

    def write_sector(self, lba, data):
        assert len(data) == SECTOR_SIZE
        if lba >= self.total:
            raise LayoutMismatchError(f"LBA {lba} is past the device end ({self.total})")
        self.fh.seek(lba * SECTOR_SIZE)
        self.fh.write(data)
        self.fh.flush()
        os.fsync(self.fh.fileno())

    def base_of(self, slot):
        base = slot_base(self.total, slot)
        if base is None:
            raise LayoutMismatchError(
                f"slot {slot} has no address on a {self.total}-sector device")
        return base

    # -- parsing -------------------------------------------------------------

    def scan_slot(self, slot, kind):
        """Parse the header sector of one slot. Returns HeaderInfo when the
        magic, version and kind byte all match; None when the slot holds no
        record of this kind (zeros, a torn header, or a different kind)."""
        base = self.base_of(slot)
        raw = self.read_sector(base)
        if raw[0:4] != JOURNAL_MAGIC:
            self.log(f"[STORAGE-ATTACK] scan: slot {slot} @LBA {base}: no {JOURNAL_MAGIC!r} magic "
                     f"(first bytes {raw[:8].hex()}) -- not a published {kind} record")
            return None
        version = struct.unpack_from("<I", raw, 4)[0]
        if version != JOURNAL_VERSION:
            self.log(f"[STORAGE-ATTACK] scan: slot {slot} @LBA {base}: journal version {version} != {JOURNAL_VERSION}")
            return None
        if raw[20] != kind:
            self.log(f"[STORAGE-ATTACK] scan: slot {slot} @LBA {base}: kind byte {raw[20]} != {kind}")
            return None
        generation = struct.unpack_from("<Q", raw, 8)[0]
        length = struct.unpack_from("<I", raw, 16)[0]
        tag = raw[24:56]
        return HeaderInfo(slot, base, generation, length, kind, tag, raw)

    def scan_pair(self, kind):
        start = pair_start_for_kind(kind)
        if start is None:
            raise LayoutMismatchError(f"kind {kind} owns no journal pair")
        return [(s, self.scan_slot(s, kind)) for s in (start, start + 1)]

    def read_payload(self, base, length):
        if length == 0 or length > PAYLOAD_CAPACITY:
            raise LayoutMismatchError(
                f"header length {length} is not a plausible record length (1..{PAYLOAD_CAPACITY})")
        nsect = (length + SECTOR_SIZE - 1) // SECTOR_SIZE
        out = bytearray()
        for s in range(1, nsect + 1):
            out += self.read_sector(base + s)
        return bytes(out[:length])

    def locate_newest(self, kind, *, payload_magic, must_contain=(),
                      must_not_contain=(), min_payload_len=0):
        """Find the newest published record of `kind` in its pair, with full
        self-validation.

        Asserts, at the COMPUTED offsets: the header magic/version/kind, a
        plausible length, and -- for the NEWEST record only, which is the
        corruption target -- the payload magic, every `must_contain` byte
        string and the absence of every `must_not_contain` one. The older
        sibling is returned for the journey's fallback assertions but its
        CONTENT is not constrained here: it is whatever generation the
        alternating pair happened to park there (for the payload kind that
        is legitimately an empty image). Returns `(newest, older)`; `older`
        may be None when the sibling slot holds no record. Raises
        LayoutMismatchError instead of handing back a record the journey did
        not prove it found.
        """
        states = self.scan_pair(kind)
        valid = [(slot, hdr) for slot, hdr in states if hdr is not None]
        if not valid:
            raise LayoutMismatchError(
                f"kind {kind}: neither slot of the pair carries a published record "
                f"(scan results: {[(s, h.describe() if h else None) for s, h in states]})")
        valid.sort(key=lambda sh: sh[1].generation)
        if len(valid) > 1 and valid[-1][1].generation == valid[-2][1].generation:
            raise LayoutMismatchError(
                f"kind {kind}: both slots claim generation {valid[-1][1].generation}; "
                "the alternating pair did not alternate as the journey expects")
        newest_slot, newest_hdr = valid[-1]

        payload = self.read_payload(newest_hdr.base, newest_hdr.length)
        if not payload.startswith(payload_magic):
            raise LayoutMismatchError(
                f"kind {kind} slot {newest_slot} @LBA {newest_hdr.base}: payload does not open "
                f"with {payload_magic!r} (got {payload[:8]!r})")
        for needle in must_contain:
            if needle not in payload:
                raise LayoutMismatchError(
                    f"kind {kind} slot {newest_slot}: payload is missing expected content {needle!r}")
        for forbidden in must_not_contain:
            if forbidden in payload:
                raise LayoutMismatchError(
                    f"kind {kind} slot {newest_slot}: payload unexpectedly contains {forbidden!r}")
        if len(payload) < min_payload_len:
            raise LayoutMismatchError(
                f"kind {kind} slot {newest_slot}: payload is {len(payload)} bytes, the journey "
                f"required at least {min_payload_len} (the torn-record geometry depends on it)")
        newest = RecordRef(newest_hdr, payload)

        older_ref = None
        if len(valid) > 1:
            older_slot, older_hdr = valid[-2]
            older_payload = self.read_payload(older_hdr.base, older_hdr.length)
            # The older sibling's CONTENT is deliberately NOT constrained here
            # (this is the documented contract above): the alternating pair can
            # legitimately park different record magics across generations. The
            # package-payload kind is the concrete case -- an inline PKG1 sibling
            # (alpha committed alone) beside a newer block-backed PKG2 (alpha+beta)
            # is exactly the correct landing for the rollback-seam control leg,
            # which discards the older sibling and asserts on the newest record.
            # Callers that DO assert on the older sibling's content (the
            # storage-attack journeys parse it themselves) keep that guarantee at
            # their own call site; constraining it here would reject a correct
            # mixed-magic landing. The header was already validated by scan_pair.
            older_ref = RecordRef(older_hdr, older_payload)

        self.log(
            f"[STORAGE-ATTACK] located kind {kind} record: NEWEST {newest_hdr.describe()} "
            f"payload_magic={payload_magic!r} payload_len={len(newest.payload)}"
            + (f" | OLDER {older_ref.header.describe()} payload_len={len(older_ref.payload)}"
               if older_ref else " | OLDER <none>"))
        return newest, older_ref

    # -- corruption operations (each proves its target before writing) -------

    def corrupt_header_sector(self, slot, kind, *, payload_magic, must_contain=()):
        """Zero the header sector of `slot` after proving it holds the newest
        published `kind` record with the expected payload. This is the torn /
        destroyed-header injection (Vector 3): the record's publication byte
        dies, the sibling slot's older generation must answer."""
        hdr = self.scan_slot(slot, kind)
        if hdr is None:
            raise LayoutMismatchError(
                f"refusing to corrupt: slot {slot} @LBA {self.base_of(slot)} does not carry a "
                f"published kind-{kind} header")
        if hdr.length == 0 or hdr.length > PAYLOAD_CAPACITY:
            raise LayoutMismatchError(
                f"refusing to corrupt: slot {slot} header length {hdr.length} is not plausible")
        payload = self.read_payload(hdr.base, hdr.length)
        if not payload.startswith(payload_magic):
            raise LayoutMismatchError(
                f"refusing to corrupt: slot {slot} payload does not open with {payload_magic!r}")
        for needle in must_contain:
            if needle not in payload:
                raise LayoutMismatchError(
                    f"refusing to corrupt: slot {slot} payload is missing {needle!r}")
        evidence = {
            "op": "corrupt_header_sector", "slot": slot, "lba": hdr.base,
            "generation": hdr.generation, "length": hdr.length,
            "magic_at_offset": payload_magic.decode(), "payload_len": len(payload),
        }
        self.log(f"[STORAGE-ATTACK] EVIDENCE before corrupt: {evidence}")
        self.write_sector(hdr.base, bytes(SECTOR_SIZE))
        self.log(f"[STORAGE-ATTACK] CORRUPTED: zeroed header sector @LBA {hdr.base} "
                 f"(slot {slot}, was gen {hdr.generation} len {hdr.length})")
        return evidence

    def scribble_payload_sectors(self, slot, kind, *, payload_magic, must_contain=(),
                                 fill=0xA5, sector_indices=(2, 3)):
        """Scribble payload sectors of the record in `slot`, header untouched.

        This is the corrupted/torn-payload injection (Vectors 1/2): the header
        still publishes the record, but the keyed tag covers the FULL payload,
        so the record must be discarded by the read path. Sector indices are
        proven to lie inside the record's used payload sectors first; the
        default (2, 3) lands past the historical 512-byte tag window when the
        record is larger than 1024 bytes.
        """
        hdr = self.scan_slot(slot, kind)
        if hdr is None:
            raise LayoutMismatchError(
                f"refusing to scribble: slot {slot} @LBA {self.base_of(slot)} does not carry a "
                f"published kind-{kind} header")
        payload = self.read_payload(hdr.base, hdr.length)
        if not payload.startswith(payload_magic):
            raise LayoutMismatchError(
                f"refusing to scribble: slot {slot} payload does not open with {payload_magic!r}")
        for needle in must_contain:
            if needle not in payload:
                raise LayoutMismatchError(
                    f"refusing to scribble: slot {slot} payload is missing {needle!r}")
        used = (hdr.length + SECTOR_SIZE - 1) // SECTOR_SIZE
        targets = []
        for idx in sector_indices:
            if idx < 1 or idx >= used:
                # Fall back to the last used sector so the injection always
                # lands inside the published payload, never in dead space.
                idx = used - 1
            if idx < 1:
                raise LayoutMismatchError(
                    f"refusing to scribble: slot {slot} record length {hdr.length} has no payload sector")
            targets.append(idx)
        targets = sorted(set(targets))
        evidence = {
            "op": "scribble_payload_sectors", "slot": slot, "lba": hdr.base,
            "generation": hdr.generation, "length": hdr.length,
            "magic_at_offset": payload_magic.decode(), "payload_len": len(payload),
            "used_payload_sectors": used, "scribbled_sectors": targets,
            "byte_offsets": [t * SECTOR_SIZE for t in targets], "fill": hex(fill),
        }
        self.log(f"[STORAGE-ATTACK] EVIDENCE before corrupt: {evidence}")
        for t in targets:
            self.write_sector(hdr.base + t, bytes([fill]) * SECTOR_SIZE)
        self.log(f"[STORAGE-ATTACK] CORRUPTED: scribbled payload sectors {targets} of slot {slot} "
                 f"@LBA {hdr.base} (header untouched, keyed tag must now reject the record)")
        return evidence

    def rewrite_header_length(self, slot, kind, new_len, *, payload_magic, must_contain=()):
        """Rewrite ONLY the u32 length field of a published header to an
        impossible value, keeping magic/version/kind/generation/tag bytes.

        The read path checks the length BEFORE the tag (persistent.rs
        `read_slot`), so this is the injection that reaches the journal's
        `Corrupt` verdict and the registry's media-unreadable latch (Vector 4
        family) without forging a record: the tag no longer matters because
        the record is refused as unusable before it is ever trusted.
        """
        if new_len != 0 and new_len <= PAYLOAD_CAPACITY:
            raise LayoutMismatchError(
                f"rewrite_header_length needs an impossible length (0 or > {PAYLOAD_CAPACITY}), got {new_len}")
        hdr = self.scan_slot(slot, kind)
        if hdr is None:
            raise LayoutMismatchError(
                f"refusing to rewrite: slot {slot} @LBA {self.base_of(slot)} does not carry a "
                f"published kind-{kind} header")
        payload = self.read_payload(hdr.base, hdr.length)
        if not payload.startswith(payload_magic):
            raise LayoutMismatchError(
                f"refusing to rewrite: slot {slot} payload does not open with {payload_magic!r}")
        for needle in must_contain:
            if needle not in payload:
                raise LayoutMismatchError(
                    f"refusing to rewrite: slot {slot} payload is missing {needle!r}")
        patched = bytearray(hdr.raw)
        struct.pack_into("<I", patched, 16, new_len)
        evidence = {
            "op": "rewrite_header_length", "slot": slot, "lba": hdr.base,
            "generation": hdr.generation, "old_length": hdr.length, "new_length": new_len,
            "magic_at_offset": payload_magic.decode(), "payload_len": len(payload),
        }
        self.log(f"[STORAGE-ATTACK] EVIDENCE before corrupt: {evidence}")
        self.write_sector(hdr.base, bytes(patched))
        self.log(f"[STORAGE-ATTACK] CORRUPTED: slot {slot} header length {hdr.length} -> {new_len} "
                 f"@LBA {hdr.base} (magic/version/kind/tag bytes preserved)")
        return evidence


# ---------------------------------------------------------------------------
# Guest harness (parameterized per architecture)
# ---------------------------------------------------------------------------

class GuestProfile:
    def __init__(self, name, arch_field, kernel_relpath, qemu_env, qemu_names,
                 machine_args, tag):
        self.name = name
        #: RappArch enum value the container's arch field must carry.
        self.arch_field = arch_field
        self.kernel_relpath = kernel_relpath
        self.qemu_env = qemu_env
        self.qemu_names = qemu_names
        self.machine_args = machine_args
        self.tag = tag

    @property
    def kernel_path(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(root, self.kernel_relpath)


AARCH64_PROFILE = GuestProfile(
    name="aarch64",
    arch_field=1,  # RappArch::Aarch64 (kernel-aarch64/src/package/rapp.rs)
    kernel_relpath=os.path.join("target", "verify", "e2e_acceptance", "kernel-aarch64-debugcp.img"),
    qemu_env="QEMU_AARCH64",
    qemu_names=["qemu-system-aarch64", "qemu-system-aarch64.exe"],
    machine_args=["-M", "virt", "-cpu", "cortex-a53", "-m", "1024M", "-smp", "1"],
    tag="STORATT64",
)

RISCV64_PROFILE = GuestProfile(
    name="riscv64",
    arch_field=2,  # RappArch::Riscv64 (kernel-riscv64/src/package/rapp.rs)
    kernel_relpath=os.path.join("target", "kernel-riscv64-debugcp",
                                "riscv64gc-unknown-none-elf", "debug", "kernel-riscv64"),
    qemu_env="QEMU_RISCV64",
    qemu_names=["qemu-system-riscv64", "qemu-system-riscv64.exe"],
    machine_args=["-M", "virt", "-cpu", "rv64", "-m", "1024M", "-smp", "1", "-bios", "default"],
    tag="STORATTRV",
)

#: The boot marker both architectures print once the userspace lifecycle loop
#: is serving console commands (same line pinned by the crash-window journeys).
R_BOOT_MARKER = "[PID1] Service registry observed; userspace lifecycle loop active."

PANIC_MARKERS = ("PANIC", "Origin:", "Details:", "double fault", "Triple fault")

# Console markers (pinned by kernel-aarch64/src/input_queue.rs and the
# crash-window sibling journeys; riscv64 mirrors them).
R_HOST_INSTALLED = "[RAPP_HOST] INSTALLED"
R_HOST_REJECT_ACTIVATION = "[RAPP_HOST] REJECT registry activation failed"
R_LAUNCH_FAILED = "[RAPP_HOST] LAUNCH_FAILED"
R_LAUNCHED = "[RAPP_HOST] LAUNCHED"
R_RECONCILED_STAGED = "Reconciled a staged NativeRapp record for"
R_SEAM_ARMED = "[RAPP_FAULT] SEAM ARMED"
R_HALT_AT_STAGE = "[RAPP_FAULT] HALT_AT_STAGE_COMMIT"
R_REGISTRY_RESTORED = "[OK] package registry: restored"
R_REGISTRY_UNREADABLE = "[WARN] package registry: the kind-1 image could not be read"
R_LIFECYCLE_LATCHED_SKIP = "[WARN] package lifecycle: the registry image on this device is unreadable (latched at boot)"
R_LAUNCH_INTEGRITY = "[PACKAGE] launch refused (integrity)"


def find_qemu(profile):
    for candidate in (
        os.environ.get(profile.qemu_env),
        *(shutil.which(n) for n in profile.qemu_names),
        rf"C:\Program Files\qemu\{profile.qemu_names[0]}.exe",
        os.path.expanduser(rf"~\qemu\{profile.qemu_names[0]}.exe"),
        f"/usr/bin/{profile.qemu_names[0]}",
        f"/usr/local/bin/{profile.qemu_names[0]}",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Battery:
    def __init__(self, tag):
        self.tag = tag
        self.failures = []

    def check(self, cond, msg):
        if cond:
            print(f"[{self.tag}] PASS: {msg}", flush=True)
        else:
            print(f"[{self.tag}] FAIL: {msg}", flush=True)
            self.failures.append(msg)
        return cond

    def expect(self, reader, needle, msg, timeout=45.0):
        return self.check(reader.wait_for(needle, timeout=timeout),
                          msg + f" (expected {needle!r})")

    def expect_absent_lines(self, logs, needle, msg):
        hits = [l for l in logs if needle in l]
        return self.check(not hits, f"{msg} (found {hits[:2]})")


class Guest:
    """One boot of the debug-cp image on QEMU virt; serial logs land in the
    journey's OUT_DIR. Mirrors the crash-window journey's Guest, parameterized
    by architecture profile."""

    def __init__(self, profile, out_dir, data_disk, log_name):
        self.profile = profile
        self.out_dir = out_dir
        self.data_disk = data_disk
        self.log_name = log_name
        self.ser_port = None
        self.mon_port = None
        self.proc = None
        self.ser = None
        self.reader = None

    def _import_harness(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from test_interactive_lifecycle import SerialReader, get_free_port, kill_proc_on_port
        return SerialReader, get_free_port, kill_proc_on_port

    def start(self, boot_timeout=150.0, wait_for_marker=True):
        SerialReader, get_free_port, kill_proc_on_port = self._import_harness()
        qemu = find_qemu(self.profile)
        if qemu is None:
            print(f"[{self.profile.tag}] BLOCKED: {self.profile.qemu_names[0]} not found.")
            sys.exit(2)
        self.ser_port = get_free_port()
        self.mon_port = get_free_port()
        args = [
            qemu, *self.profile.machine_args,
            "-kernel", self.profile.kernel_path,
            "-drive", f"file={self.data_disk},format=raw,if=none,id=datad,cache=directsync",
            "-device", "virtio-blk-device,drive=datad",
            "-display", "none",
            "-chardev", f"socket,id=ser0,host=127.0.0.1,port={self.ser_port},server=on,wait=off,"
                        f"logfile={os.path.join(self.out_dir, 'serial_full_' + self.log_name)}",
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
        if not wait_for_marker:
            # Crash-during-recovery journeys kill the guest mid-boot; joining
            # the chardev and returning immediately is the whole handshake.
            return self
        if not self.reader.wait_for(R_BOOT_MARKER, timeout=boot_timeout):
            self.reader.drain_for(3.0)
            raise AssertionError(
                f"guest did not reach the {self.profile.name} userspace lifecycle loop "
                f"within {boot_timeout}s")
        self.reader.drain_for(2.0)
        return self

    def send(self, line):
        verb = line.split()[0] if line.split() else line
        if self.proc is not None and self.proc.poll() is not None:
            raise AssertionError(
                f"guest QEMU process is already dead before sending {verb!r} "
                f"(exit code {self.proc.returncode}) -- the kernel likely panicked "
                "mid-journey; see the serial_full log")
        try:
            self.reader.send(line + "\n")
        except ConnectionError as exc:
            raise AssertionError(
                f"guest serial socket died while sending {verb!r} ({exc!r}) -- the kernel "
                "likely panicked mid-journey; see the serial_full log") from exc

    def stop(self):
        """Normal phase transition: terminate the guest and release the sockets.
        Journal commits are synchronous at commit time (cache=directsync), so a
        terminated guest after an observed INSTALLED line leaves the committed
        state on the scratch disk."""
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

    def hard_kill(self):
        """Simulated abrupt termination: kill the QEMU process, no handshake."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=10)
        except Exception:
            pass
        try:
            self.ser.close()
        except Exception:
            pass

    def save_log(self):
        path = os.path.join(self.out_dir, self.log_name)
        with open(path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(self.reader.captured_logs) + "\n")
        print(f"[{self.profile.tag}] serial log: {path}")

    def full_log_text(self):
        """Full QEMU-captured serial for this boot (includes early-boot output
        the live socket reader may have joined mid-stream)."""
        path = os.path.join(self.out_dir, "serial_full_" + self.log_name)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""


def pub_of(priv):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_rapp(package_id, version, priv, profile, *, caps=(15,), payload):
    """A genuinely signed RAPP v2 container for `profile` (canonical message =
    container with the signature field zeroed, exactly as production signs).
    Signature geometry pinned by the crash-window siblings: 0x70..0xB0."""
    pub = pub_of(priv)
    pkg = bytearray()
    pkg += b"RAPP"
    pkg += (2).to_bytes(2, "little")
    pkg += profile.arch_field.to_bytes(2, "little")
    pkg += package_id.encode("utf-8").ljust(32, b"\0")[:32]
    pkg += pub
    for part in version:
        pkg += part.to_bytes(2, "little")
    pkg += len(caps).to_bytes(2, "little")
    pkg += hashlib.sha256(payload).digest()
    pkg += b"\0" * 64
    pkg += len(payload).to_bytes(4, "little")
    for c in caps:
        pkg += c.to_bytes(2, "little")
    pkg += payload
    pkg[0x70:0xB0] = priv.sign(bytes(pkg))
    return bytes(pkg)


def upload(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* only -- the transfer half of a console install."""
    reader = guest.reader
    guest.send(f"RAPP_BEGIN {pid} {len(pkg)}")
    if not reader.wait_for(f"READY package={pid}", timeout=45.0):
        bat.check(False, f"transfer of {pid} never became READY")
        return False
    for off in range(0, len(pkg), 24):
        c = pkg[off:off + 24]
        guest.send(f"RAPP_CHUNK {off} {c.hex()}")
        if not reader.wait_for(f"CHUNK offset={off}", timeout=45.0):
            bat.check(False, f"chunk {off} of {pid} not acked")
            return False
    return True


def legacy_install(bat, guest, pid, pkg):
    """RAPP_BEGIN / RAPP_CHUNK* / RAPP_COMMIT through the console commit path."""
    if not upload(bat, guest, pid, pkg):
        return False
    guest.send("RAPP_COMMIT")
    return True


def studio_rows(bat, guest, timeout=45.0):
    reader = guest.reader
    start = len(reader.captured_logs)
    guest.send("STUDIO_PKG_LIST")
    if not reader.wait_for("[STUDIO_PKG] END", timeout=timeout):
        bat.check(False, "STUDIO_PKG_LIST did not answer")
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


def row_for(rows, pid):
    return next((r for r in rows if r[0] == pid), None)


def no_panics(bat, guest, msg):
    hits = [l for l in guest.reader.captured_logs if any(m in l for m in PANIC_MARKERS)]
    return bat.check(not hits, f"{msg} ({hits[:2]})")


def guest_halted_not_running(bat, guest, msg, quiet_seconds=2.0):
    """The fault seam halts; it does not exit and it does not keep running."""
    bat.check(guest.proc is not None and guest.proc.poll() is None,
              f"{msg}: QEMU process still alive after the halt (a halt, not an exit)")
    guest.reader.drain_for(quiet_seconds)
    n1 = len(guest.reader.captured_logs)
    guest.reader.drain_for(quiet_seconds)
    n2 = len(guest.reader.captured_logs)
    bat.check(n1 == n2,
              f"{msg}: guest produced no output for {quiet_seconds}s "
              f"(frozen at the window; {n2 - n1} new lines)")


def fresh_scratch_disk(out_dir, tag, size_bytes, pid=None):
    """A per-run FRESH scratch disk under the journey's OUT_DIR. The canonical
    master data disk is never attached, let alone written."""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"data-{tag}-{pid or os.getpid()}.img")
    with open(path, "wb") as fh:
        fh.truncate(size_bytes)
    return path