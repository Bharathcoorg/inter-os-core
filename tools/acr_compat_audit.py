#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Universal Android Compatibility Runtime (ACR) APK Corpus & Compatibility Inspector.

Zero-external-dependency Python 3 tool that inspects any `.apk` file (or directory
of `.apk` files) and produces a structured JSON + human-readable compatibility
report against the current InterOS `crates/interos-acr` implementation:

- ZIP/APK metadata: file size, entry count, v1 JAR signing (`META-INF/*.SF`),
  v2/v3/v3.1 APK Signing Block (`APK Sig Block 42`) detection.
- Native libraries: all `lib/<abi>/*.so` entries grouped by ABI.
- Full DEX binary analysis across all `classes*.dex` (multidex):
  header, `string_ids`, `type_ids`, `proto_ids`, `method_ids`, `class_defs`,
  and bytecode instruction decoding (including `packed-switch`, `sparse-switch`,
  and `fill-array-data` pseudo-instruction payloads).
- Exact DEX opcode frequency histogram and missing-opcode detection against
  `crates/interos-acr/src/runtime.rs`.
- Referenced class/package namespace breakdown separating AOSP/open APIs
  (`java.*`, `javax.*`, `kotlin.*`, `kotlinx.*`, `android.*`, `androidx.*`,
  `com.google.android.material.*`, `dalvik.*`, `org.*`) from proprietary
  dependencies (`com.google.android.gms.*`, `com.google.android.play.*`,
  `com.google.firebase.*`, `com.android.billingclient.*`, Widevine DRM).
- Missing framework class gap ranking across single APKs or an entire corpus.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import struct
import sys
import zipfile
import zlib
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Standard Dalvik DEX Opcode Table: opcode -> (mnemonic, width_in_16bit_units)
# Reference: Android Dalvik Bytecode Specification (DEX 035 through 039).
# ---------------------------------------------------------------------------
DALVIK_OPCODES: Dict[int, Tuple[str, int]] = {
    0x00: ("nop", 1),
    0x01: ("move", 1),
    0x02: ("move/from16", 2),
    0x03: ("move/16", 3),
    0x04: ("move-wide", 1),
    0x05: ("move-wide/from16", 2),
    0x06: ("move-wide/16", 3),
    0x07: ("move-object", 1),
    0x08: ("move-object/from16", 2),
    0x09: ("move-object/16", 3),
    0x0A: ("move-result", 1),
    0x0B: ("move-result-wide", 1),
    0x0C: ("move-result-object", 1),
    0x0D: ("move-exception", 1),
    0x0E: ("return-void", 1),
    0x0F: ("return", 1),
    0x10: ("return-wide", 1),
    0x11: ("return-object", 1),
    0x12: ("const/4", 1),
    0x13: ("const/16", 2),
    0x14: ("const", 3),
    0x15: ("const/high16", 2),
    0x16: ("const-wide/16", 2),
    0x17: ("const-wide/32", 3),
    0x18: ("const-wide", 5),
    0x19: ("const-wide/high16", 2),
    0x1A: ("const-string", 2),
    0x1B: ("const-string/jumbo", 3),
    0x1C: ("const-class", 2),
    0x1D: ("monitor-enter", 1),
    0x1E: ("monitor-exit", 1),
    0x1F: ("check-cast", 2),
    0x20: ("instance-of", 2),
    0x21: ("array-length", 1),
    0x22: ("new-instance", 2),
    0x23: ("new-array", 2),
    0x24: ("filled-new-array", 3),
    0x25: ("filled-new-array/range", 3),
    0x26: ("fill-array-data", 3),
    0x27: ("throw", 1),
    0x28: ("goto", 1),
    0x29: ("goto/16", 2),
    0x2A: ("goto/32", 3),
    0x2B: ("packed-switch", 3),
    0x2C: ("sparse-switch", 3),
    0x2D: ("cmpl-float", 2),
    0x2E: ("cmpg-float", 2),
    0x2F: ("cmpl-double", 2),
    0x30: ("cmpg-double", 2),
    0x31: ("cmp-long", 2),
    0x32: ("if-eq", 2),
    0x33: ("if-ne", 2),
    0x34: ("if-lt", 2),
    0x35: ("if-ge", 2),
    0x36: ("if-gt", 2),
    0x37: ("if-le", 2),
    0x38: ("if-eqz", 2),
    0x39: ("if-nez", 2),
    0x3A: ("if-ltz", 2),
    0x3B: ("if-gez", 2),
    0x3C: ("if-gtz", 2),
    0x3D: ("if-lez", 2),
    0x44: ("aget", 2),
    0x45: ("aget-wide", 2),
    0x46: ("aget-object", 2),
    0x47: ("aget-boolean", 2),
    0x48: ("aget-byte", 2),
    0x49: ("aget-char", 2),
    0x4A: ("aget-short", 2),
    0x4B: ("aput", 2),
    0x4C: ("aput-wide", 2),
    0x4D: ("aput-object", 2),
    0x4E: ("aput-boolean", 2),
    0x4F: ("aput-byte", 2),
    0x50: ("aput-char", 2),
    0x51: ("aput-short", 2),
    0x52: ("iget", 2),
    0x53: ("iget-wide", 2),
    0x54: ("iget-object", 2),
    0x55: ("iget-boolean", 2),
    0x56: ("iget-byte", 2),
    0x57: ("iget-char", 2),
    0x58: ("iget-short", 2),
    0x59: ("iput", 2),
    0x5A: ("iput-wide", 2),
    0x5B: ("iput-object", 2),
    0x5C: ("iput-boolean", 2),
    0x5D: ("iput-byte", 2),
    0x5E: ("iput-char", 2),
    0x5F: ("iput-short", 2),
    0x60: ("sget", 2),
    0x61: ("sget-wide", 2),
    0x62: ("sget-object", 2),
    0x63: ("sget-boolean", 2),
    0x64: ("sget-byte", 2),
    0x65: ("sget-char", 2),
    0x66: ("sget-short", 2),
    0x67: ("sput", 2),
    0x68: ("sput-wide", 2),
    0x69: ("sput-object", 2),
    0x6A: ("sput-boolean", 2),
    0x6B: ("sput-byte", 2),
    0x6C: ("sput-char", 2),
    0x6D: ("sput-short", 2),
    0x6E: ("invoke-virtual", 3),
    0x6F: ("invoke-super", 3),
    0x70: ("invoke-direct", 3),
    0x71: ("invoke-static", 3),
    0x72: ("invoke-interface", 3),
    0x74: ("invoke-virtual/range", 3),
    0x75: ("invoke-super/range", 3),
    0x76: ("invoke-direct/range", 3),
    0x77: ("invoke-static/range", 3),
    0x78: ("invoke-interface/range", 3),
    0x7B: ("neg-int", 1),
    0x7C: ("not-int", 1),
    0x7D: ("neg-long", 1),
    0x7E: ("not-long", 1),
    0x7F: ("neg-float", 1),
    0x80: ("neg-double", 1),
    0x81: ("int-to-long", 1),
    0x82: ("int-to-float", 1),
    0x83: ("int-to-double", 1),
    0x84: ("long-to-int", 1),
    0x85: ("long-to-float", 1),
    0x86: ("long-to-double", 1),
    0x87: ("float-to-int", 1),
    0x88: ("float-to-long", 1),
    0x89: ("float-to-double", 1),
    0x8A: ("double-to-int", 1),
    0x8B: ("double-to-long", 1),
    0x8C: ("double-to-float", 1),
    0x8D: ("int-to-byte", 1),
    0x8E: ("int-to-char", 1),
    0x8F: ("int-to-short", 1),
    0x90: ("add-int", 2),
    0x91: ("sub-int", 2),
    0x92: ("mul-int", 2),
    0x93: ("div-int", 2),
    0x94: ("rem-int", 2),
    0x95: ("and-int", 2),
    0x96: ("or-int", 2),
    0x97: ("xor-int", 2),
    0x98: ("shl-int", 2),
    0x99: ("shr-int", 2),
    0x9A: ("ushr-int", 2),
    0x9B: ("add-long", 2),
    0x9C: ("sub-long", 2),
    0x9D: ("mul-long", 2),
    0x9E: ("div-long", 2),
    0x9F: ("rem-long", 2),
    0xA0: ("and-long", 2),
    0xA1: ("or-long", 2),
    0xA2: ("xor-long", 2),
    0xA3: ("shl-long", 2),
    0xA4: ("shr-long", 2),
    0xA5: ("ushr-long", 2),
    0xA6: ("add-float", 2),
    0xA7: ("sub-float", 2),
    0xA8: ("mul-float", 2),
    0xA9: ("div-float", 2),
    0xAA: ("rem-float", 2),
    0xAB: ("add-double", 2),
    0xAC: ("sub-double", 2),
    0xAD: ("mul-double", 2),
    0xAE: ("div-double", 2),
    0xAF: ("rem-double", 2),
    0xB0: ("add-int/2addr", 1),
    0xB1: ("sub-int/2addr", 1),
    0xB2: ("mul-int/2addr", 1),
    0xB3: ("div-int/2addr", 1),
    0xB4: ("rem-int/2addr", 1),
    0xB5: ("and-int/2addr", 1),
    0xB6: ("or-int/2addr", 1),
    0xB7: ("xor-int/2addr", 1),
    0xB8: ("shl-int/2addr", 1),
    0xB9: ("shr-int/2addr", 1),
    0xBA: ("ushr-int/2addr", 1),
    0xBB: ("add-long/2addr", 1),
    0xBC: ("sub-long/2addr", 1),
    0xBD: ("mul-long/2addr", 1),
    0xBE: ("div-long/2addr", 1),
    0xBF: ("rem-long/2addr", 1),
    0xC0: ("and-long/2addr", 1),
    0xC1: ("or-long/2addr", 1),
    0xC2: ("xor-long/2addr", 1),
    0xC3: ("shl-long/2addr", 1),
    0xC4: ("shr-long/2addr", 1),
    0xC5: ("ushr-long/2addr", 1),
    0xC6: ("add-float/2addr", 1),
    0xC7: ("sub-float/2addr", 1),
    0xC8: ("mul-float/2addr", 1),
    0xC9: ("div-float/2addr", 1),
    0xCA: ("rem-float/2addr", 1),
    0xCB: ("add-double/2addr", 1),
    0xCC: ("sub-double/2addr", 1),
    0xCD: ("mul-double/2addr", 1),
    0xCE: ("div-double/2addr", 1),
    0xCF: ("rem-double/2addr", 1),
    0xD0: ("add-int/lit16", 2),
    0xD1: ("rsub-int", 2),
    0xD2: ("mul-int/lit16", 2),
    0xD3: ("div-int/lit16", 2),
    0xD4: ("rem-int/lit16", 2),
    0xD5: ("and-int/lit16", 2),
    0xD6: ("or-int/lit16", 2),
    0xD7: ("xor-int/lit16", 2),
    0xD8: ("add-int/lit8", 2),
    0xD9: ("rsub-int/lit8", 2),
    0xDA: ("mul-int/lit8", 2),
    0xDB: ("div-int/lit8", 2),
    0xDC: ("rem-int/lit8", 2),
    0xDD: ("and-int/lit8", 2),
    0xDE: ("or-int/lit8", 2),
    0xDF: ("xor-int/lit8", 2),
    0xE0: ("shl-int/lit8", 2),
    0xE1: ("shr-int/lit8", 2),
    0xE2: ("ushr-int/lit8", 2),
    # DEX 038 / 039 opcodes
    0xFA: ("invoke-polymorphic", 4),
    0xFB: ("invoke-polymorphic/range", 4),
    0xFC: ("invoke-custom", 3),
    0xFD: ("invoke-custom/range", 3),
    0xFE: ("const-method-handle", 2),
    0xFF: ("const-method-type", 2),
}

# Fallback baseline of implemented DEX opcodes in crates/interos-acr/src/runtime.rs
# (all 218 DEX 035 opcodes; DEX 038/039 0xFA..0xFF not yet implemented).
DEFAULT_IMPLEMENTED_OPCODES: Set[int] = {
    op for op in DALVIK_OPCODES if op < 0xFA
}

KNOWN_ABIS: Tuple[str, ...] = (
    "x86_64",
    "arm64-v8a",
    "armeabi-v7a",
    "x86",
    "riscv64",
)

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V31_ID = 0x1B93AD61

WIDEVINE_UUID = "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"

# Namespace classification rules (checked in priority order).
PROPRIETARY_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("com.google.android.gms.", "proprietary_gms"),
    ("com.google.android.play.", "proprietary_play"),
    ("com.android.billingclient.", "proprietary_play"),
    ("com.google.firebase.", "proprietary_firebase"),
    ("com.google.android.apps.", "proprietary_google_apps"),
    ("com.google.android.youtube.", "proprietary_google_apps"),
)

OPEN_NAMESPACE_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("com.google.android.material.", "com.google.android.material.*"),
    ("androidx.", "androidx.*"),
    ("android.", "android.*"),
    ("java.", "java.*"),
    ("javax.", "javax.*"),
    ("kotlin.", "kotlin.*"),
    ("kotlinx.", "kotlinx.*"),
    ("dalvik.", "dalvik.*"),
    ("org.json.", "org.json.*"),
    ("org.xml.", "org.xml.*"),
    ("org.w3c.", "org.w3c.*"),
    ("org.apache.", "org.apache.*"),
)

AOSP_OR_OPEN_BUCKETS: Set[str] = {
    "java.*",
    "javax.*",
    "kotlin.*",
    "kotlinx.*",
    "android.*",
    "androidx.*",
    "com.google.android.material.*",
    "dalvik.*",
    "org.json.*",
    "org.xml.*",
    "org.w3c.*",
    "org.apache.*",
}


class ApkAuditError(ValueError):
    """Raised when an APK or DEX payload is malformed or unreadable."""


# ---------------------------------------------------------------------------
# Dynamic ACR Baseline Loader (reads crates/interos-acr & interos-android-format)
# ---------------------------------------------------------------------------
def load_acr_baseline(repo_root: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """Extract implemented DEX opcodes, framework classes, and subsystem status.

    If `crates/interos-acr/src/runtime.rs` and `crates/interos-android-format/src/dex.rs`
    exist under `repo_root`, parses them live so the audit always reflects the
    current codebase. Otherwise falls back to the built-in snapshot.
    """
    if repo_root is None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent

    dex_rs = repo_root / "crates" / "interos-android-format" / "src" / "dex.rs"
    runtime_rs = repo_root / "crates" / "interos-acr" / "src" / "runtime.rs"
    intent_bundle_rs = repo_root / "crates" / "interos-acr" / "src" / "intent_bundle.rs"

    implemented_opcodes: Set[int] = set(DEFAULT_IMPLEMENTED_OPCODES)
    implemented_classes: Set[str] = set()
    source_mode = "builtin_snapshot"

    if dex_rs.is_file() and runtime_rs.is_file():
        source_mode = "live_repo_scan"
        dex_text = dex_rs.read_text(encoding="utf-8", errors="replace")
        op_consts: Dict[str, int] = {}
        for m in re.finditer(
            r"pub const (OP_[A-Z0-9_]+)\s*:\s*u8\s*=\s*0x([0-9a-fA-F]+);",
            dex_text,
        ):
            op_consts[m.group(1)] = int(m.group(2), 16)

        rt_text = runtime_rs.read_text(encoding="utf-8", errors="replace")
        # Stop before `mod tests` so test-only fixtures are not counted as runtime support.
        tests_idx = rt_text.find("\n#[cfg(test)]\nmod tests")
        if tests_idx == -1:
            tests_idx = rt_text.find("\nmod tests {")
        rt_prod = rt_text[:tests_idx] if tests_idx != -1 else rt_text

        match_idx = rt_prod.find("match opcode {")
        if match_idx != -1 and op_consts:
            match_block = rt_prod[match_idx:]
            used_names = set(re.findall(r"\bOP_[A-Z0-9_]+\b", match_block))
            parsed_ops = {op_consts[n] for n in used_names if n in op_consts}
            if parsed_ops:
                implemented_opcodes = parsed_ops

        combined = rt_prod
        if intent_bundle_rs.is_file():
            combined += "\n" + intent_bundle_rs.read_text(
                encoding="utf-8", errors="replace"
            )

        slash_re = re.compile(
            r'"((?:android|androidx|java|javax|kotlin|kotlinx|dalvik|org|com|sun)/[A-Za-z0-9_/$]+)"'
        )
        ldesc_re = re.compile(
            r'"L((?:android|androidx|java|javax|kotlin|kotlinx|dalvik|org|com|sun)/[A-Za-z0-9_/$]+);"'
        )
        for cls in slash_re.findall(combined):
            implemented_classes.add(cls.replace("/", "."))
        for cls in ldesc_re.findall(combined):
            implemented_classes.add(cls.replace("/", "."))

    subsystems = {
        "dex_vm": {
            "status": "implemented_dex035",
            "implemented_opcode_count": len(implemented_opcodes),
            "missing_standard_opcodes": [
                f"0x{op:02x} ({DALVIK_OPCODES[op][0]})"
                for op in sorted(DALVIK_OPCODES)
                if op not in implemented_opcodes
            ],
        },
        "jni": {
            "status": "partial_unwired",
            "notes": (
                "Safe #![no_std] JniEnv/JavaVM ref & field bridge exists in jni.rs, "
                "but System.loadLibrary and native-method C ABI trampolines are not "
                "yet wired into DalvikVmState."
            ),
        },
        "elf_bionic": {
            "status": "parser_and_mediator_only",
            "notes": (
                "LoadedElf parses ELF headers/segments/relocations with W^X policy and "
                "BionicMediator handles __android_log_print, 8 system properties, and "
                "quota-tracked malloc/free; no live .so machine-code execution, "
                "dlopen/dlsym, full libc/libm/pthread, or ARM64-on-x86_64 translation."
            ),
        },
        "sqlite": {
            "status": "partial_in_memory",
            "notes": (
                "Pure-Rust in-memory SQLiteDatabase/SQLiteOpenHelper/Cursor engine in "
                "runtime.rs; not full C libsqlite3 (no WAL, FTS, triggers, or on-disk .db)."
            ),
        },
        "canvas_egl_gles": {
            "status": "2d_drawlist_only_no_egl_gles",
            "notes": (
                "Bounded 2D DrawList + software rasterizer for View hierarchy in draw.rs; "
                "no full Canvas path/shader pipeline and zero EGL/GLES20/GLES30/Vulkan."
            ),
        },
        "binder_aidl": {
            "status": "mediated_parcel_subset",
            "notes": (
                "Capability-checked BinderMediator, Parcel reader/writer, and "
                "AidlServiceManager in binder.rs; not a full Android servicemanager "
                "or arbitrary app-to-app AIDL proxy/stub runtime."
            ),
        },
        "threading_gc": {
            "status": "cooperative_threads_and_mark_sweep_gc",
            "notes": (
                "Cooperative JavaThreadState scheduler, MonitorRecord wait/notify, "
                "and mark-and-sweep GC implemented in runtime.rs."
            ),
        },
        "permissions_vfs": {
            "status": "fail_closed_capability_enforced",
            "notes": (
                "Fail-closed required_permission_for() checks in runtime.rs and "
                "root-jailed AndroidSandboxFs in vfs.rs."
            ),
        },
    }

    return {
        "source_mode": source_mode,
        "implemented_opcodes": implemented_opcodes,
        "implemented_classes": implemented_classes,
        "subsystems": subsystems,
    }


# ---------------------------------------------------------------------------
# APK Signing Block & ZIP Metadata Inspection
# ---------------------------------------------------------------------------
def detect_apk_signing_block(apk_bytes: bytes) -> Dict[str, Any]:
    """Detect APK Signing Block v2/v3/v3.1 immediately before ZIP Central Directory."""
    result: Dict[str, Any] = {
        "present": False,
        "v2_scheme": False,
        "v3_scheme": False,
        "v31_scheme": False,
        "block_ids": [],
    }
    # Locate ZIP End of Central Directory (EOCD): PK\x05\x06 within last 65557 bytes.
    search_start = max(0, len(apk_bytes) - 65557)
    eocd_pos = apk_bytes.rfind(b"PK\x05\x06", search_start)
    if eocd_pos == -1 or eocd_pos + 22 > len(apk_bytes):
        return result

    cd_offset = struct.unpack_from("<I", apk_bytes, eocd_pos + 16)[0]
    if cd_offset < 32 or cd_offset > eocd_pos:
        return result

    magic = apk_bytes[cd_offset - 16 : cd_offset]
    if magic != APK_SIG_BLOCK_MAGIC:
        return result

    result["present"] = True
    # Parse APK Signing Block size and ID-value pairs.
    block_size_footer = struct.unpack_from("<Q", apk_bytes, cd_offset - 24)[0]
    block_start = cd_offset - block_size_footer - 8
    if block_start < 0 or block_start + 8 > cd_offset - 24:
        return result

    block_size_header = struct.unpack_from("<Q", apk_bytes, block_start)[0]
    if block_size_header != block_size_footer:
        return result

    pos = block_start + 8
    pairs_end = cd_offset - 24
    block_ids: List[str] = []
    while pos + 12 <= pairs_end:
        pair_len = struct.unpack_from("<Q", apk_bytes, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > pairs_end:
            break
        pair_id = struct.unpack_from("<I", apk_bytes, pos + 8)[0]
        block_ids.append(f"0x{pair_id:08x}")
        if pair_id == APK_SIG_SCHEME_V2_ID:
            result["v2_scheme"] = True
        elif pair_id == APK_SIG_SCHEME_V3_ID:
            result["v3_scheme"] = True
        elif pair_id == APK_SIG_SCHEME_V31_ID:
            result["v31_scheme"] = True
        pos += 8 + pair_len

    result["block_ids"] = block_ids
    return result


# ---------------------------------------------------------------------------
# DEX Binary Parser & Bytecode Decoder
# ---------------------------------------------------------------------------
def _read_uleb128(data: bytes, offset: int) -> Tuple[int, int]:
    """Decode an unsigned LEB128 integer starting at `offset`."""
    result = 0
    shift = 0
    length = len(data)
    while True:
        if offset >= length:
            raise ApkAuditError("Truncated ULEB128 in DEX stream")
        b = data[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
        if shift > 35:
            raise ApkAuditError("Malformed ULEB128 (>5 bytes) in DEX stream")
    return result, offset


def _descriptor_to_dotted(desc: str) -> Optional[str]:
    """Convert a JVM type descriptor like `Ljava/lang/String;` to `java.lang.String`.

    Unwraps array prefixes (`[`) and returns `None` for primitives (`I`, `V`, etc.).
    """
    s = desc.lstrip("[")
    if len(s) >= 3 and s[0] == "L" and s[-1] == ";":
        return s[1:-1].replace("/", ".")
    return None


def parse_dex(data: bytes, name: str = "classes.dex") -> Dict[str, Any]:
    """Parse a single DEX file: header, pools, class_defs, and bytecode opcodes."""
    if len(data) < 112:
        raise ApkAuditError(f"{name}: DEX truncated ({len(data)} bytes < 112)")

    magic = data[:8]
    if not (
        magic[:4] == b"dex\n"
        and magic[7:8] == b"\x00"
        and magic[4:7].isdigit()
    ):
        raise ApkAuditError(f"{name}: invalid DEX magic {magic!r}")

    dex_version = magic[4:7].decode("ascii")
    (
        file_size,
        header_size,
        endian_tag,
        _link_size,
        _link_off,
        _map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
    ) = struct.unpack_from("<18I", data, 32)

    if endian_tag != 0x12345678:
        raise ApkAuditError(f"{name}: unsupported DEX endian_tag 0x{endian_tag:08x}")
    if header_size < 112:
        raise ApkAuditError(f"{name}: invalid DEX header_size {header_size}")
    if file_size > len(data):
        raise ApkAuditError(
            f"{name}: declared file_size {file_size} exceeds buffer {len(data)}"
        )

    # 1. string_ids
    strings: List[str] = []
    if string_ids_size > 0:
        if string_ids_off + string_ids_size * 4 > len(data):
            raise ApkAuditError(f"{name}: string_ids table out of bounds")
        str_offs = struct.unpack_from(f"<{string_ids_size}I", data, string_ids_off)
        for off in str_offs:
            if off >= len(data):
                raise ApkAuditError(f"{name}: string_data_off {off} out of bounds")
            _utf16_len, pos = _read_uleb128(data, off)
            nul = data.find(b"\x00", pos)
            if nul == -1:
                raise ApkAuditError(f"{name}: unterminated DEX string at {off}")
            strings.append(data[pos:nul].decode("utf-8", errors="replace"))

    # 2. type_ids
    type_descriptors: List[str] = []
    if type_ids_size > 0:
        if type_ids_off + type_ids_size * 4 > len(data):
            raise ApkAuditError(f"{name}: type_ids table out of bounds")
        desc_idxs = struct.unpack_from(f"<{type_ids_size}I", data, type_ids_off)
        for idx in desc_idxs:
            if idx >= len(strings):
                raise ApkAuditError(f"{name}: type_id descriptor_idx {idx} out of bounds")
            type_descriptors.append(strings[idx])

    # 3. proto_ids (validate bounds)
    if proto_ids_size > 0 and proto_ids_off + proto_ids_size * 12 > len(data):
        raise ApkAuditError(f"{name}: proto_ids table out of bounds")

    # 4. method_ids -> referenced class & method names
    referenced_method_classes: Counter[str] = Counter()
    if method_ids_size > 0:
        if method_ids_off + method_ids_size * 8 > len(data):
            raise ApkAuditError(f"{name}: method_ids table out of bounds")
        for i in range(method_ids_size):
            class_idx, _proto_idx, _name_idx = struct.unpack_from(
                "<HHI", data, method_ids_off + i * 8
            )
            if class_idx < len(type_descriptors):
                dotted = _descriptor_to_dotted(type_descriptors[class_idx])
                if dotted:
                    referenced_method_classes[dotted] += 1

    # 5. class_defs & bytecode decoding
    defined_classes: Set[str] = set()
    opcode_counts: Counter[int] = Counter()
    methods_with_code = 0
    total_code_units = 0
    pseudo_payloads = Counter()
    decode_warnings = 0

    if class_defs_size > 0:
        if class_defs_off + class_defs_size * 32 > len(data):
            raise ApkAuditError(f"{name}: class_defs table out of bounds")
        for i in range(class_defs_size):
            base = class_defs_off + i * 32
            (
                class_idx,
                _access_flags,
                _superclass_idx,
                _interfaces_off,
                _source_file_idx,
                _annotations_off,
                class_data_off,
                _static_values_off,
            ) = struct.unpack_from("<8I", data, base)

            if class_idx < len(type_descriptors):
                dotted = _descriptor_to_dotted(type_descriptors[class_idx])
                if dotted:
                    defined_classes.add(dotted)

            if class_data_off == 0:
                continue
            if class_data_off >= len(data):
                raise ApkAuditError(f"{name}: class_data_off {class_data_off} out of bounds")

            pos = class_data_off
            static_fields_size, pos = _read_uleb128(data, pos)
            instance_fields_size, pos = _read_uleb128(data, pos)
            direct_methods_size, pos = _read_uleb128(data, pos)
            virtual_methods_size, pos = _read_uleb128(data, pos)

            # Skip encoded_field entries (2 ULEB128s each)
            for _ in range(static_fields_size + instance_fields_size):
                _, pos = _read_uleb128(data, pos)
                _, pos = _read_uleb128(data, pos)

            # Read encoded_method entries (3 ULEB128s each)
            for _ in range(direct_methods_size + virtual_methods_size):
                _, pos = _read_uleb128(data, pos)  # method_idx_diff
                _, pos = _read_uleb128(data, pos)  # access_flags
                code_off, pos = _read_uleb128(data, pos)
                if code_off == 0:
                    continue
                if code_off + 16 > len(data):
                    raise ApkAuditError(f"{name}: code_item at {code_off} out of bounds")
                insns_size = struct.unpack_from("<I", data, code_off + 12)[0]
                insns_start = code_off + 16
                insns_end = insns_start + insns_size * 2
                if insns_end > len(data):
                    raise ApkAuditError(
                        f"{name}: code_item insns ({insns_size} units) out of bounds"
                    )

                methods_with_code += 1
                total_code_units += insns_size
                units = struct.unpack_from(f"<{insns_size}H", data, insns_start)
                pc = 0
                while pc < insns_size:
                    word = units[pc]
                    op = word & 0xFF
                    if op == 0x00 and word != 0x0000:
                        # Dalvik pseudo-instruction payloads
                        if word == 0x0100 and pc + 1 < insns_size:
                            # packed-switch-payload: 4 + 2 * size
                            sz = units[pc + 1]
                            pseudo_payloads["packed-switch-payload"] += 1
                            pc += 4 + 2 * sz
                            continue
                        elif word == 0x0200 and pc + 1 < insns_size:
                            # sparse-switch-payload: 2 + 4 * size
                            sz = units[pc + 1]
                            pseudo_payloads["sparse-switch-payload"] += 1
                            pc += 2 + 4 * sz
                            continue
                        elif word == 0x0300 and pc + 3 < insns_size:
                            # fill-array-data-payload: 4 + ceil(elem_width * size / 2)
                            elem_w = units[pc + 1]
                            arr_sz = units[pc + 2] | (units[pc + 3] << 16)
                            pseudo_payloads["fill-array-data-payload"] += 1
                            pc += 4 + (elem_w * arr_sz + 1) // 2
                            continue

                    opcode_counts[op] += 1
                    info = DALVIK_OPCODES.get(op)
                    if info is None:
                        decode_warnings += 1
                        pc += 1
                    else:
                        pc += info[1]

    # Collect all referenced classes from type_ids
    referenced_types: Set[str] = set()
    for desc in type_descriptors:
        dotted = _descriptor_to_dotted(desc)
        if dotted:
            referenced_types.add(dotted)

    widevine_strings = any(
        (WIDEVINE_UUID in s.lower() or "widevine" in s.lower()) for s in strings
    )

    return {
        "name": name,
        "dex_version": dex_version,
        "file_size": file_size,
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "proto_count": proto_ids_size,
        "field_count": field_ids_size,
        "method_count": method_ids_size,
        "class_def_count": class_defs_size,
        "methods_with_code": methods_with_code,
        "total_code_units": total_code_units,
        "defined_classes": defined_classes,
        "referenced_types": referenced_types,
        "referenced_method_classes": referenced_method_classes,
        "opcode_counts": opcode_counts,
        "pseudo_payloads": dict(pseudo_payloads),
        "decode_warnings": decode_warnings,
        "widevine_strings_detected": widevine_strings,
    }


# ---------------------------------------------------------------------------
# Namespace & API Classification
# ---------------------------------------------------------------------------
def classify_namespace_by_prefix(dotted_class: str) -> str:
    """Classify any dotted class name by package prefix (ignoring whether bundled)."""
    for prefix, bucket in PROPRIETARY_PREFIXES:
        if dotted_class.startswith(prefix):
            return bucket
    for prefix, bucket in OPEN_NAMESPACE_PREFIXES:
        if dotted_class.startswith(prefix):
            return bucket
    return "app_or_third_party"


def classify_class_namespace(dotted_class: str, defined_classes: Set[str]) -> str:
    """Classify a dotted Java/Kotlin class name into a compatibility bucket.

    Proprietary GMS/Play/Firebase SDKs are always classified as proprietary even
    when their client stubs are statically bundled inside `class_defs`.
    """
    for prefix, bucket in PROPRIETARY_PREFIXES:
        if dotted_class.startswith(prefix):
            return bucket
    if dotted_class in defined_classes:
        return "app_internal"
    for prefix, bucket in OPEN_NAMESPACE_PREFIXES:
        if dotted_class.startswith(prefix):
            return bucket
    return "third_party_other"


def _read_zip_entry(
    zf: zipfile.ZipFile,
    apk_bytes: bytes,
    entry_name: str,
    apk_name: str,
    lenient_zero_crc: bool,
    zero_crc_warnings: List[str],
) -> bytes:
    """Read a ZIP entry, optionally tolerating stored entries with header CRC == 0."""
    try:
        return zf.read(entry_name)
    except zipfile.BadZipFile as exc:
        info = zf.getinfo(entry_name)
        if lenient_zero_crc and info.compress_type == zipfile.ZIP_STORED and info.CRC == 0:
            # Parse local file header at info.header_offset to slice raw stored bytes.
            off = info.header_offset
            if off + 30 <= len(apk_bytes) and apk_bytes[off : off + 4] == b"PK\x03\x04":
                fname_len, extra_len = struct.unpack_from("<HH", apk_bytes, off + 26)
                data_start = off + 30 + fname_len + extra_len
                data_end = data_start + info.file_size
                if data_end <= len(apk_bytes):
                    zero_crc_warnings.append(entry_name)
                    return apk_bytes[data_start:data_end]
        raise ApkAuditError(
            f"{apk_name}: corrupted ZIP entry {entry_name}: {exc}"
        ) from exc
    except (RuntimeError, zlib.error) as exc:
        raise ApkAuditError(
            f"{apk_name}: corrupted ZIP entry {entry_name}: {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Single APK Auditor
# ---------------------------------------------------------------------------
def audit_apk(
    apk_path: pathlib.Path,
    baseline: Dict[str, Any],
    lenient_zero_crc: bool = False,
) -> Dict[str, Any]:
    """Inspect a single `.apk` file and return a structured compatibility report."""
    apk_path = pathlib.Path(apk_path)
    if not apk_path.is_file():
        raise ApkAuditError(f"APK file not found: {apk_path}")

    apk_bytes = apk_path.read_bytes()
    file_size = len(apk_bytes)
    signing_block = detect_apk_signing_block(apk_bytes)

    try:
        zf = zipfile.ZipFile(apk_path, "r")
    except zipfile.BadZipFile as exc:
        raise ApkAuditError(f"{apk_path.name}: malformed ZIP/APK archive: {exc}") from exc

    with zf:
        infos = zf.infolist()
        entry_names = [zi.filename for zi in infos]

        # Signing (v1 JAR)
        sf_files = [
            n
            for n in entry_names
            if n.upper().startswith("META-INF/") and n.upper().endswith(".SF")
        ]
        cert_files = [
            n
            for n in entry_names
            if n.upper().startswith("META-INF/")
            and n.upper().endswith((".RSA", ".DSA", ".EC"))
        ]

        # Native libraries grouped by ABI
        native_libs_by_abi: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for zi in infos:
            parts = zi.filename.split("/")
            if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                abi = parts[1]
                native_libs_by_abi[abi].append(
                    {
                        "name": parts[2],
                        "path": zi.filename,
                        "uncompressed_bytes": zi.file_size,
                    }
                )
        for abi in native_libs_by_abi:
            native_libs_by_abi[abi].sort(key=lambda x: x["name"])

        # DEX files (classes.dex, classes2.dex, ...)
        dex_entries = sorted(
            [
                n
                for n in entry_names
                if re.fullmatch(r"classes\d*\.dex", n) is not None
            ],
            key=lambda s: (0 if s == "classes.dex" else int(s[7:-4])),
        )
        if not dex_entries:
            raise ApkAuditError(f"{apk_path.name}: no classes*.dex found in APK")

        has_manifest = "AndroidManifest.xml" in entry_names
        has_resources_arsc = "resources.arsc" in entry_names

        dex_reports: List[Dict[str, Any]] = []
        all_defined_classes: Set[str] = set()
        all_referenced_types: Set[str] = set()
        all_referenced_method_classes: Counter[str] = Counter()
        total_opcode_counts: Counter[int] = Counter()
        widevine_string_hit = False
        zero_crc_warnings: List[str] = []

        for dex_name in dex_entries:
            dex_bytes = _read_zip_entry(
                zf,
                apk_bytes,
                dex_name,
                apk_path.name,
                lenient_zero_crc=lenient_zero_crc,
                zero_crc_warnings=zero_crc_warnings,
            )
            parsed = parse_dex(dex_bytes, name=dex_name)
            dex_reports.append(
                {
                    "name": parsed["name"],
                    "dex_version": parsed["dex_version"],
                    "file_size": parsed["file_size"],
                    "class_def_count": parsed["class_def_count"],
                    "method_count": parsed["method_count"],
                    "methods_with_code": parsed["methods_with_code"],
                    "total_code_units": parsed["total_code_units"],
                    "decode_warnings": parsed["decode_warnings"],
                }
            )
            all_defined_classes.update(parsed["defined_classes"])
            all_referenced_types.update(parsed["referenced_types"])
            all_referenced_method_classes.update(parsed["referenced_method_classes"])
            total_opcode_counts.update(parsed["opcode_counts"])
            widevine_string_hit = widevine_string_hit or parsed["widevine_strings_detected"]

    # Opcode analysis vs ACR runtime baseline
    implemented_opcodes: Set[int] = baseline["implemented_opcodes"]
    implemented_classes: Set[str] = baseline["implemented_classes"]

    opcode_histogram: Dict[str, int] = {}
    unimplemented_opcodes: List[Dict[str, Any]] = []
    for op, count in total_opcode_counts.most_common():
        mnemonic = DALVIK_OPCODES[op][0] if op in DALVIK_OPCODES else "unknown"
        key = f"0x{op:02x} {mnemonic}"
        opcode_histogram[key] = count
        if op not in implemented_opcodes:
            unimplemented_opcodes.append(
                {
                    "opcode_hex": f"0x{op:02x}",
                    "mnemonic": mnemonic,
                    "count": count,
                    "standard_dalvik": op in DALVIK_OPCODES,
                }
            )

    # Namespace breakdown (all referenced external classes + bundled library breakdown)
    namespace_classes: Dict[str, Set[str]] = defaultdict(set)
    namespace_method_refs: Counter[str] = Counter()
    bundled_library_classes: Dict[str, Set[str]] = defaultdict(set)

    all_seen_classes = all_referenced_types | all_defined_classes
    for cls in all_seen_classes:
        bucket = classify_class_namespace(cls, all_defined_classes)
        namespace_classes[bucket].add(cls)
        if cls in all_defined_classes:
            lib_bucket = classify_namespace_by_prefix(cls)
            bundled_library_classes[lib_bucket].add(cls)
    for cls, mcount in all_referenced_method_classes.items():
        bucket = classify_class_namespace(cls, all_defined_classes)
        namespace_method_refs[bucket] += mcount

    # Separate AOSP/open external APIs vs proprietary GMS/Play/Firebase/Widevine
    proprietary_buckets = (
        "proprietary_gms",
        "proprietary_play",
        "proprietary_firebase",
        "proprietary_google_apps",
    )
    proprietary_details: Dict[str, Any] = {}
    total_proprietary_classes = 0
    for b in proprietary_buckets:
        cls_list = sorted(namespace_classes.get(b, set()))
        total_proprietary_classes += len(cls_list)
        if cls_list:
            proprietary_details[b] = {
                "class_count": len(cls_list),
                "method_ref_count": namespace_method_refs.get(b, 0),
                "sample_classes": cls_list[:20],
            }

    media_drm_referenced = "android.media.MediaDrm" in all_seen_classes
    widevine_classes = sorted(
        c
        for c in all_seen_classes
        if "widevine" in c.lower()
    )
    widevine_detected = bool(widevine_classes) or widevine_string_hit

    # Open/AOSP external framework classes missing from crates/interos-acr
    open_external_classes: Set[str] = set()
    for b in AOSP_OR_OPEN_BUCKETS:
        open_external_classes.update(namespace_classes.get(b, set()))

    missing_open_classes: List[Tuple[str, int]] = []
    covered_open_classes: Set[str] = set()
    for cls in open_external_classes:
        if cls in implemented_classes:
            covered_open_classes.add(cls)
        else:
            missing_open_classes.append(
                (cls, all_referenced_method_classes.get(cls, 0))
            )
    missing_open_classes.sort(key=lambda item: (-item[1], item[0]))

    # Package-level aggregation of missing open APIs (e.g., java.nio.channels, android.graphics)
    missing_by_package: Counter[str] = Counter()
    missing_method_refs_by_package: Counter[str] = Counter()
    for cls, mrefs in missing_open_classes:
        pkg = cls.rsplit(".", 1)[0] if "." in cls else cls
        missing_by_package[pkg] += 1
        missing_method_refs_by_package[pkg] += mrefs

    # Native ABI summary
    abis_present = sorted(native_libs_by_abi.keys())
    has_x86_64 = "x86_64" in native_libs_by_abi
    has_arm64 = "arm64-v8a" in native_libs_by_abi
    native_lib_total = sum(len(v) for v in native_libs_by_abi.values())

    return {
        "apk_path": str(apk_path),
        "apk_name": apk_path.name,
        "zip_metadata": {
            "file_size_bytes": file_size,
            "entry_count": len(infos),
            "has_android_manifest": has_manifest,
            "has_resources_arsc": has_resources_arsc,
            "zero_crc_warnings": zero_crc_warnings,
            "signing": {
                "v1_jar_signed": bool(sf_files),
                "v1_sf_entries": sf_files,
                "v1_cert_entries": cert_files,
                "apk_sig_block_v2_v3": signing_block,
            },
        },
        "native_libraries": {
            "total_so_entries": native_lib_total,
            "abis_present": abis_present,
            "has_x86_64": has_x86_64,
            "has_arm64_v8a": has_arm64,
            "known_abi_counts": {
                abi: len(native_libs_by_abi.get(abi, [])) for abi in KNOWN_ABIS
            },
            "by_abi": dict(native_libs_by_abi),
        },
        "dex_summary": {
            "multidex_count": len(dex_entries),
            "dex_files": dex_reports,
            "total_defined_classes": len(all_defined_classes),
            "total_method_ids": sum(d["method_count"] for d in dex_reports),
            "total_methods_with_code": sum(d["methods_with_code"] for d in dex_reports),
            "total_code_units": sum(d["total_code_units"] for d in dex_reports),
            "total_instructions_decoded": sum(total_opcode_counts.values()),
            "unique_opcodes_used": len(total_opcode_counts),
            "unimplemented_opcodes": unimplemented_opcodes,
            "opcode_histogram": opcode_histogram,
        },
        "api_namespaces": {
            bucket: {
                "class_count": len(cls_set),
                "method_ref_count": namespace_method_refs.get(bucket, 0),
            }
            for bucket, cls_set in sorted(
                namespace_classes.items(), key=lambda kv: (-len(kv[1]), kv[0])
            )
        },
        "bundled_library_namespaces": {
            bucket: len(cls_set)
            for bucket, cls_set in sorted(
                bundled_library_classes.items(), key=lambda kv: (-len(kv[1]), kv[0])
            )
        },
        "aosp_open_api_coverage": {
            "total_open_external_classes": len(open_external_classes),
            "covered_by_acr_count": len(covered_open_classes),
            "missing_from_acr_count": len(missing_open_classes),
            "top_missing_classes": [
                {"class": c, "method_refs": m} for c, m in missing_open_classes[:40]
            ],
            "top_missing_packages": [
                {
                    "package": pkg,
                    "missing_classes": missing_by_package[pkg],
                    "method_refs": mrefs,
                }
                for pkg, mrefs in missing_method_refs_by_package.most_common(25)
            ],
        },
        "proprietary_dependencies": {
            "has_proprietary_gms_or_play": total_proprietary_classes > 0,
            "total_proprietary_classes": total_proprietary_classes,
            "by_vendor_bucket": proprietary_details,
            "widevine_drm": {
                "detected": widevine_detected,
                "media_drm_api_referenced": media_drm_referenced,
                "classes": widevine_classes,
                "widevine_string_marker": widevine_string_hit,
            },
        },
    }


def audit_targets(
    targets: Sequence[pathlib.Path],
    repo_root: Optional[pathlib.Path] = None,
    lenient_zero_crc: bool = False,
) -> Dict[str, Any]:
    """Audit one or more `.apk` files or directories of `.apk` files."""
    baseline = load_acr_baseline(repo_root=repo_root)
    apk_paths: List[pathlib.Path] = []
    for t in targets:
        p = pathlib.Path(t)
        if p.is_dir():
            apk_paths.extend(sorted(p.rglob("*.apk")))
        else:
            apk_paths.append(p)

    reports: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for apk in apk_paths:
        try:
            reports.append(audit_apk(apk, baseline, lenient_zero_crc=lenient_zero_crc))
        except ApkAuditError as exc:
            errors.append({"apk_path": str(apk), "error": str(exc)})

    # Corpus-wide aggregation
    corpus_unimpl_ops: Counter[str] = Counter()
    corpus_missing_pkgs: Counter[str] = Counter()
    corpus_missing_cls: Counter[str] = Counter()
    corpus_missing_cls_apks: Counter[str] = Counter()
    apks_with_native = 0
    apks_with_proprietary = 0

    for rep in reports:
        for u in rep["dex_summary"]["unimplemented_opcodes"]:
            corpus_unimpl_ops[f"{u['opcode_hex']} {u['mnemonic']}"] += u["count"]
        if rep["native_libraries"]["total_so_entries"] > 0:
            apks_with_native += 1
        if rep["proprietary_dependencies"]["has_proprietary_gms_or_play"]:
            apks_with_proprietary += 1
        for item in rep["aosp_open_api_coverage"]["top_missing_packages"]:
            corpus_missing_pkgs[item["package"]] += item["method_refs"]
        for item in rep["aosp_open_api_coverage"]["top_missing_classes"]:
            corpus_missing_cls[item["class"]] += item["method_refs"]
            corpus_missing_cls_apks[item["class"]] += 1

    return {
        "acr_baseline": {
            "source_mode": baseline["source_mode"],
            "implemented_opcode_count": len(baseline["implemented_opcodes"]),
            "implemented_framework_class_count": len(baseline["implemented_classes"]),
            "subsystems": baseline["subsystems"],
        },
        "corpus_summary": {
            "apks_audited": len(reports),
            "apks_failed": len(errors),
            "apks_with_native_libs": apks_with_native,
            "apks_with_proprietary_gms_or_play": apks_with_proprietary,
            "unimplemented_opcodes_total": dict(corpus_unimpl_ops.most_common()),
            "top_missing_open_packages": [
                {"package": pkg, "total_method_refs": cnt}
                for pkg, cnt in corpus_missing_pkgs.most_common(20)
            ],
            "top_missing_open_classes": [
                {
                    "class": cls,
                    "total_method_refs": cnt,
                    "apks_affected": corpus_missing_cls_apks[cls],
                }
                for cls, cnt in corpus_missing_cls.most_common(25)
            ],
        },
        "apks": reports,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Human-Readable Report Formatter
# ---------------------------------------------------------------------------
def format_human_report(result: Dict[str, Any]) -> str:
    """Render a concise human-readable summary of the audit result."""
    lines: List[str] = []
    base = result["acr_baseline"]
    lines.append("=== InterOS ACR Compatibility Audit ===")
    lines.append(
        f"ACR baseline ({base['source_mode']}): "
        f"{base['implemented_opcode_count']} DEX opcodes, "
        f"{base['implemented_framework_class_count']} framework classes"
    )
    cs = result["corpus_summary"]
    lines.append(
        f"Corpus: {cs['apks_audited']} APK(s) audited, {cs['apks_failed']} failed, "
        f"{cs['apks_with_native_libs']} with native .so, "
        f"{cs['apks_with_proprietary_gms_or_play']} with proprietary GMS/Play refs"
    )
    lines.append("")

    for rep in result["apks"]:
        zm = rep["zip_metadata"]
        sig = zm["signing"]
        sb = sig["apk_sig_block_v2_v3"]
        dex = rep["dex_summary"]
        nat = rep["native_libraries"]
        cov = rep["aosp_open_api_coverage"]
        prop = rep["proprietary_dependencies"]

        sig_tags = []
        if sig["v1_jar_signed"]:
            sig_tags.append("v1-JAR")
        if sb["v2_scheme"]:
            sig_tags.append("v2")
        if sb["v3_scheme"]:
            sig_tags.append("v3")
        if sb["v31_scheme"]:
            sig_tags.append("v3.1")
        if sb["present"] and not (sb["v2_scheme"] or sb["v3_scheme"] or sb["v31_scheme"]):
            sig_tags.append("sig-block")
        sig_str = ", ".join(sig_tags) if sig_tags else "unsigned"

        lines.append(f"--- {rep['apk_name']} ({zm['file_size_bytes']:,} bytes, {zm['entry_count']} ZIP entries, signing: {sig_str}) ---")
        lines.append(
            f"  DEX: {dex['multidex_count']} file(s), "
            f"{dex['total_defined_classes']:,} classes, "
            f"{dex['total_method_ids']:,} method_ids, "
            f"{dex['total_instructions_decoded']:,} insns ({dex['unique_opcodes_used']} unique opcodes)"
        )
        if dex["unimplemented_opcodes"]:
            u_str = ", ".join(
                f"{u['opcode_hex']} {u['mnemonic']} ({u['count']})"
                for u in dex["unimplemented_opcodes"]
            )
            lines.append(f"  UNIMPLEMENTED DEX OPCODES: {u_str}")
        else:
            lines.append("  Unimplemented DEX opcodes: none (100% opcode coverage)")

        if nat["total_so_entries"] > 0:
            abi_summary = ", ".join(
                f"{abi}:{len(libs)}" for abi, libs in sorted(nat["by_abi"].items())
            )
            lines.append(f"  Native .so ({nat['total_so_entries']} total): {abi_summary}")
        else:
            lines.append("  Native .so: none (pure DEX)")

        lines.append(
            f"  AOSP/Open APIs: {cov['covered_by_acr_count']}/{cov['total_open_external_classes']} "
            f"referenced classes present in ACR ({cov['missing_from_acr_count']} missing)"
        )
        if cov["top_missing_packages"]:
            top_pkgs = ", ".join(
                f"{p['package']} ({p['missing_classes']} cls / {p['method_refs']} refs)"
                for p in cov["top_missing_packages"][:6]
            )
            lines.append(f"  Top missing open packages: {top_pkgs}")

        if prop["has_proprietary_gms_or_play"] or prop["widevine_drm"]["detected"]:
            lines.append(
                f"  Proprietary deps: {prop['total_proprietary_classes']} GMS/Play/Firebase class(es), "
                f"Widevine DRM={'YES' if prop['widevine_drm']['detected'] else 'no'}"
            )
        else:
            lines.append("  Proprietary GMS/Play/Widevine deps: none")
        lines.append("")

    for err in result["errors"]:
        lines.append(f"[ERROR] {err['apk_path']}: {err['error']}")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect APK file(s) for InterOS ACR compatibility gaps."
    )
    parser.add_argument(
        "targets",
        nargs="+",
        type=pathlib.Path,
        help="Path(s) to .apk files or directories containing .apk files.",
    )
    parser.add_argument(
        "--json-out",
        type=pathlib.Path,
        default=None,
        help="Write full structured JSON report to this path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout instead of human-readable summary.",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=None,
        help="Optional InterOS repo root for live crates/interos-acr scanning.",
    )
    parser.add_argument(
        "--lenient-zip-crc",
        action="store_true",
        help="Allow reading stored ZIP entries whose header CRC-32 is 0x00000000 (synthetic fixtures).",
    )
    args = parser.parse_args(argv)

    result = audit_targets(
        args.targets,
        repo_root=args.repo_root,
        lenient_zero_crc=args.lenient_zip_crc,
    )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(result, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=False))
    else:
        print(format_human_report(result), end="")

    return 1 if result["errors"] and not result["apks"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
