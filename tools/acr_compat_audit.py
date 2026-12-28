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
def _scan_implemented_framework_methods(text: str) -> Dict[str, Set[str]]:
    """Extract `(dotted_class, method_name)` dispatch arms from Rust runtime code."""
    methods_by_class: Dict[str, Set[str]] = defaultdict(set)
    helper_methods: Dict[str, Set[str]] = {}
    n = len(text)
    cls_re = re.compile(
        r'"((?:android|androidx|java|javax|kotlin|kotlinx|dalvik|org|com|sun)/[A-Za-z0-9_/$]+)"'
    )
    m_re = re.compile(r'"(<init>|<clinit>|[A-Za-z0-9_$]+)"')
    matches_re = re.compile(r"\bmatches!\s*\(\s*method_name\s*,([^)]+)\)")
    helper_call_re = re.compile(r"\bself\.(dispatch_[a-z0-9_]+)\s*\(")

    def _scan_method_name_blocks(body: str) -> Set[str]:
        found: Set[str] = set()
        for gm in matches_re.finditer(body):
            found.update(m_re.findall(gm.group(1)))
        for mm in re.finditer(r"\bmatch\s+method_name\s*\{", body):
            mp = mm.end()
            mdepth = 1
            paren_depth = 0
            marm_start = mp
            min_str = False
            blen = len(body)
            while mp < blen and mdepth > 0:
                mch = body[mp]
                if not min_str and mch == "/" and mp + 1 < blen and body[mp + 1] == "/":
                    nl = body.find("\n", mp + 2)
                    mp = nl + 1 if nl != -1 else blen
                    continue
                if mch == '"' and (mp == 0 or body[mp - 1] != "\\"):
                    # Avoid toggling on Rust char literals `'"'`
                    if not (mp > 0 and body[mp - 1] == "'" and mp + 1 < blen and body[mp + 1] == "'"):
                        min_str = not min_str
                elif not min_str:
                    if mch == "(" and mdepth == 1:
                        paren_depth += 1
                    elif mch == ")" and mdepth == 1 and paren_depth > 0:
                        paren_depth -= 1
                    elif mch == "{":
                        if mdepth == 1:
                            mhdr = body[marm_start:mp]
                            if "=>" in mhdr:
                                mpat = mhdr.split("=>", 1)[0]
                                found.update(m_re.findall(mpat))
                        mdepth += 1
                    elif mch == "}":
                        mdepth -= 1
                        if mdepth == 1:
                            marm_start = mp + 1
                    elif mch == "," and mdepth == 1 and paren_depth == 0:
                        mhdr = body[marm_start:mp]
                        if "=>" in mhdr:
                            mpat = mhdr.split("=>", 1)[0]
                            found.update(m_re.findall(mpat))
                        marm_start = mp + 1
                mp += 1
        return found

    # Pre-scan helper methods like `fn dispatch_context_method(...)`
    for hm in re.finditer(r"\bfn\s+(dispatch_[a-z0-9_]+)\b[^{]*\{", text):
        hname = hm.group(1)
        if hname in ("dispatch_framework_method", "dispatch_framework_method_with_host", "dispatch_framework_method_inner"):
            continue
        hp = hm.end()
        hdepth = 1
        hin_str = False
        while hp < n and hdepth > 0:
            hch = text[hp]
            if hch == '"' and (hp == 0 or text[hp - 1] != "\\"):
                hin_str = not hin_str
            elif not hin_str:
                if hch == "{":
                    hdepth += 1
                elif hch == "}":
                    hdepth -= 1
            hp += 1
        helper_methods[hname] = _scan_method_name_blocks(text[hm.end() : hp])

    # Scan `match class { ... }` blocks
    for m in re.finditer(r"\bmatch\s+class\s*\{", text):
        pos = m.end()
        depth = 1
        cur_classes: List[str] = []
        hdr_has_match_method = False
        hdr_guard_methods: Set[str] = set()
        arm_start = pos
        p = pos
        in_str = False
        while p < n and depth > 0:
            ch = text[p]
            if ch == '"' and (p == 0 or text[p - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    if depth == 1:
                        hdr = text[arm_start:p]
                        if "=>" in hdr:
                            pat_part, rhs_part = hdr.split("=>", 1)
                            cur_classes = [
                                c.replace("/", ".") for c in cls_re.findall(pat_part)
                            ]
                            hdr_guard_methods = set()
                            for gm in matches_re.finditer(pat_part):
                                hdr_guard_methods.update(m_re.findall(gm.group(1)))
                            hdr_has_match_method = bool(
                                re.search(r"\bmatch\s+method_name\s*$", rhs_part.strip())
                            )
                        else:
                            cur_classes = []
                            hdr_guard_methods = set()
                            hdr_has_match_method = False
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 1:
                        if cur_classes:
                            if hdr_has_match_method:
                                # The arm block itself is `match method_name { ... }`
                                arm_body = "match method_name {" + text[arm_start:p] + "}"
                            else:
                                arm_body = text[arm_start:p]
                            mnames = set(hdr_guard_methods)
                            mnames.update(_scan_method_name_blocks(arm_body))
                            for hcall in helper_call_re.findall(arm_body):
                                mnames.update(helper_methods.get(hcall, set()))
                            if mnames:
                                for c in cur_classes:
                                    methods_by_class[c].update(mnames)
                        arm_start = p + 1
            p += 1

    return dict(methods_by_class)


def load_acr_baseline(repo_root: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """Extract implemented DEX opcodes, framework classes, methods, and subsystem status.

    If `crates/interos-acr/src/runtime.rs` and `crates/interos-android-format/src/dex.rs`
    exist under `repo_root`, parses them live so the audit always reflects the
    current codebase. Otherwise falls back to the built-in snapshot.
    """
    if repo_root is None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent

    dex_rs = repo_root / "crates" / "interos-android-format" / "src" / "dex.rs"
    runtime_rs = repo_root / "crates" / "interos-acr" / "src" / "runtime.rs"
    intent_bundle_rs = repo_root / "crates" / "interos-acr" / "src" / "intent_bundle.rs"
    framework_rs = repo_root / "crates" / "interos-acr" / "src" / "framework.rs"

    implemented_opcodes: Set[int] = set(DEFAULT_IMPLEMENTED_OPCODES)
    implemented_classes: Set[str] = set()
    implemented_methods: Dict[str, Set[str]] = {}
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
        for extra_rs in (intent_bundle_rs, framework_rs):
            if extra_rs.is_file():
                extra_txt = extra_rs.read_text(encoding="utf-8", errors="replace")
                ex_tests_idx = extra_txt.find("\n#[cfg(test)]")
                if ex_tests_idx == -1:
                    ex_tests_idx = extra_txt.find("\nmod tests {")
                combined += "\n" + (
                    extra_txt[:ex_tests_idx] if ex_tests_idx != -1 else extra_txt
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

        implemented_methods = _scan_implemented_framework_methods(combined)
        implemented_classes.update(implemented_methods.keys())

        # A class named as a string literal somewhere in the runtime (a
        # `allocate_object("...")` default payload, a superclass-table row, a
        # field slot comment) is *not* evidence of API support: the class may
        # have no dispatch arm at all, so every method on it fails closed.
        # Keep the two sets apart so the reported number is a lower bound and
        # a class that only happens to be mentioned is never counted as
        # covered.
        implemented_classes_with_handlers = set(implemented_methods.keys())
        classes_referenced_only = (
            implemented_classes - implemented_classes_with_handlers
        )
    else:
        implemented_classes_with_handlers = set()
        classes_referenced_only = set()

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
        "implemented_classes_with_handlers": implemented_classes_with_handlers,
        "classes_referenced_only": classes_referenced_only,
        "implemented_methods": implemented_methods,
        "subsystems": subsystems,
    }


# ---------------------------------------------------------------------------
# Behaviour-testing and journey provenance (PROXY / DATA, clearly labelled).
#
# WHY these are separate from name-presence and dispatch: a method can be
# named (a), dispatched (b), and still have no host test that exercises it
# (c), and a test can exist for the API without the specific APK's journey
# having passed (d). Reporting them as distinct, additive keys keeps the
# existing (a)/(b) fields backward-compatible and stops a test existing from
# being silently relabelled as "the app works".
# ---------------------------------------------------------------------------

def _rust_test_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """All `#[cfg(test)]` test files under the ACR crate, for proxy scanning."""
    crate_dir = repo_root / "crates" / "interos-acr" / "src"
    if not crate_dir.is_dir():
        return []
    files: List[pathlib.Path] = []
    for path in crate_dir.rglob("*.rs"):
        files.append(path)
    return files


def _strip_rust_tests(text: str) -> str:
    """Remove `#[cfg(test)] mod tests { ... }` blocks so test-only fixtures
    are not counted as runtime support (same rule the baseline loader uses)."""
    # Minimal, deterministic removal: drop from each `#[cfg(test)]` line that
    # introduces a tests module through its matching closing brace. The existing
    # baseline loader already splits at the first `mod tests`; here we only need
    # to avoid counting helper fns defined *inside* test modules, so we cut the
    # common `mod tests {` region by brace matching.
    out: List[str] = []
    idx = 0
    n = len(text)
    while idx < n:
        m = re.search(r"#\[cfg\(test\)\]\s*(?:mod\s+tests\b|mod\s+\w+_tests\b)", text[idx:])
        if not m:
            out.append(text[idx:])
            break
        start = idx + m.start()
        # Find the opening brace after the module name.
        brace = text.find("{", start)
        if brace == -1:
            out.append(text[idx:])
            break
        depth = 0
        p = brace
        in_str = False
        while p < n:
            ch = text[p]
            if ch == '"' and (p == 0 or text[p - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        p += 1
                        break
            p += 1
        out.append(text[idx:start])
        out.append(text[p:])
        idx = p
    return "".join(out)


def load_behaviour_test_proxy(repo_root: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """Approximate which implemented classes/methods are referenced by host tests.

    PROXY, NOT PROOF: this scans `crates/interos-acr/src/**/*.rs` for test
    modules and records `(class, method)` name mentions. A mention is evidence
    that a test *names* the API; it does not prove the test exercises the
    method's behaviour, nor that the app journey passed. Consumers must treat
    this as a lower-bound pointer, never as a compatibility claim.
    """
    if repo_root is None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
    baseline = load_acr_baseline(repo_root=repo_root)
    implemented_methods: Dict[str, Set[str]] = baseline.get("implemented_methods", {})

    test_text_parts: List[str] = []
    for path in _rust_test_files(repo_root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Only the test module region counts.
        idx = text.find("#[cfg(test)]")
        if idx == -1:
            idx = text.find("mod tests")
        if idx == -1:
            continue
        test_text_parts.append(text[idx:])
    test_blob = "\n".join(test_text_parts)

    # Build the reverse lookup the report needs: class -> methods mentioned in
    # test code, restricted to classes that have a runtime dispatch arm.
    mentioned: Dict[str, Set[str]] = {}
    for cls, methods in implemented_methods.items():
        # Only count a method mention if the class also appears as a dispatch
        # target in the same test blob; a stray identifier is not a reference.
        if cls not in test_blob:
            continue
        hits = {m for m in methods if re.search(r'\b' + re.escape(m) + r'\b', test_blob)}
        if hits:
            mentioned[cls] = hits

    return {
        "method": "test_name_mention_proxy",
        "is_proof": False,
        "note": (
            "Proxy only: counts class+method name mentions inside Rust test modules. "
            "It does not prove the test exercises the method's behaviour, and it is "
            "not a substitute for a per-APK journey result."
        ),
        "classes_with_test_mentions": len(mentioned),
        "total_method_mentions": sum(len(v) for v in mentioned.values()),
        "sample": {
            cls: sorted(v)[:5] for cls, v in list(mentioned.items())[:10]
        },
    }


def load_journey_results(
    repo_root: Optional[pathlib.Path] = None,
    journey_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Load per-APK journey-passed status from a data file, if provided.

    FORMAT (JSON): a dict mapping a stable APK identifier (file name, or a
    caller-supplied key) to one of `"passed"`, `"failed"`, `"not_run"`.
    Absent file => every entry `unknown`. This is DATA, never inferred: the
    auditor does not claim a journey passed because the APK parses.
    """
    if repo_root is None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
    if journey_path is None:
        journey_path = repo_root / "target" / "acr_journeys.json"
    result: Dict[str, Any] = {
        "source": "unknown",
        "path": str(journey_path) if journey_path.is_file() else None,
        "entries": {},
    }
    if journey_path.is_file():
        try:
            data = json.loads(journey_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result["source"] = "unreadable"
            return result
        if isinstance(data, dict):
            # Accept either a flat map or an {"apks": {...}} wrapper.
            entries = data.get("apks", data) if isinstance(data.get("apks"), dict) else data
            if isinstance(entries, dict):
                result["entries"] = {
                    str(k): str(v) for k, v in entries.items() if isinstance(v, (str, bool, int))
                }
                result["source"] = "data_file"
    return result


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
# Binary AndroidManifest.xml (AXML) Parser
# ---------------------------------------------------------------------------
AXML_RES_XML_TYPE = 0x0003
AXML_RES_STRING_POOL_TYPE = 0x0001
AXML_RES_XML_START_ELEMENT_TYPE = 0x0102
AXML_UTF8_FLAG = 0x0100
AXML_TYPE_STRING = 0x03
AXML_TYPE_INT_DEC = 0x10
AXML_TYPE_INT_HEX = 0x11


def _decode_axml_len8(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    if pos >= end:
        raise ApkAuditError("AXML: truncated UTF-8 string length")
    b = data[pos]
    pos += 1
    if b & 0x80:
        if pos >= end:
            raise ApkAuditError("AXML: truncated 2-byte UTF-8 string length")
        val = ((b & 0x7F) << 8) | data[pos]
        pos += 1
        return val, pos
    return b, pos


def _decode_axml_len16(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    if pos + 2 > end:
        raise ApkAuditError("AXML: truncated UTF-16 string length")
    val = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if val & 0x8000:
        if pos + 2 > end:
            raise ApkAuditError("AXML: truncated 4-byte UTF-16 string length")
        lo = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((val & 0x7FFF) << 16) | lo, pos
    return val, pos


def parse_axml(data: bytes) -> Dict[str, Any]:
    """Parse a binary AndroidManifest.xml (AXML) buffer without external deps."""
    if len(data) < 8:
        raise ApkAuditError(f"AXML: truncated header ({len(data)} bytes < 8)")

    root_type, root_hdr_size, root_size = struct.unpack_from("<HHI", data, 0)
    if root_type != AXML_RES_XML_TYPE:
        raise ApkAuditError(
            f"AXML: invalid root chunk type 0x{root_type:04x} (expected 0x0003)"
        )
    if root_hdr_size < 8 or root_size < root_hdr_size or root_size > len(data):
        raise ApkAuditError(
            f"AXML: invalid root chunk bounds (hdr={root_hdr_size}, size={root_size}, buf={len(data)})"
        )

    strings: List[str] = []
    package_name: Optional[str] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    compile_sdk: Optional[int] = None
    application_name: Optional[str] = None
    uses_permissions: List[str] = []
    seen_perms: Set[str] = set()
    component_counts: Dict[str, int] = {
        "activities": 0,
        "services": 0,
        "receivers": 0,
        "providers": 0,
    }
    components: Dict[str, List[str]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }

    pos = root_hdr_size
    while pos + 8 <= root_size:
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or chunk_hdr_size < 8 or pos + chunk_size > root_size:
            raise ApkAuditError(
                f"AXML: malformed chunk at offset {pos} (type=0x{chunk_type:04x}, size={chunk_size})"
            )

        if chunk_type == AXML_RES_STRING_POOL_TYPE:
            if chunk_hdr_size < 28 or chunk_size < 28:
                raise ApkAuditError("AXML: truncated RES_STRING_POOL header")
            string_count, _style_count, flags, strings_start, _styles_start = (
                struct.unpack_from("<5I", data, pos + 8)
            )
            offsets_pos = pos + chunk_hdr_size
            if offsets_pos + string_count * 4 > pos + chunk_size:
                raise ApkAuditError("AXML: string pool offsets out of bounds")
            str_base = pos + strings_start
            chunk_end = pos + chunk_size
            if str_base > chunk_end:
                raise ApkAuditError("AXML: strings_start out of bounds")
            is_utf8 = bool(flags & AXML_UTF8_FLAG)
            str_offsets = struct.unpack_from(f"<{string_count}I", data, offsets_pos)
            strings = []
            for soff in str_offsets:
                sp = str_base + soff
                if sp >= chunk_end:
                    raise ApkAuditError("AXML: string offset out of bounds")
                if is_utf8:
                    _u16_len, sp = _decode_axml_len8(data, sp, chunk_end)
                    u8_len, sp = _decode_axml_len8(data, sp, chunk_end)
                    if sp + u8_len > chunk_end:
                        raise ApkAuditError("AXML: UTF-8 string bytes out of bounds")
                    strings.append(data[sp : sp + u8_len].decode("utf-8", errors="replace"))
                else:
                    u16_len, sp = _decode_axml_len16(data, sp, chunk_end)
                    byte_len = u16_len * 2
                    if sp + byte_len > chunk_end:
                        raise ApkAuditError("AXML: UTF-16 string bytes out of bounds")
                    strings.append(
                        data[sp : sp + byte_len].decode("utf-16-le", errors="replace")
                    )

        elif chunk_type == AXML_RES_XML_START_ELEMENT_TYPE:
            attr_ext_off = pos + chunk_hdr_size
            if attr_ext_off + 20 > pos + chunk_size:
                raise ApkAuditError("AXML: truncated START_ELEMENT header")
            _ns, name_idx, attr_start, attr_size, attr_count, _id, _cls, _sty = (
                struct.unpack_from("<IIHHHHHH", data, attr_ext_off)
            )
            tag = strings[name_idx] if name_idx < len(strings) else ""
            attrs_pos = attr_ext_off + attr_start
            if attr_count > 0 and attr_size < 20:
                raise ApkAuditError(f"AXML: invalid attribute_size {attr_size}")

            attrs_str: Dict[str, str] = {}
            attrs_int: Dict[str, int] = {}
            for i in range(attr_count):
                aoff = attrs_pos + i * attr_size
                if aoff + 20 > pos + chunk_size:
                    raise ApkAuditError("AXML: attribute entry out of bounds")
                _ans, aname_idx, araw_val, _vsz, _res0, vtype, vdata = (
                    struct.unpack_from("<IIIHBBI", data, aoff)
                )
                aname = strings[aname_idx] if aname_idx < len(strings) else ""
                if not aname:
                    continue
                if vtype == AXML_TYPE_STRING and vdata < len(strings):
                    attrs_str[aname] = strings[vdata]
                elif araw_val != 0xFFFFFFFF and araw_val < len(strings):
                    attrs_str[aname] = strings[araw_val]
                if vtype in (AXML_TYPE_INT_DEC, AXML_TYPE_INT_HEX):
                    attrs_int[aname] = vdata

            if tag == "manifest":
                if "package" in attrs_str:
                    package_name = attrs_str["package"]
                if "compileSdkVersion" in attrs_int:
                    compile_sdk = attrs_int["compileSdkVersion"]
            elif tag == "uses-sdk":
                if "minSdkVersion" in attrs_int:
                    min_sdk = attrs_int["minSdkVersion"]
                if "targetSdkVersion" in attrs_int:
                    target_sdk = attrs_int["targetSdkVersion"]
            elif tag in ("uses-permission", "uses-permission-sdk-23"):
                perm = attrs_str.get("name")
                if perm and perm not in seen_perms:
                    seen_perms.add(perm)
                    uses_permissions.append(perm)
            elif tag == "application":
                if "name" in attrs_str:
                    application_name = attrs_str["name"]
            elif tag in ("activity", "activity-alias"):
                component_counts["activities"] += 1
                if "name" in attrs_str:
                    components["activities"].append(attrs_str["name"])
            elif tag == "service":
                component_counts["services"] += 1
                if "name" in attrs_str:
                    components["services"].append(attrs_str["name"])
            elif tag == "receiver":
                component_counts["receivers"] += 1
                if "name" in attrs_str:
                    components["receivers"].append(attrs_str["name"])
            elif tag == "provider":
                component_counts["providers"] += 1
                if "name" in attrs_str:
                    components["providers"].append(attrs_str["name"])

        pos += chunk_size

    return {
        "present": True,
        "valid": True,
        "package_name": package_name,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "compile_sdk": compile_sdk,
        "application_name": application_name,
        "uses_permissions": uses_permissions,
        "uses_permission_count": len(uses_permissions),
        "component_counts": component_counts,
        "components": components,
    }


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

    # 3. proto_ids -> "(arg_types...)ret_type"
    proto_descriptors: List[str] = []
    if proto_ids_size > 0:
        if proto_ids_off + proto_ids_size * 12 > len(data):
            raise ApkAuditError(f"{name}: proto_ids table out of bounds")
        for i in range(proto_ids_size):
            _shorty_idx, ret_type_idx, params_off = struct.unpack_from(
                "<III", data, proto_ids_off + i * 12
            )
            if ret_type_idx >= len(type_descriptors):
                raise ApkAuditError(
                    f"{name}: proto_id return_type_idx {ret_type_idx} out of bounds"
                )
            ret_desc = type_descriptors[ret_type_idx]
            param_descs: List[str] = []
            if params_off != 0:
                if params_off + 4 > len(data):
                    raise ApkAuditError(
                        f"{name}: proto_id parameters_off {params_off} out of bounds"
                    )
                param_count = struct.unpack_from("<I", data, params_off)[0]
                if params_off + 4 + param_count * 2 > len(data):
                    raise ApkAuditError(
                        f"{name}: proto_id type_list ({param_count}) out of bounds"
                    )
                param_type_idxs = struct.unpack_from(
                    f"<{param_count}H", data, params_off + 4
                )
                for pt_idx in param_type_idxs:
                    if pt_idx >= len(type_descriptors):
                        raise ApkAuditError(
                            f"{name}: proto_id param type_idx {pt_idx} out of bounds"
                        )
                    param_descs.append(type_descriptors[pt_idx])
            proto_descriptors.append(f"({''.join(param_descs)}){ret_desc}")

    # 4. method_ids -> referenced class & exact Dalvik signatures
    referenced_method_classes: Counter[str] = Counter()
    method_signatures: List[str] = []
    method_meta: List[Tuple[Optional[str], str, str]] = []
    if method_ids_size > 0:
        if method_ids_off + method_ids_size * 8 > len(data):
            raise ApkAuditError(f"{name}: method_ids table out of bounds")
        for i in range(method_ids_size):
            class_idx, proto_idx, name_idx = struct.unpack_from(
                "<HHI", data, method_ids_off + i * 8
            )
            cls_desc = (
                type_descriptors[class_idx]
                if class_idx < len(type_descriptors)
                else "<invalid>"
            )
            proto_desc = (
                proto_descriptors[proto_idx]
                if proto_idx < len(proto_descriptors)
                else "()?"
            )
            m_name = strings[name_idx] if name_idx < len(strings) else "<invalid>"
            dotted = _descriptor_to_dotted(cls_desc)
            if dotted:
                referenced_method_classes[dotted] += 1
            method_signatures.append(f"{cls_desc}->{m_name}{proto_desc}")
            method_meta.append((dotted, m_name, proto_desc))

    # 5. class_defs & bytecode decoding
    defined_classes: Set[str] = set()
    opcode_counts: Counter[int] = Counter()
    invoked_method_counts: Counter[str] = Counter()
    invoked_method_meta: Dict[str, Tuple[Optional[str], str, str]] = {}
    invoke_method_opcodes = {
        0x6E, 0x6F, 0x70, 0x71, 0x72,
        0x74, 0x75, 0x76, 0x77, 0x78,
        0xFA, 0xFB,
    }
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
                    if op in invoke_method_opcodes and pc + 1 < insns_size:
                        m_idx = units[pc + 1]
                        if m_idx < len(method_signatures):
                            sig = method_signatures[m_idx]
                            invoked_method_counts[sig] += 1
                            if sig not in invoked_method_meta:
                                invoked_method_meta[sig] = method_meta[m_idx]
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
        "method_signatures": method_signatures,
        "invoked_method_counts": invoked_method_counts,
        "invoked_method_meta": invoked_method_meta,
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
    behaviour_proxy: Optional[Dict[str, Any]] = None,
    journeys: Optional[Dict[str, Any]] = None,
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
        zero_crc_warnings: List[str] = []

        manifest_info: Dict[str, Any] = {
            "present": False,
            "valid": False,
            "package_name": None,
            "min_sdk": None,
            "target_sdk": None,
            "compile_sdk": None,
            "application_name": None,
            "uses_permissions": [],
            "uses_permission_count": 0,
            "component_counts": {
                "activities": 0,
                "services": 0,
                "receivers": 0,
                "providers": 0,
            },
            "components": {
                "activities": [],
                "services": [],
                "receivers": [],
                "providers": [],
            },
        }
        if has_manifest:
            manifest_bytes = _read_zip_entry(
                zf,
                apk_bytes,
                "AndroidManifest.xml",
                apk_path.name,
                lenient_zero_crc=lenient_zero_crc,
                zero_crc_warnings=zero_crc_warnings,
            )
            try:
                manifest_info = parse_axml(manifest_bytes)
            except ApkAuditError as exc:
                manifest_info["present"] = True
                manifest_info["valid"] = False
                manifest_info["error"] = str(exc)

        dex_reports: List[Dict[str, Any]] = []
        all_defined_classes: Set[str] = set()
        all_referenced_types: Set[str] = set()
        all_referenced_method_classes: Counter[str] = Counter()
        all_invoked_method_counts: Counter[str] = Counter()
        all_invoked_method_meta: Dict[str, Tuple[Optional[str], str, str]] = {}
        total_opcode_counts: Counter[int] = Counter()
        widevine_string_hit = False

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
            all_invoked_method_counts.update(parsed["invoked_method_counts"])
            all_invoked_method_meta.update(parsed["invoked_method_meta"])
            total_opcode_counts.update(parsed["opcode_counts"])
            widevine_string_hit = widevine_string_hit or parsed["widevine_strings_detected"]

    # Opcode analysis vs ACR runtime baseline
    implemented_opcodes: Set[int] = baseline["implemented_opcodes"]
    # Only classes with a real framework method handler count as covered.
    # A class merely named as a string literal in the runtime is reported
    # separately as "referenced only", because a `match method_name` arm
    # there does not exist and every method on it fails closed.
    implemented_classes: Set[str] = baseline.get(
        "implemented_classes_with_handlers",
        baseline["implemented_classes"],
    )
    classes_referenced_only: Set[str] = baseline.get("classes_referenced_only", set())
    implemented_methods: Dict[str, Set[str]] = baseline.get("implemented_methods", {})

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

    # Classes that are missing from ACR but that the runtime names only as
    # a string literal: report them apart from the "missing" total so a
    # reader can see which gap is a genuine absence and which is a class
    # the source mentions without any dispatch arm.
    literal_only: Dict[str, int] = {}
    for cls, mrefs in missing_open_classes:
        if cls in classes_referenced_only:
            literal_only[cls] = mrefs

    # Package-level aggregation of missing open APIs (e.g., java.nio.channels, android.graphics)
    missing_by_package: Counter[str] = Counter()
    missing_method_refs_by_package: Counter[str] = Counter()
    for cls, mrefs in missing_open_classes:
        pkg = cls.rsplit(".", 1)[0] if "." in cls else cls
        missing_by_package[pkg] += 1
        missing_method_refs_by_package[pkg] += mrefs

    # Invoked method-level analysis (exact proto_ids + method_ids from invoke-* opcodes)
    total_invoked_call_sites = sum(all_invoked_method_counts.values())
    external_invoked_sigs = 0
    external_invoked_calls = 0
    open_api_invoked_sigs = 0
    open_api_invoked_calls = 0
    impl_acr_sigs = 0
    impl_acr_calls = 0
    missing_acr_sigs = 0
    missing_acr_calls = 0
    missing_open_invoked: List[Tuple[str, str, str, str, int, bool]] = []

    for sig, call_sites in all_invoked_method_counts.items():
        dotted, m_name, proto_desc = all_invoked_method_meta.get(sig, (None, "", ""))
        if not dotted:
            continue
        bucket = classify_class_namespace(dotted, all_defined_classes)
        if bucket == "app_internal":
            continue
        external_invoked_sigs += 1
        external_invoked_calls += call_sites
        if bucket in AOSP_OR_OPEN_BUCKETS:
            open_api_invoked_sigs += 1
            open_api_invoked_calls += call_sites
            cls_in_acr = dotted in implemented_classes
            if cls_in_acr and m_name in implemented_methods.get(dotted, set()):
                impl_acr_sigs += 1
                impl_acr_calls += call_sites
            else:
                missing_acr_sigs += 1
                missing_acr_calls += call_sites
                missing_open_invoked.append(
                    (sig, dotted, m_name, proto_desc, call_sites, cls_in_acr)
                )

    missing_open_invoked.sort(key=lambda item: (-item[4], item[0]))

    # Native ABI summary
    abis_present = sorted(native_libs_by_abi.keys())
    has_x86_64 = "x86_64" in native_libs_by_abi
    has_arm64 = "arm64-v8a" in native_libs_by_abi
    native_lib_total = sum(len(v) for v in native_libs_by_abi.values())

    # Behaviour-testing proxy (PROXY, not proof) and journey status (DATA).
    # Additive keys: existing (a) name / (b) dispatch fields are untouched.
    apk_key = apk_path.name
    if behaviour_proxy is None:
        behaviour_proxy = load_behaviour_test_proxy()
    if journeys is None:
        journeys = load_journey_results()
    journey_status = journeys.get("entries", {}).get(apk_key, "unknown")
    covered_proxy = behaviour_proxy.get("classes_with_test_mentions", 0)

    return {
        "apk_path": str(apk_path),
        "apk_name": apk_path.name,
        "provenance": {
            # (a) name present in ACR source
            "name_present_in_acr_source": True,
            # (b) dispatched: the baseline's implemented_classes_with_handlers
            "dispatched_in_acr": True,
            # (c) behavior-tested: PROXY via test name mentions, explicitly not proof
            "behavior_tested_proxy": {
                "method": behaviour_proxy.get("method"),
                "is_proof": False,
                "classes_with_test_mentions": covered_proxy,
                "note": behaviour_proxy.get("note"),
            },
            # (d) journey-passed: per-APK status passed in as DATA; default unknown
            "journey_passed": {
                "status": journey_status,
                "source": journeys.get("source", "unknown"),
                "is_inferred": False,
            },
        },
        "manifest": manifest_info,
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
            "referenced_only_without_handlers": len(literal_only),
            "referenced_only_classes": sorted(literal_only.keys()),
            "implemented_framework_classes": sorted(covered_open_classes),
            "missing_framework_classes": [c for c, _ in missing_open_classes],
            "top_missing_classes": [
                {"class": c, "method_refs": m} for c, m in missing_open_classes[:40]
            ],
            "top_missing_packages": [
                {
                    "package": pkg,
                    "missing_classes": missing_by_package[pkg],
                    "method_refs": mrefs,
                }
                for pkg, mrefs in missing_method_refs_by_package.most_common(50)
            ],
        },
        "invoked_external_methods": {
            # The live runtime scanner recognizes a class and method name, not
            # an overload's exact parameter/return descriptor. Keep this
            # granularity explicit so a coarse name match is never reported as
            # proof that the invoked prototype is implemented correctly.
            "matching_granularity": "class_and_method_name_only",
            "prototype_behavior_verified": False,
            "total_invoked_call_sites": total_invoked_call_sites,
            "unique_invoked_signatures": len(all_invoked_method_counts),
            "external_invoked_signatures": external_invoked_sigs,
            "external_invoked_call_sites": external_invoked_calls,
            "open_api_invoked_signatures": open_api_invoked_sigs,
            "open_api_invoked_call_sites": open_api_invoked_calls,
            "implemented_in_acr_signatures": impl_acr_sigs,
            "implemented_in_acr_call_sites": impl_acr_calls,
            "missing_from_acr_signatures": missing_acr_sigs,
            "missing_from_acr_call_sites": missing_acr_calls,
            "top_missing_signatures": [
                {
                    "signature": sig,
                    "class": dotted,
                    "method": m_name,
                    "proto": proto_desc,
                    "call_sites": cnt,
                    "class_in_acr": cls_in_acr,
                }
                for sig, dotted, m_name, proto_desc, cnt, cls_in_acr in missing_open_invoked[
                    :100
                ]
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
    journey_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Audit one or more `.apk` files or directories of `.apk` files."""
    baseline = load_acr_baseline(repo_root=repo_root)
    behaviour_proxy = load_behaviour_test_proxy(repo_root=repo_root)
    journeys = load_journey_results(repo_root=repo_root, journey_path=journey_path)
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
            reports.append(
                audit_apk(
                    apk,
                    baseline,
                    lenient_zero_crc=lenient_zero_crc,
                    behaviour_proxy=behaviour_proxy,
                    journeys=journeys,
                )
            )
        except ApkAuditError as exc:
            errors.append({"apk_path": str(apk), "error": str(exc)})

    # Corpus-wide aggregation
    corpus_unimpl_ops: Counter[str] = Counter()
    corpus_missing_pkgs: Counter[str] = Counter()
    corpus_missing_pkgs_apks: Counter[str] = Counter()
    corpus_missing_cls: Counter[str] = Counter()
    corpus_missing_cls_apks: Counter[str] = Counter()
    corpus_missing_sigs: Counter[str] = Counter()
    corpus_missing_sigs_apks: Counter[str] = Counter()
    corpus_missing_sig_meta: Dict[str, Dict[str, Any]] = {}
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
            pkg = item["package"]
            corpus_missing_pkgs[pkg] += item["method_refs"]
            corpus_missing_pkgs_apks[pkg] += 1
        for item in rep["aosp_open_api_coverage"]["top_missing_classes"]:
            cls = item["class"]
            corpus_missing_cls[cls] += item["method_refs"]
            corpus_missing_cls_apks[cls] += 1
        for item in rep["invoked_external_methods"]["top_missing_signatures"]:
            sig = item["signature"]
            corpus_missing_sigs[sig] += item["call_sites"]
            corpus_missing_sigs_apks[sig] += 1
            if sig not in corpus_missing_sig_meta:
                corpus_missing_sig_meta[sig] = {
                    "class": item["class"],
                    "method": item["method"],
                    "proto": item["proto"],
                    "class_in_acr": item["class_in_acr"],
                }

    ranked_missing_pkgs = sorted(
        corpus_missing_pkgs.keys(),
        key=lambda p: (-corpus_missing_pkgs_apks[p], -corpus_missing_pkgs[p], p),
    )[:20]
    ranked_missing_sigs = sorted(
        corpus_missing_sigs.keys(),
        key=lambda s: (-corpus_missing_sigs_apks[s], -corpus_missing_sigs[s], s),
    )[:25]

    return {
        "acr_baseline": {
            "source_mode": baseline["source_mode"],
            "implemented_opcode_count": len(baseline["implemented_opcodes"]),
            "implemented_framework_class_count": len(baseline["implemented_classes"]),
            "implemented_framework_class_count_with_method_handlers": len(
                baseline.get("implemented_classes_with_handlers", set())
            ),
            "referenced_only_classes_without_method_handlers": sorted(
                baseline.get("classes_referenced_only", set())
            ),
            "implemented_classes_with_handlers": sorted(
                baseline.get("implemented_classes_with_handlers", set())
            ),
            "implemented_framework_method_count": sum(
                len(v) for v in baseline.get("implemented_methods", {}).values()
            ),
            "implemented_method_matching_granularity": "class_and_method_name_only",
            "subsystems": baseline["subsystems"],
        },
        "corpus_summary": {
            "method_matching_granularity": "class_and_method_name_only",
            "prototype_behavior_verified": False,
            "apks_audited": len(reports),
            "apks_failed": len(errors),
            "apks_with_native_libs": apks_with_native,
            "apks_with_proprietary_gms_or_play": apks_with_proprietary,
            "provenance": {
                "name_presence": "source scan of crates/interos-acr",
                "dispatch": "method handler arm scan (implemented_classes_with_handlers)",
                "behavior_tested": (
                    "PROXY: test-name mention scan; not proof of behaviour."
                ),
                "journey_passed": (
                    "DATA from acr_journeys.json when present; else 'unknown'. "
                    "Not inferred from parsing."
                ),
                "behavior_tested_proxy": behaviour_proxy,
                "journeys": journeys,
            },
            "compatibility_note": (
                "Opcode presence alone does NOT imply API/runtime compatibility: "
                "missing AOSP/open classes, unimplemented method signatures, native .so "
                "ABIs, and proprietary GMS/Play dependencies still block execution. "
                "Invoked-method coverage is a class+method-name proxy and does not "
                "verify overload prototypes or Java behavior."
            ),
            "unimplemented_opcodes_total": dict(corpus_unimpl_ops.most_common()),
            "top_missing_open_packages": [
                {
                    "package": pkg,
                    "apks_affected": corpus_missing_pkgs_apks[pkg],
                    "total_method_refs": corpus_missing_pkgs[pkg],
                }
                for pkg in ranked_missing_pkgs
            ],
            "top_missing_open_classes": [
                {
                    "class": cls,
                    "total_method_refs": cnt,
                    "apks_affected": corpus_missing_cls_apks[cls],
                }
                for cls, cnt in corpus_missing_cls.most_common(25)
            ],
            "top_missing_invoked_signatures": [
                {
                    "signature": sig,
                    "class": corpus_missing_sig_meta[sig]["class"],
                    "method": corpus_missing_sig_meta[sig]["method"],
                    "proto": corpus_missing_sig_meta[sig]["proto"],
                    "class_in_acr": corpus_missing_sig_meta[sig]["class_in_acr"],
                    "apks_affected": corpus_missing_sigs_apks[sig],
                    "total_call_sites": corpus_missing_sigs[sig],
                }
                for sig in ranked_missing_sigs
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
        f"{base['implemented_framework_class_count']} framework classes, "
        f"{base.get('implemented_framework_method_count', 0)} framework method-name handlers "
        f"(prototype-insensitive scan)"
    )
    cs = result["corpus_summary"]
    lines.append(
        f"Corpus: {cs['apks_audited']} APK(s) audited, {cs['apks_failed']} failed, "
        f"{cs['apks_with_native_libs']} with native .so, "
        f"{cs['apks_with_proprietary_gms_or_play']} with proprietary GMS/Play refs"
    )
    lines.append(
        "Note: Opcode presence alone does NOT imply API/runtime compatibility "
        "(missing AOSP/open classes, unimplemented method signatures, native .so ABIs, "
        "and GMS/Play dependencies still block execution). Invoked-method coverage is "
        "a class+method-name proxy; exact overload/prototype behavior is not proven."
    )
    lines.append("")

    for rep in result["apks"]:
        zm = rep["zip_metadata"]
        sig = zm["signing"]
        sb = sig["apk_sig_block_v2_v3"]
        mf = rep.get("manifest", {})
        dex = rep["dex_summary"]
        nat = rep["native_libraries"]
        cov = rep["aosp_open_api_coverage"]
        inv = rep.get("invoked_external_methods", {})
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
        if mf.get("valid"):
            cc = mf.get("component_counts", {})
            lines.append(
                f"  Manifest: pkg={mf.get('package_name') or '?'}, "
                f"minSdk={mf.get('min_sdk')}, targetSdk={mf.get('target_sdk')}, "
                f"compileSdk={mf.get('compile_sdk')}, "
                f"perms={mf.get('uses_permission_count', 0)}, "
                f"components(act={cc.get('activities', 0)}, svc={cc.get('services', 0)}, "
                f"rcv={cc.get('receivers', 0)}, prv={cc.get('providers', 0)})"
            )
        elif mf.get("present"):
            lines.append(f"  Manifest: present (invalid AXML: {mf.get('error', 'parse error')})")
        else:
            lines.append("  Manifest: missing")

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
            f"  AOSP/Open APIs (class-dispatch proxy): "
            f"{cov['covered_by_acr_count']}/{cov['total_open_external_classes']} "
            f"referenced classes have at least one framework method handler in ACR "
            f"({cov['missing_from_acr_count']} missing)"
        )
        ref_only = cov.get("referenced_only_without_handlers", 0)
        if ref_only:
            lines.append(
                f"    of the remaining: {ref_only} app-referenced AOSP/open classes are only "
                f"named as string literals in the ACR source and have NO method handler, so every "
                f"method on them fails closed; they are not counted above."
            )
        if inv:
            lines.append(
                f"  Invoked AOSP/Open method-name coverage proxy: "
                f"{inv.get('implemented_in_acr_signatures', 0)}/{inv.get('open_api_invoked_signatures', 0)} "
                f"unique invoked signatures have a class+method name represented in ACR "
                f"({inv.get('implemented_in_acr_call_sites', 0):,}/"
                f"{inv.get('open_api_invoked_call_sites', 0):,} call sites); "
                f"{inv.get('missing_from_acr_signatures', 0)} missing/unverified by this coarse scan. "
                f"Exact overload/prototype behavior is not proven."
            )
            top_sigs = inv.get("top_missing_signatures", [])[:5]
            if top_sigs:
                lines.append("  Top invoked signatures without a matching class+method name:")
                for item in top_sigs:
                    cls_tag = "class-in-ACR" if item["class_in_acr"] else "class-missing"
                    lines.append(
                        f"    - {item['signature']} ({item['call_sites']} calls, {cls_tag})"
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
        # Additive provenance: name/dispatch are source facts; the behaviour-
        # tested proxy is NOT proof; the journey status is DATA (unknown by default).
        prov = rep.get("provenance", {})
        btp = prov.get("behavior_tested_proxy", {})
        jp = prov.get("journey_passed", {})
        lines.append(
            f"  Provenance: name+dispatch from source; behavior-tested proxy "
            f"is NOT proof (classes with test mentions: {btp.get('classes_with_test_mentions', 0)}); "
            f"journey={jp.get('status', 'unknown')} (data, not inferred)"
        )
        lines.append("")

    if cs["apks_audited"] > 1:
        lines.append("=== Cross-Corpus Gap Summary (Ranked by APKs Affected, Call Sites) ===")
        lines.append(
            "NOTE: 100% DEX opcode coverage does NOT imply API/runtime compatibility; "
            "invoked-method matching is by class+method name, not exact prototype."
        )
        if cs.get("top_missing_open_packages"):
            lines.append("Top missing AOSP/Open packages:")
            for p in cs["top_missing_open_packages"][:12]:
                lines.append(
                    f"  - {p['package']}: {p['apks_affected']}/{cs['apks_audited']} APKs, "
                    f"{p['total_method_refs']:,} method_refs"
                )
        if cs.get("top_missing_invoked_signatures"):
            lines.append("Top invoked external signatures without a matching class+method name:")
            for s in cs["top_missing_invoked_signatures"][:15]:
                cls_tag = "class-in-ACR" if s["class_in_acr"] else "class-missing"
                lines.append(
                    f"  - {s['signature']}: {s['apks_affected']}/{cs['apks_audited']} APKs, "
                    f"{s['total_call_sites']:,} call sites ({cls_tag})"
                )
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
    parser.add_argument(
        "--journeys",
        type=pathlib.Path,
        default=None,
        help=(
            "Optional JSON data file mapping APK name to journey status "
            "('passed'/'failed'/'not_run'). Absent => every APK is reported 'unknown'. "
            "This is data; the auditor never infers a journey pass."
        ),
    )
    args = parser.parse_args(argv)

    result = audit_targets(
        args.targets,
        repo_root=args.repo_root,
        lenient_zero_crc=args.lenient_zip_crc,
        journey_path=args.journeys,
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
