#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Unit and negative-case tests for `tools/acr_compat_audit.py`."""

from __future__ import annotations

import io
import json
import pathlib
import struct
import sys
import zipfile
from typing import Dict, List, Optional, Sequence, Tuple

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import acr_compat_audit as audit  # noqa: E402


# ---------------------------------------------------------------------------
# Minimal Synthetic DEX & APK Builders (self-contained, zero external tools)
# ---------------------------------------------------------------------------
def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            break
    return bytes(out)


def build_minimal_dex(
    class_descriptors: Sequence[str],
    defined_class_indices: Sequence[int],
    method_refs: Sequence[Tuple[int, str]],
    code_units_list: Sequence[Sequence[int]],
    extra_strings: Sequence[str] = (),
) -> bytes:
    """Build a spec-valid minimal DEX 035 binary with given types, methods, and code."""
    strings_set: List[str] = []

    def intern_str(s: str) -> int:
        if s not in strings_set:
            strings_set.append(s)
        return strings_set.index(s)

    # Ensure deterministic string pool ordering
    type_str_idxs = [intern_str(d) for d in class_descriptors]
    void_desc_idx = intern_str("V")
    shorty_v_idx = intern_str("V")
    method_entries: List[Tuple[int, int, int]] = []
    for cls_idx, mname in method_refs:
        method_entries.append((cls_idx, 0, intern_str(mname)))
    for s in extra_strings:
        intern_str(s)

    # Layout tables after 112-byte header
    header_size = 112
    string_ids_off = header_size
    string_ids_size = len(strings_set)

    type_ids_off = string_ids_off + string_ids_size * 4
    type_ids_size = len(type_str_idxs) + 1  # +1 for 'V' return type

    proto_ids_off = type_ids_off + type_ids_size * 4
    proto_ids_size = 1

    field_ids_off = proto_ids_off + proto_ids_size * 12
    field_ids_size = 0

    method_ids_off = field_ids_off
    method_ids_size = len(method_entries)

    class_defs_off = method_ids_off + method_ids_size * 8
    class_defs_size = len(defined_class_indices)

    data_off = class_defs_off + class_defs_size * 32
    data_buf = bytearray()

    def alloc_data(raw: bytes, align: int = 1) -> int:
        if align > 1:
            rem = (data_off + len(data_buf)) % align
            if rem:
                data_buf.extend(b"\x00" * (align - rem))
        off = data_off + len(data_buf)
        data_buf.extend(raw)
        return off

    # Write string data items
    string_data_offs: List[int] = []
    for s in strings_set:
        utf8 = s.encode("utf-8")
        item = _encode_uleb128(len(s)) + utf8 + b"\x00"
        string_data_offs.append(alloc_data(item))

    # Write code items (4-byte aligned)
    code_item_offs: List[int] = []
    for units in code_units_list:
        insns_bytes = struct.pack(f"<{len(units)}H", *units)
        code_hdr = struct.pack("<HHHHI", 4, 0, 0, 0, 0) + struct.pack("<I", len(units))
        code_item_offs.append(alloc_data(code_hdr + insns_bytes, align=4))

    # Write class_data_item for each defined class (attach all code_items to first class)
    class_data_offs: List[int] = []
    for idx_in_defs, _cls_idx in enumerate(defined_class_indices):
        if idx_in_defs == 0 and code_item_offs:
            cd = bytearray()
            cd.extend(_encode_uleb128(0))  # static_fields
            cd.extend(_encode_uleb128(0))  # instance_fields
            cd.extend(_encode_uleb128(len(code_item_offs)))  # direct_methods
            cd.extend(_encode_uleb128(0))  # virtual_methods
            for m_i, c_off in enumerate(code_item_offs):
                cd.extend(_encode_uleb128(1 if m_i > 0 else 0))  # method_idx_diff
                cd.extend(_encode_uleb128(0x0001))  # ACC_PUBLIC
                cd.extend(_encode_uleb128(c_off))
            class_data_offs.append(alloc_data(bytes(cd)))
        else:
            class_data_offs.append(0)

    total_file_size = data_off + len(data_buf)

    # Assemble header + tables + data
    out = bytearray()
    out.extend(b"dex\n035\x00")
    out.extend(struct.pack("<I", 0))  # checksum placeholder
    out.extend(b"\x00" * 20)  # signature placeholder
    out.extend(
        struct.pack(
            "<18I",
            total_file_size,
            header_size,
            0x12345678,
            0,
            0,
            0,
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            proto_ids_size,
            proto_ids_off,
            field_ids_size,
            0,
            method_ids_size,
            method_ids_off if method_ids_size else 0,
            class_defs_size,
            class_defs_off if class_defs_size else 0,
        )
    )
    out.extend(struct.pack("<II", len(data_buf), data_off))

    for off in string_data_offs:
        out.extend(struct.pack("<I", off))

    for s_idx in type_str_idxs:
        out.extend(struct.pack("<I", s_idx))
    out.extend(struct.pack("<I", void_desc_idx))

    # 1 proto: ()V
    void_type_idx = len(type_str_idxs)
    out.extend(struct.pack("<III", shorty_v_idx, void_type_idx, 0))

    # method_ids
    for cls_idx, proto_idx, name_idx in method_entries:
        out.extend(struct.pack("<HHI", cls_idx, proto_idx, name_idx))

    # class_defs
    for cls_idx, cd_off in zip(defined_class_indices, class_data_offs):
        out.extend(
            struct.pack(
                "<8I",
                cls_idx,
                0x0001,
                0xFFFFFFFF,  # NO_INDEX superclass
                0,
                0xFFFFFFFF,
                0,
                cd_off,
                0,
            )
        )

    out.extend(data_buf)
    return bytes(out)


def _inject_apk_sig_block_v2(zip_bytes: bytes) -> bytes:
    """Insert a valid APK Signing Block v2 right before the ZIP Central Directory."""
    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    assert eocd_pos != -1
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_pos + 16)[0]

    # One ID-value pair: v2 scheme ID (0x7109871a) + 4-byte dummy payload
    pair_payload = struct.pack("<I", audit.APK_SIG_SCHEME_V2_ID) + b"TEST"
    pair = struct.pack("<Q", len(pair_payload)) + pair_payload
    # block_size = pairs + 8 (footer size) + 16 (magic)
    block_size = len(pair) + 8 + 16
    sig_block = (
        struct.pack("<Q", block_size)
        + pair
        + struct.pack("<Q", block_size)
        + audit.APK_SIG_BLOCK_MAGIC
    )

    new_cd_offset = cd_offset + len(sig_block)
    new_zip = bytearray(zip_bytes[:cd_offset])
    new_zip.extend(sig_block)
    new_zip.extend(zip_bytes[cd_offset:])
    new_eocd_pos = eocd_pos + len(sig_block)
    struct.pack_into("<I", new_zip, new_eocd_pos + 16, new_cd_offset)
    return bytes(new_zip)


def build_apk(
    path: pathlib.Path,
    entries: Dict[str, bytes],
    with_v2_sig_block: bool = False,
) -> pathlib.Path:
    """Write a ZIP/APK file with the given entries and optional v2 Signing Block."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    raw = buf.getvalue()
    if with_v2_sig_block:
        raw = _inject_apk_sig_block_v2(raw)
    path.write_bytes(raw)
    return path


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_live_acr_baseline_extracts_opcodes_and_classes():
    """WHY: The auditor must dynamically reflect crates/interos-acr/src/runtime.rs
    so newly implemented DEX opcodes and framework classes are never stale."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    assert baseline["source_mode"] == "live_repo_scan"
    assert len(baseline["implemented_opcodes"]) >= 218
    assert len(baseline["implemented_classes"]) >= 200
    assert "java.lang.String" in baseline["implemented_classes"]
    assert "android.app.Activity" in baseline["implemented_classes"]
    # DEX 038/039 invoke-polymorphic is not implemented yet in runtime.rs
    assert 0xFA not in baseline["implemented_opcodes"]


def test_multidex_signing_native_libs_and_pseudo_payloads(tmp_path: pathlib.Path):
    """WHY: Real Android apps use multidex, v1+v2 signing, multi-ABI native .so
    libraries, and switch/fill-array-data pseudo-instruction payloads; the decoder
    must skip payloads accurately rather than misreading payload bytes as opcodes."""
    # Method 0: nop (0x0000), return-void (0x000e), packed-switch-payload (0x0100, size=2, first_key=0, 2 targets)
    # Packed-switch payload length = 4 + 2*2 = 8 code units.
    code_with_payload = [
        0x0000,  # nop
        0x000E,  # return-void
        0x0100,  # packed-switch-payload ident
        0x0002,  # size = 2
        0x0000,
        0x0000,  # first_key = 0
        0x00FA,
        0x0000,  # target 0 (contains 0xFA byte to prove payload is NOT decoded as opcode!)
        0x00FC,
        0x0000,  # target 1 (contains 0xFC byte to prove payload is NOT decoded as opcode!)
    ]
    dex1 = build_minimal_dex(
        class_descriptors=[
            "Lcom/example/App;",
            "Landroid/app/Activity;",
            "Landroid/graphics/Canvas;",
            "Landroidx/recyclerview/widget/RecyclerView;",
            "Lkotlin/coroutines/Continuation;",
        ],
        defined_class_indices=[0, 3, 4],  # App + bundled AndroidX & Kotlin
        method_refs=[(0, "<init>"), (1, "onCreate"), (2, "drawPath")],
        code_units_list=[code_with_payload],
    )
    dex2 = build_minimal_dex(
        class_descriptors=["Lcom/example/Extra;", "Ljava/nio/ByteBuffer;"],
        defined_class_indices=[0],
        method_refs=[(0, "run"), (1, "allocate")],
        code_units_list=[[0x000E]],  # return-void
    )

    apk = build_apk(
        tmp_path / "clean_multidex.apk",
        {
            "AndroidManifest.xml": b"AXML",
            "META-INF/CERT.SF": b"Signature-Version: 1.0\n",
            "META-INF/CERT.RSA": b"DUMMYCERT",
            "classes.dex": dex1,
            "classes2.dex": dex2,
            "lib/x86_64/libdemo.so": b"\x7fELF" + b"\x00" * 60,
            "lib/arm64-v8a/libdemo.so": b"\x7fELF" + b"\x00" * 60,
            "lib/armeabi-v7a/libdemo.so": b"\x7fELF" + b"\x00" * 40,
        },
        with_v2_sig_block=True,
    )

    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    rep = audit.audit_apk(apk, baseline)

    # Signing detection
    sig = rep["zip_metadata"]["signing"]
    assert sig["v1_jar_signed"] is True
    assert sig["apk_sig_block_v2_v3"]["present"] is True
    assert sig["apk_sig_block_v2_v3"]["v2_scheme"] is True

    # Native libs grouped by ABI
    nat = rep["native_libraries"]
    assert nat["total_so_entries"] == 3
    assert nat["has_x86_64"] is True
    assert nat["has_arm64_v8a"] is True
    assert nat["known_abi_counts"]["armeabi-v7a"] == 1

    # Multidex + payload skipping (must NOT report 0xFA or 0xFC from payload data!)
    dex = rep["dex_summary"]
    assert dex["multidex_count"] == 2
    assert dex["total_defined_classes"] == 4
    assert dex["unimplemented_opcodes"] == []

    # Open API coverage & bundled library breakdown
    assert rep["proprietary_dependencies"]["has_proprietary_gms_or_play"] is False
    assert rep["proprietary_dependencies"]["widevine_drm"]["detected"] is False
    missing_names = [
        c["class"] for c in rep["aosp_open_api_coverage"]["top_missing_classes"]
    ]
    assert "android.graphics.Canvas" in missing_names
    assert "java.nio.ByteBuffer" in missing_names
    assert rep["bundled_library_namespaces"]["androidx.*"] == 1
    assert rep["bundled_library_namespaces"]["kotlin.*"] == 1


def test_negative_detects_unimplemented_dex_opcodes(tmp_path: pathlib.Path):
    """WHY: Any APK using DEX 038/039 opcodes not yet implemented in runtime.rs
    (e.g., invoke-polymorphic 0xFA, invoke-custom 0xFC) must be flagged so VM
    gaps are caught before runtime failure."""
    # invoke-polymorphic (0xFA, 4 units) + invoke-custom (0xFC, 3 units) + return-void (0x0E, 1 unit)
    insns = [
        0x00FA, 0x0000, 0x0000, 0x0000,
        0x00FC, 0x0000, 0x0000,
        0x000E,
    ]
    dex = build_minimal_dex(
        class_descriptors=["Lcom/example/LambdaApp;"],
        defined_class_indices=[0],
        method_refs=[(0, "call")],
        code_units_list=[insns],
    )
    apk = build_apk(tmp_path / "dex038_opcodes.apk", {"classes.dex": dex})

    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    rep = audit.audit_apk(apk, baseline)

    unimpl = {u["opcode_hex"]: u for u in rep["dex_summary"]["unimplemented_opcodes"]}
    assert "0xfa" in unimpl
    assert unimpl["0xfa"]["mnemonic"] == "invoke-polymorphic"
    assert unimpl["0xfa"]["count"] == 1
    assert "0xfc" in unimpl
    assert unimpl["0xfc"]["mnemonic"] == "invoke-custom"
    assert unimpl["0xfc"]["count"] == 1


def test_negative_detects_proprietary_gms_play_and_widevine(tmp_path: pathlib.Path):
    """WHY: Proprietary GMS/Play Integrity/Firebase SDKs are often statically
    bundled into the APK's own classes.dex; the auditor must separate them from
    AOSP/open APIs and flag Widevine DRM markers."""
    dex = build_minimal_dex(
        class_descriptors=[
            "Lcom/example/GmsApp;",
            "Lcom/google/android/gms/common/GoogleApiAvailability;",
            "Lcom/google/android/play/core/integrity/IntegrityManager;",
            "Lcom/google/firebase/messaging/FirebaseMessaging;",
            "Landroid/media/MediaDrm;",
        ],
        # Simulate GMS & Firebase client stubs bundled in class_defs!
        defined_class_indices=[0, 1, 3],
        method_refs=[
            (0, "check"),
            (1, "isGooglePlayServicesAvailable"),
            (2, "requestIntegrityToken"),
            (3, "getToken"),
        ],
        code_units_list=[[0x000E]],
        extra_strings=["edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"],  # Widevine UUID
    )
    apk = build_apk(tmp_path / "proprietary_gms.apk", {"classes.dex": dex})

    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    rep = audit.audit_apk(apk, baseline)
    prop = rep["proprietary_dependencies"]

    assert prop["has_proprietary_gms_or_play"] is True
    assert prop["total_proprietary_classes"] == 3
    assert "proprietary_gms" in prop["by_vendor_bucket"]
    assert "proprietary_play" in prop["by_vendor_bucket"]
    assert "proprietary_firebase" in prop["by_vendor_bucket"]
    assert prop["widevine_drm"]["detected"] is True
    assert prop["widevine_drm"]["widevine_string_marker"] is True
    assert prop["widevine_drm"]["media_drm_api_referenced"] is True


def test_negative_malformed_apks_fail_closed(tmp_path: pathlib.Path):
    """WHY: Malformed ZIPs, APKs missing DEX files, truncated DEX headers, and
    corrupted ZIP CRC-32 entries must fail closed with ApkAuditError rather than
    silently producing misleading compatibility reports."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)

    # 1. Not a ZIP file
    bad_zip = tmp_path / "not_a_zip.apk"
    bad_zip.write_bytes(b"definitely not a zip archive")
    with pytest.raises(audit.ApkAuditError, match="malformed ZIP"):
        audit.audit_apk(bad_zip, baseline)

    # 2. Valid ZIP without classes*.dex
    no_dex = build_apk(tmp_path / "no_dex.apk", {"AndroidManifest.xml": b"AXML"})
    with pytest.raises(audit.ApkAuditError, match="no classes\\*\\.dex"):
        audit.audit_apk(no_dex, baseline)

    # 3. Invalid DEX magic
    bad_dex = build_apk(
        tmp_path / "bad_dex.apk", {"classes.dex": b"NOTDEX\x00\x00" + b"\x00" * 120}
    )
    with pytest.raises(audit.ApkAuditError, match="invalid DEX magic"):
        audit.audit_apk(bad_dex, baseline)

    # 4. Corrupted ZIP entry CRC-32 fails closed by default
    dex = build_minimal_dex(["Lcom/example/Ok;"], [0], [(0, "f")], [[0x000E]])
    corrupt_crc = build_apk(tmp_path / "corrupt_crc.apk", {"classes.dex": dex})
    raw = bytearray(corrupt_crc.read_bytes())
    # Flip a byte inside the compressed payload to break CRC-32
    idx = raw.find(b"classes.dex")
    assert idx != -1
    raw[idx + len(b"classes.dex") + 2] ^= 0xFF
    corrupt_crc.write_bytes(bytes(raw))
    with pytest.raises(audit.ApkAuditError, match="corrupted ZIP entry"):
        audit.audit_apk(corrupt_crc, baseline)


def test_cli_json_output_and_directory_scan(tmp_path: pathlib.Path):
    """WHY: CI and corpus pipelines consume `--json-out` over a directory of APKs."""
    dex = build_minimal_dex(
        ["Lcom/example/CliApp;", "Landroid/app/Activity;"],
        [0],
        [(0, "go"), (1, "finish")],
        [[0x000E]],
    )
    build_apk(tmp_path / "sample.apk", {"classes.dex": dex})
    json_out = tmp_path / "report.json"

    rc = audit.main([str(tmp_path), "--json-out", str(json_out)])
    assert rc == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["corpus_summary"]["apks_audited"] == 1
    assert data["corpus_summary"]["apks_failed"] == 0
    assert data["apks"][0]["apk_name"] == "sample.apk"
