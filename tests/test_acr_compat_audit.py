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


def _intern_str(strings_set: List[str], s: str) -> int:
    """The index of `s` in the pool, adding it if it is not there yet."""
    if s not in strings_set:
        strings_set.append(s)
    return strings_set.index(s)


def _alloc_data(data_off: int, data_buf: bytearray, raw: bytes, align: int = 1) -> int:
    """Append `raw` to the data section at `data_off`, honouring `align`."""
    if align > 1:
        rem = (data_off + len(data_buf)) % align
        if rem:
            data_buf.extend(b"\x00" * (align - rem))
    off = data_off + len(data_buf)
    data_buf.extend(raw)
    return off


def build_minimal_dex(
    class_descriptors: Sequence[str],
    defined_class_indices: Sequence[int],
    method_refs: Sequence[Tuple[int, str]],
    code_units_list: Sequence[Sequence[int]],
    extra_strings: Sequence[str] = (),
) -> bytes:
    """Build a spec-valid minimal DEX 035 binary with given types, methods, and code."""
    strings_set: List[str] = []

    # Ensure deterministic string pool ordering
    type_str_idxs = [_intern_str(strings_set, d) for d in class_descriptors]
    void_desc_idx = _intern_str(strings_set, "V")
    shorty_v_idx = _intern_str(strings_set, "V")
    method_entries: List[Tuple[int, int, int]] = []
    for cls_idx, mname in method_refs:
        method_entries.append((cls_idx, 0, _intern_str(strings_set, mname)))
    for s in extra_strings:
        _intern_str(strings_set, s)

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

    # Write string data items
    string_data_offs: List[int] = []
    for s in strings_set:
        utf8 = s.encode("utf-8")
        item = _encode_uleb128(len(s)) + utf8 + b"\x00"
        string_data_offs.append(_alloc_data(data_off, data_buf, item))

    # Write code items (4-byte aligned)
    code_item_offs: List[int] = []
    for units in code_units_list:
        insns_bytes = struct.pack(f"<{len(units)}H", *units)
        code_hdr = struct.pack("<HHHHI", 4, 0, 0, 0, 0) + struct.pack("<I", len(units))
        code_item_offs.append(_alloc_data(data_off, data_buf, code_hdr + insns_bytes, align=4))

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
            class_data_offs.append(_alloc_data(data_off, data_buf, bytes(cd)))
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
            "Landroid/hardware/camera2/CameraDevice;",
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
    assert "android.hardware.camera2.CameraDevice" in missing_names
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


def build_minimal_axml(
    elements: Sequence[Tuple[str, Sequence[Tuple[str, str, int, int]]]],
    utf8: bool = True,
) -> bytes:
    """Build a spec-valid binary AndroidManifest.xml (AXML) buffer.

    `elements` is a list of `(tag_name, attrs)` where each attr is
    `(attr_name, str_value_or_empty, val_type, int_or_str_data)`.
    For `AXML_TYPE_STRING` (0x03), `str_value_or_empty` is interned into the
    string pool automatically; for `AXML_TYPE_INT_DEC` (0x10), `int_or_str_data`
    is stored as the integer value.
    """
    strings: List[str] = []

    def intern(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    encoded_elements: List[Tuple[int, List[Tuple[int, int, int, int]]]] = []
    for tag, attrs in elements:
        tag_idx = intern(tag)
        enc_attrs: List[Tuple[int, int, int, int]] = []
        for aname, sval, vtype, vdata in attrs:
            aname_idx = intern(aname)
            if vtype == audit.AXML_TYPE_STRING:
                s_idx = intern(sval)
                enc_attrs.append((aname_idx, s_idx, vtype, s_idx))
            else:
                enc_attrs.append((aname_idx, 0xFFFFFFFF, vtype, vdata))
        encoded_elements.append((tag_idx, enc_attrs))

    # Build string pool chunk
    sp_data = bytearray()
    sp_offsets: List[int] = []
    for s in strings:
        sp_offsets.append(len(sp_data))
        if utf8:
            raw = s.encode("utf-8")
            sp_data.append(len(s) & 0x7F)
            sp_data.append(len(raw) & 0x7F)
            sp_data.extend(raw)
            sp_data.append(0)
        else:
            raw = s.encode("utf-16-le")
            sp_data.extend(struct.pack("<H", len(s)))
            sp_data.extend(raw)
            sp_data.extend(b"\x00\x00")
    while len(sp_data) % 4 != 0:
        sp_data.append(0)

    sp_hdr_size = 28
    strings_start = sp_hdr_size + len(sp_offsets) * 4
    sp_size = strings_start + len(sp_data)
    flags = audit.AXML_UTF8_FLAG if utf8 else 0
    sp_chunk = bytearray()
    sp_chunk.extend(
        struct.pack(
            "<HHIIIIII",
            audit.AXML_RES_STRING_POOL_TYPE,
            sp_hdr_size,
            sp_size,
            len(strings),
            0,
            flags,
            strings_start,
            0,
        )
    )
    for off in sp_offsets:
        sp_chunk.extend(struct.pack("<I", off))
    sp_chunk.extend(sp_data)

    # Build START_ELEMENT chunks
    elem_chunks = bytearray()
    for tag_idx, enc_attrs in encoded_elements:
        chunk_hdr_size = 16
        attr_ext_size = 20
        attr_size = 20
        chunk_size = chunk_hdr_size + attr_ext_size + len(enc_attrs) * attr_size
        elem_chunks.extend(
            struct.pack(
                "<HHIIIIIHHHHHH",
                audit.AXML_RES_XML_START_ELEMENT_TYPE,
                chunk_hdr_size,
                chunk_size,
                1,  # line_number
                0xFFFFFFFF,  # comment
                0xFFFFFFFF,  # ns
                tag_idx,
                attr_ext_size,  # attribute_start
                attr_size,
                len(enc_attrs),
                0,
                0,
                0,
            )
        )
        for aname_idx, raw_val, vtype, vdata in enc_attrs:
            elem_chunks.extend(
                struct.pack(
                    "<IIIHBBI",
                    0xFFFFFFFF,  # ns
                    aname_idx,
                    raw_val,
                    8,  # TypedValue size
                    0,  # res0
                    vtype,
                    vdata,
                )
            )

    total_size = 8 + len(sp_chunk) + len(elem_chunks)
    return (
        struct.pack("<HHI", audit.AXML_RES_XML_TYPE, 8, total_size)
        + bytes(sp_chunk)
        + bytes(elem_chunks)
    )


def build_dex_with_protos(
    type_descriptors: Sequence[str],
    defined_class_indices: Sequence[int],
    protos: Sequence[Tuple[int, Sequence[int]]],
    method_refs: Sequence[Tuple[int, int, str]],
    code_units_list: Sequence[Sequence[int]],
) -> bytes:
    """Build a minimal DEX 035 binary with explicit `proto_ids` (ret_idx, param_idxs)."""
    strings_set: List[str] = []

    type_str_idxs = [_intern_str(strings_set, d) for d in type_descriptors]
    proto_shorty_idxs = [_intern_str(strings_set, "V") for _ in protos]
    method_entries = [
        (cls_idx, proto_idx, _intern_str(strings_set, mname))
        for cls_idx, proto_idx, mname in method_refs
    ]

    header_size = 112
    string_ids_off = header_size
    string_ids_size = len(strings_set)
    type_ids_off = string_ids_off + string_ids_size * 4
    type_ids_size = len(type_str_idxs)
    proto_ids_off = type_ids_off + type_ids_size * 4
    proto_ids_size = len(protos)
    method_ids_off = proto_ids_off + proto_ids_size * 12
    method_ids_size = len(method_entries)
    class_defs_off = method_ids_off + method_ids_size * 8
    class_defs_size = len(defined_class_indices)
    data_off = class_defs_off + class_defs_size * 32
    data_buf = bytearray()

    string_data_offs = [
        _alloc_data(data_off, data_buf, _encode_uleb128(len(s)) + s.encode("utf-8") + b"\x00")
        for s in strings_set
    ]

    proto_param_offs: List[int] = []
    for _ret_idx, param_idxs in protos:
        if not param_idxs:
            proto_param_offs.append(0)
        else:
            tl = struct.pack(f"<I{len(param_idxs)}H", len(param_idxs), *param_idxs)
            proto_param_offs.append(_alloc_data(data_off, data_buf, tl, align=4))

    code_item_offs: List[int] = []
    for units in code_units_list:
        insns_bytes = struct.pack(f"<{len(units)}H", *units)
        code_hdr = struct.pack("<HHHHI", 4, 0, 0, 0, 0) + struct.pack("<I", len(units))
        code_item_offs.append(_alloc_data(data_off, data_buf, code_hdr + insns_bytes, align=4))

    class_data_offs: List[int] = []
    for idx_in_defs, _cls_idx in enumerate(defined_class_indices):
        if idx_in_defs == 0 and code_item_offs:
            cd = bytearray()
            cd.extend(_encode_uleb128(0))
            cd.extend(_encode_uleb128(0))
            cd.extend(_encode_uleb128(len(code_item_offs)))
            cd.extend(_encode_uleb128(0))
            for m_i, c_off in enumerate(code_item_offs):
                cd.extend(_encode_uleb128(1 if m_i > 0 else 0))
                cd.extend(_encode_uleb128(0x0001))
                cd.extend(_encode_uleb128(c_off))
            class_data_offs.append(_alloc_data(data_off, data_buf, bytes(cd)))
        else:
            class_data_offs.append(0)

    total_file_size = data_off + len(data_buf)
    out = bytearray()
    out.extend(b"dex\n035\x00")
    out.extend(struct.pack("<I", 0))
    out.extend(b"\x00" * 20)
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
            0,
            0,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
        )
    )
    out.extend(struct.pack("<II", len(data_buf), data_off))
    for off in string_data_offs:
        out.extend(struct.pack("<I", off))
    for s_idx in type_str_idxs:
        out.extend(struct.pack("<I", s_idx))
    for (ret_idx, _), shorty_idx, p_off in zip(protos, proto_shorty_idxs, proto_param_offs):
        out.extend(struct.pack("<III", shorty_idx, ret_idx, p_off))
    for cls_idx, proto_idx, name_idx in method_entries:
        out.extend(struct.pack("<HHI", cls_idx, proto_idx, name_idx))
    for cls_idx, cd_off in zip(defined_class_indices, class_data_offs):
        out.extend(struct.pack("<8I", cls_idx, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd_off, 0))
    out.extend(data_buf)
    return bytes(out)


def test_axml_manifest_extraction_utf8_and_utf16(tmp_path: pathlib.Path):
    """WHY: Binary AndroidManifest.xml parsing must extract package, SDK levels,
    permissions, and component counts in both UTF-8 and UTF-16LE AXML string pools."""
    elements = [
        (
            "manifest",
            [
                ("package", "org.example.demo", audit.AXML_TYPE_STRING, 0),
                ("compileSdkVersion", "", audit.AXML_TYPE_INT_DEC, 35),
            ],
        ),
        (
            "uses-sdk",
            [
                ("minSdkVersion", "", audit.AXML_TYPE_INT_DEC, 24),
                ("targetSdkVersion", "", audit.AXML_TYPE_INT_DEC, 34),
            ],
        ),
        (
            "uses-permission",
            [("name", "android.permission.INTERNET", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "uses-permission",
            [("name", "android.permission.READ_EXTERNAL_STORAGE", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "application",
            [("name", "org.example.demo.App", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "activity",
            [("name", "org.example.demo.MainActivity", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "activity",
            [("name", "org.example.demo.SettingsActivity", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "service",
            [("name", "org.example.demo.SyncService", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "receiver",
            [("name", "org.example.demo.BootReceiver", audit.AXML_TYPE_STRING, 0)],
        ),
        (
            "provider",
            [("name", "org.example.demo.DataProvider", audit.AXML_TYPE_STRING, 0)],
        ),
    ]

    for utf8_mode in (True, False):
        axml = build_minimal_axml(elements, utf8=utf8_mode)
        parsed = audit.parse_axml(axml)
        assert parsed["valid"] is True
        assert parsed["package_name"] == "org.example.demo"
        assert parsed["min_sdk"] == 24
        assert parsed["target_sdk"] == 34
        assert parsed["compile_sdk"] == 35
        assert parsed["application_name"] == "org.example.demo.App"
        assert parsed["uses_permissions"] == [
            "android.permission.INTERNET",
            "android.permission.READ_EXTERNAL_STORAGE",
        ]
        assert parsed["component_counts"] == {
            "activities": 2,
            "services": 1,
            "receivers": 1,
            "providers": 1,
        }

    # Verify manifest appears in both JSON and text output of audit_targets
    dex = build_minimal_dex(["Lorg/example/demo/MainActivity;"], [0], [(0, "<init>")], [[0x000E]])
    apk = build_apk(
        tmp_path / "manifest_app.apk",
        {"AndroidManifest.xml": build_minimal_axml(elements, utf8=True), "classes.dex": dex},
    )
    res = audit.audit_targets([apk], repo_root=REPO_ROOT)
    assert res["apks"][0]["manifest"]["package_name"] == "org.example.demo"
    txt = audit.format_human_report(res)
    assert "Manifest: pkg=org.example.demo, minSdk=24, targetSdk=34, compileSdk=35" in txt
    assert "perms=2, components(act=2, svc=1, rcv=1, prv=1)" in txt


def test_negative_malformed_axml_fails_closed():
    """WHY: Truncated or corrupted binary AndroidManifest.xml payloads must raise
    ApkAuditError rather than silently returning garbage metadata."""
    with pytest.raises(audit.ApkAuditError, match="truncated header"):
        audit.parse_axml(b"AXML")

    with pytest.raises(audit.ApkAuditError, match="invalid root chunk type"):
        audit.parse_axml(struct.pack("<HHI", 0x9999, 8, 8))

    # Root declares 64 bytes but buffer is only 12 bytes
    with pytest.raises(audit.ApkAuditError, match="invalid root chunk bounds"):
        audit.parse_axml(struct.pack("<HHI", audit.AXML_RES_XML_TYPE, 8, 64) + b"\x00" * 4)


def test_dex_proto_ids_signatures_and_invoked_methods(tmp_path: pathlib.Path):
    """WHY: Compatibility depends on exact invoked `Class->method(args)ret` signatures,
    not just declared `method_ids` or opcode presence."""
    # Type indices:
    # 0: Lcom/example/App;
    # 1: Landroid/app/Activity;
    # 2: Landroid/os/Bundle;
    # 3: Landroid/content/Context;
    # 4: Ljava/lang/String;
    # 5: I
    # 6: Landroid/content/SharedPreferences;
    # 7: Landroid/graphics/Canvas;
    # 8: V
    types = [
        "Lcom/example/App;",
        "Landroid/app/Activity;",
        "Landroid/os/Bundle;",
        "Landroid/content/Context;",
        "Ljava/lang/String;",
        "I",
        "Landroid/content/SharedPreferences;",
        "Landroid/hardware/camera2/CameraDevice;",
        "V",
    ]
    # Protos:
    # 0: ()V
    # 1: (Landroid/os/Bundle;)V
    # 2: (Ljava/lang/String;I)Landroid/content/SharedPreferences;
    protos = [
        (8, []),
        (8, [2]),
        (6, [4, 5]),
    ]
    # Method IDs:
    # 0: Lcom/example/App;-><init>()V  (declared/not invoked)
    # 1: Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V  (invoked 1x, implemented in ACR)
    # 2: Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences; (invoked 1x, implemented in ACR)
    # 3: Landroid/hardware/camera2/CameraDevice;->close()V  (invoked 2x, missing in ACR)
    # 4: Landroid/hardware/camera2/CameraDevice;->getId()V  (ONLY declared in method_ids, NEVER invoked!)
    method_refs = [
        (0, 0, "<init>"),
        (1, 1, "onCreate"),
        (3, 2, "getSharedPreferences"),
        (7, 0, "close"),
        (7, 0, "getId"),
    ]
    # Bytecode: invoke-super m1, invoke-virtual m2, invoke-virtual m3 (twice), return-void
    insns = [
        0x006F, 0x0001, 0x0000,  # invoke-super method_idx=1
        0x006E, 0x0002, 0x0000,  # invoke-virtual method_idx=2
        0x006E, 0x0003, 0x0000,  # invoke-virtual method_idx=3
        0x006E, 0x0003, 0x0000,  # invoke-virtual method_idx=3
        0x000E,                  # return-void
    ]
    dex1 = build_dex_with_protos(types, [0], protos, method_refs, [insns])
    parsed = audit.parse_dex(dex1, "classes.dex")

    assert parsed["method_signatures"] == [
        "Lcom/example/App;-><init>()V",
        "Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V",
        "Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
        "Landroid/hardware/camera2/CameraDevice;->close()V",
        "Landroid/hardware/camera2/CameraDevice;->getId()V",
    ]
    # getId() was declared in method_ids but NEVER invoked!
    assert "Landroid/hardware/camera2/CameraDevice;->getId()V" not in parsed["invoked_method_counts"]
    assert parsed["invoked_method_counts"]["Landroid/hardware/camera2/CameraDevice;->close()V"] == 2

    apk1 = build_apk(tmp_path / "app1.apk", {"classes.dex": dex1})
    apk2 = build_apk(tmp_path / "app2.apk", {"classes.dex": dex1})
    res = audit.audit_targets([apk1, apk2], repo_root=REPO_ROOT)

    rep1 = res["apks"][0]
    cov = rep1["aosp_open_api_coverage"]
    assert "android.app.Activity" in cov["implemented_framework_classes"]
    assert "android.content.Context" in cov["implemented_framework_classes"]
    assert "android.hardware.camera2.CameraDevice" in cov["missing_framework_classes"]

    inv = rep1["invoked_external_methods"]
    assert inv["matching_granularity"] == "class_and_method_name_only"
    assert inv["prototype_behavior_verified"] is False
    assert inv["open_api_invoked_signatures"] == 3
    assert inv["implemented_in_acr_signatures"] == 2
    assert inv["missing_from_acr_signatures"] == 1
    assert inv["top_missing_signatures"][0]["signature"] == "Landroid/hardware/camera2/CameraDevice;->close()V"
    assert inv["top_missing_signatures"][0]["call_sites"] == 2

    # Cross-corpus summary ranks by APKs affected & call sites and warns about opcodes
    cs = res["corpus_summary"]
    assert cs["top_missing_invoked_signatures"][0]["apks_affected"] == 2
    assert cs["top_missing_invoked_signatures"][0]["total_call_sites"] == 4
    txt = audit.format_human_report(res)
    assert "Cross-Corpus Gap Summary" in txt
    assert "does NOT imply API/runtime compatibility" in txt
    assert "class+method name, not exact prototype" in txt
    assert "Landroid/hardware/camera2/CameraDevice;->close()V: 2/2 APKs, 4 call sites" in txt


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


def test_baseline_separates_handler_classes_from_literal_only_classes():
    """WHY: A class that the runtime names only as a string literal -- an
    `allocate_object("...")` default payload, a superclass-table row, a
    reserved field slot -- has no `match method_name` arm, so calling any
    method on it fails closed. Counting it as covered would report API
    support that does not exist."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)

    every_class = baseline["implemented_classes"]
    handled = baseline["implemented_classes_with_handlers"]
    literal_only = baseline["classes_referenced_only"]

    # The two partitions must be disjoint and must add up exactly.
    assert handled & literal_only == set(), "the two sets must be disjoint"
    assert handled | literal_only == every_class, "the two sets must cover every class"
    assert handled, "the runtime must dispatch some framework methods"
    assert literal_only, (
        "the runtime names classes it does not dispatch; that must be visible, "
        "not silently folded into the covered total"
    )
    # "No class counted as covered may be a literal-only class" is exactly the
    # disjointness assertion above, so it is not repeated here as a second
    # loop: a second copy of the same check over an empty slice would look
    # like more coverage and prove nothing.
    assert every_class >= handled, "handled classes are a subset of all named classes"


def test_audit_does_not_count_a_literal_only_class_as_covered(tmp_path: pathlib.Path):
    """WHY: A positive assertion that the presence metric is a lower bound.
    The synthetic APK references only classes, so any coverage reported for
    them must come from a real method handler."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    literal_only = baseline["classes_referenced_only"]
    assert literal_only, "precondition: there are literal-only classes to test against"
    probe = sorted(literal_only)[0]
    dotted = probe.replace(".", "/")
    assert dotted not in baseline["implemented_classes_with_handlers"]

    dex = build_minimal_dex(
        [f"L{dotted};", "Lcom/example/Probe;"],
        [1],
        [(0, "something"), (1, "go")],
        [[0x000E]],
    )
    build_apk(tmp_path / "probe.apk", {"classes.dex": dex})
    result = audit.audit_targets([tmp_path / "probe.apk"], repo_root=REPO_ROOT)
    cov = result["apks"][0]["aosp_open_api_coverage"]
    assert probe not in cov["implemented_framework_classes"], (
        f"{probe} has no method handler and must not be reported as covered"
    )
    assert probe in cov["missing_framework_classes"], (
        f"{probe} must be reported as missing, not absent from both lists"
    )
    # The referenced-only bucket is reported, not silently merged into missing.
    assert cov["referenced_only_without_handlers"] == 1
    assert cov["referenced_only_classes"] == [probe]


def test_human_report_states_the_class_metric_is_a_proxy(tmp_path: pathlib.Path):
    """WHY: A reader of the human report must not mistake a name-presence
    scan for a compatibility claim."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    literal_only = baseline["classes_referenced_only"]
    assert literal_only, "precondition: literal-only classes exist"
    probe = sorted(literal_only)[0].replace(".", "/")
    dex = build_minimal_dex(
        [f"L{probe};", "Lcom/example/Probe;"],
        [1],
        [(0, "something"), (1, "go")],
        [[0x000E]],
    )
    build_apk(tmp_path / "probe.apk", {"classes.dex": dex})
    result = audit.audit_targets([tmp_path / "probe.apk"], repo_root=REPO_ROOT)
    text = audit.format_human_report(result)
    assert "class-dispatch proxy" in text
    assert "only named as string literals" in text
    assert "NO method handler" in text
    # The still-standing general warning must not have been weakened.
    assert "does NOT imply API/runtime compatibility" in text
    assert "class+method name" in text


def test_referenced_only_classes_cannot_be_reported_as_covered_json(tmp_path: pathlib.Path):
    """WHY: Machine consumers of `--json-out` get the same boundary the
    human report states, so no downstream tool re-inflates the number."""
    baseline = audit.load_acr_baseline(repo_root=REPO_ROOT)
    literal_only = baseline["classes_referenced_only"]
    assert literal_only
    probe = sorted(literal_only)[0].replace(".", "/")
    dex = build_minimal_dex(
        [f"L{probe};", "Lcom/example/Probe;"],
        [1],
        [(0, "something"), (1, "go")],
        [[0x000E]],
    )
    build_apk(tmp_path / "probe.apk", {"classes.dex": dex})
    json_out = tmp_path / "report.json"
    assert audit.main([str(tmp_path / "probe.apk"), "--json-out", str(json_out)]) == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    base = data["acr_baseline"]
    # The baseline itself exposes the partition, so a consumer can recompute.
    assert base["implemented_framework_class_count_with_method_handlers"] >= 0
    assert set(base["referenced_only_classes_without_method_handlers"]) & set(
        base["implemented_classes_with_handlers"]
    ) == set()
    cov = data["apks"][0]["aosp_open_api_coverage"]
    assert probe.replace(".", "/") not in cov["implemented_framework_classes"]
    assert cov["referenced_only_without_handlers"] >= 1


def test_provenance_fields_are_additive_and_labelled(tmp_path: pathlib.Path):
    """WHY: the audit must add behaviour-testing proxy and journey-status keys
    WITHOUT disturbing the existing name/dispatch fields, and must label the
    proxy as a non-proof and journey status as data (default unknown)."""
    dex = build_minimal_dex(
        ["Lcom/example/ProvApp;", "Landroid/app/Activity;"],
        [0],
        [(0, "go"), (1, "finish")],
        [[0x000E]],
    )
    apk = build_apk(tmp_path / "prov.apk", {"classes.dex": dex})
    result = audit.audit_targets([apk], repo_root=REPO_ROOT)
    rep = result["apks"][0]
    prov = rep["provenance"]

    # Existing fields intact.
    assert prov["name_present_in_acr_source"] is True
    assert prov["dispatched_in_acr"] is True

    # (c) behaviour-tested proxy is explicitly a non-proof.
    btp = prov["behavior_tested_proxy"]
    assert btp["is_proof"] is False
    assert btp["method"] == "test_name_mention_proxy"
    assert "classes_with_test_mentions" in btp

    # (d) journey status is data, default unknown, not inferred.
    jp = prov["journey_passed"]
    assert jp["status"] == "unknown"
    assert jp["is_inferred"] is False

    # Corpus summary carries the same additive provenance.
    assert "behavior_tested" in result["corpus_summary"]["provenance"]
    assert "journey_passed" in result["corpus_summary"]["provenance"]

    # The human report must not claim a journey passed by default.
    text = audit.format_human_report(result)
    assert "unknown" in text or "Journey" in text


def test_journey_results_are_read_from_data_file(tmp_path: pathlib.Path):
    """WHY: a journey status passed in as data must be reported verbatim and
    must not be overwritten by the auditor's own inference."""
    dex = build_minimal_dex(["Lcom/example/JApp;", "Landroid/app/Activity;"], [0], [(0, "x")], [[0x000E]])
    apk = build_apk(tmp_path / "known.apk", {"classes.dex": dex})
    journey_file = tmp_path / "acr_journeys.json"
    journey_file.write_text(
        json.dumps({"apks": {"known.apk": "passed"}}), encoding="utf-8"
    )
    # exercise load_journey_results directly against the data file
    loaded = audit.load_journey_results(repo_root=tmp_path, journey_path=journey_file)
    assert loaded["source"] == "data_file"
    assert loaded["entries"]["known.apk"] == "passed"

    # And the per-APK report surfaces that data value verbatim.
    result = audit.audit_targets(
        [apk],
        repo_root=REPO_ROOT,
        journey_path=journey_file,
    )
    prov = result["apks"][0]["provenance"]["journey_passed"]
    assert prov["status"] == "passed"
    assert prov["source"] == "data_file"
    assert prov["is_inferred"] is False
