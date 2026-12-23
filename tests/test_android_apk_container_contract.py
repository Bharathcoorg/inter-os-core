# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""APK container parser contract tests.

WHY the pins moved here (ACR-05): these invariants used to be pinned
against copies inside the kernel's Ring-0 `compat::android` tree
(`apk.rs` / `runtime.rs`). Those copies were unreachable -- no kernel path
ever called into them -- and were removed as dead code; the kernel keeps
only the APK signing verifier (`signing.rs`, pinned by
test_android_signature_scheme_contract.py and test_android_ring3_acceptance.py).
The live parser is crates/interos-android-format/src/apk.rs, and the bounded
interpreter the removed `runtime.rs` pin referenced is
crates/interos-acr/src/runtime.rs -- which carries uncommitted
work-in-progress changes and is off-limits for new pins, so the Dalvik
bounds pin (STEP_LIMIT / TOTAL_INSTRUCTION_LIMIT / UnsupportedFrameworkApi)
is removed with this justification; the crate's own 293-test suite covers
the live interpreter.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_apk_archive_parser_rejects_partial_or_ambiguous_directory():
    source = (ROOT / "crates/interos-android-format/src/apk.rs").read_text(encoding="utf-8")
    assert "MAX_ENTRIES: usize = 4096" in source
    assert "MAX_MEMBER_BYTES: usize = 128 * 1024 * 1024" in source
    assert "if cd_end != eocd_pos || cd_end > data.len()" in source
    assert "if cursor != cd_end || entries.len() != total_entries" in source
    assert "name.split('/').any(|part| part == \"..\")" in source
    # Duplicate names make get_file(name) ambiguous, so the live parser
    # rejects them with a seen-name set rather than silently accepting
    # whichever entry appears first (the removed Ring-0 copy used a linear
    # scan; the set answers the same question without the quadratic cost).
    assert "if !seen_names.insert(name) {" in source


def test_android_apk_signature_verification_does_not_accept_unverified_signatures():
    source = (ROOT / "crates/interos-android-format/src/apk.rs").read_text(encoding="utf-8")
    start = source.index("pub fn verify_apk_signature")
    end = source.index("\n}\n", start)
    verifier = source[start:end]
    # The live verifier's only acceptance path is the genuine APK Signing
    # Block verifier (content digest + RSASSA/ECDSA signature over
    # SignedData); there is no second path that answers success, and no
    # bare Ok(()) return in the entry point.
    assert "verify_apk_signing_block(apk_bytes)" in verifier
    assert "Ok(())" not in verifier


def test_manifest_identity_is_never_synthesized():
    source = (ROOT / "crates/interos-android-format/src/apk.rs").read_text(encoding="utf-8")
    assert 'String::from("com.unknown.android_app")' not in source
    assert "if name.is_empty()" in source
    assert "map_err(|_| ApkError::MalformedXmlChunk)" in source