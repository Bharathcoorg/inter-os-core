#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract tests for sealed persistent master-seed protection and root-of-trust provenance."""

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPANION_RS = REPO_ROOT / "sdk" / "rust" / "interos-std" / "src" / "companion.rs"
KERNEL_KEYSTORE_RS = REPO_ROOT / "kernel" / "src" / "crypto" / "keystore.rs"


def _extract_fn_body(source: str, fn_name: str) -> str:
    match = re.search(rf"pub\s+fn\s+{re.escape(fn_name)}\b", source)
    assert match is not None, f"missing function {fn_name}"
    brace_start = source.find("{", match.end())
    assert brace_start != -1, f"missing opening brace for {fn_name}"
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start : idx + 1]
    raise AssertionError(f"unclosed function {fn_name}")


def _validate_sealed_seed_source(source: str) -> list[str]:
    violations: list[str] = []
    if "pub trait RootOfTrust" not in source:
        violations.append("missing portable RootOfTrust trait")
    if "pub struct SealedMasterSeed" not in source:
        violations.append("missing SealedMasterSeed envelope")
    if "pub struct EmulatedTrustRoot" not in source:
        violations.append("missing EmulatedTrustRoot")
    if "pub struct CredentialBoundTrustRoot" not in source:
        violations.append("missing CredentialBoundTrustRoot")
    if "PhysicalSecureElement" in source:
        violations.append("RootOfTrustKind must not fabricate PhysicalSecureElement")

    body = _extract_fn_body(source, "load_or_generate_device_secret")
    # WHY forbid DeviceSecretRecord::new in load_or_generate_device_secret:
    # writing raw secret bytes to disk without AEAD sealing leaves the master
    # seed exposed to any storage reader.
    if "DeviceSecretRecord::new" in body or "DeviceSecretRecord::deserialize" in body:
        violations.append("load_or_generate_device_secret still uses plaintext DeviceSecretRecord")
    compact = re.sub(r"\s+", "", body)
    if "load_or_generate_device_secret_with" not in compact:
        violations.append("load_or_generate_device_secret must delegate to fail-closed backend helper")
    if "fn qemu_emulated" in source:
        violations.append("fixed publicly known qemu_emulated wrapping key must not exist in companion.rs")
    if "HmacSha256::pbkdf2" not in source or "MIN_PRODUCTION_ROUNDS" not in source:
        violations.append("CredentialBoundTrustRoot must use calibrated HmacSha256::pbkdf2")
    return violations


def test_device_secret_is_aead_sealed_with_honest_trust_root() -> None:
    """WHY: persistent master seed must be AEAD-sealed, never written in plaintext."""
    source = COMPANION_RS.read_text(encoding="utf-8")
    violations = _validate_sealed_seed_source(source)
    assert not violations, f"sealed seed violations: {violations}"


def test_kernel_master_seed_uses_aead_sealed_iks2_envelope() -> None:
    """WHY: kernel master seed (record kind 6) must be AEAD-sealed, not plaintext IKS1."""
    source = KERNEL_KEYSTORE_RS.read_text(encoding="utf-8")
    assert 'SEED_RECORD_V2_MAGIC: [u8; 4] = *b"IKS2"' in source
    assert "ChaCha20Poly1305::seal" in source
    assert "ChaCha20Poly1305::open" in source
    assert "load_or_provision_kernel_wrapping_key" in source


def test_contract_can_fail_on_plaintext_device_secret_persistence() -> None:
    """WHY: a contract that cannot fail is a comment; prove plaintext fallback is caught."""
    vulnerable = """
    pub trait RootOfTrust {}
    pub struct SealedMasterSeed {}
    pub struct EmulatedTrustRoot {}
    pub struct CredentialBoundTrustRoot {}
    pub fn qemu_emulated() {}
    pub fn load_or_generate_device_secret() -> Result<[u8; 32], ()> {
        let rec = DeviceSecretRecord::new([1u8; 32]);
        Ok(rec.secret)
    }
    """
    violations = _validate_sealed_seed_source(vulnerable)
    assert violations, "validator must reject plaintext DeviceSecretRecord persistence"
