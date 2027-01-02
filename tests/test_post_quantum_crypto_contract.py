# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Post-quantum readiness contract tests.

Pins the architectural invariants of `crates/interos-pqc`, the kernel's
device-owned signature-envelope seam (`kernel/src/crypto/signature_envelope.rs`),
the device's post-quantum trust store and its journal kinds
(`kernel/src/package/revocation.rs`, `kernel/src/storage/persistent.rs`,
`kernel/src/update.rs`), the debug-only root-provisioning console path
(`kernel/src/serial.rs`), the TLS 1.3 hybrid key-exchange constants
(`X25519MLKEM768` / `0x11EC`), and the honest status / language-discipline rules
in `docs/CRYPTOGRAPHY_ARCHITECTURE.md`.
"""

from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def _read(relpath: str) -> str:
    return (ROOT / relpath).read_text(encoding="utf-8")


def _code_only(source: str) -> str:
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def _flattened(text: str) -> str:
    """Collapses every whitespace run to a single space.

    WHY this exists: the normative document is hard-wrapped prose, so a phrase
    that spans a line break ("no third-party\\naudit") is present in the
    document but not as a contiguous substring. A contract that searches raw
    text would fail on the wrapping rather than on the meaning.
    """
    return re.sub(r"\s+", " ", text.lower())


def test_interos_pqc_is_workspace_member_with_zero_dependencies() -> None:
    """Case 1: `crates/interos-pqc` is a workspace member and has zero dependencies."""
    root_manifest = tomllib.loads(_read("Cargo.toml"))
    members = root_manifest.get("workspace", {}).get("members", [])
    assert "crates/interos-pqc" in members, (
        "crates/interos-pqc must be registered in root Cargo.toml workspace.members"
    )

    pqc_manifest = tomllib.loads(_read("crates/interos-pqc/Cargo.toml"))
    assert pqc_manifest.get("dependencies", {}) == {}, (
        "crates/interos-pqc must have ZERO third-party or external dependencies"
    )
    assert pqc_manifest.get("dev-dependencies", {}) == {}, (
        "crates/interos-pqc must have ZERO dev-dependencies"
    )
    assert pqc_manifest.get("build-dependencies", {}) == {}, (
        "crates/interos-pqc must have ZERO build-dependencies"
    )
    assert pqc_manifest.get("target", {}) == {}, (
        "crates/interos-pqc must not declare target-specific dependencies"
    )


def test_interos_pqc_is_no_std_and_declares_no_std_dependency() -> None:
    """Case 2: `crates/interos-pqc` is `#![no_std]` and declares no `std` dependency."""
    lib_src = _code_only(_read("crates/interos-pqc/src/lib.rs"))
    assert "#![no_std]" in lib_src, "crates/interos-pqc/src/lib.rs must declare #![no_std]"

    pqc_manifest = tomllib.loads(_read("crates/interos-pqc/Cargo.toml"))
    features = pqc_manifest.get("features", {})
    assert "std" not in features, "crates/interos-pqc must not declare a `std` feature"

    for rs_file in sorted((ROOT / "crates/interos-pqc/src").glob("*.rs")):
        code = _code_only(rs_file.read_text(encoding="utf-8"))
        assert "extern crate std" not in code, f"{rs_file.name} must not link std"
        assert not re.search(r"\bstd::", code), f"{rs_file.name} must not reference std::"


def test_envelope_constants_match_cryptography_architecture_doc() -> None:
    """Case 3: Envelope constants in `envelope.rs` match `docs/CRYPTOGRAPHY_ARCHITECTURE.md`."""
    env_code = _code_only(_read("crates/interos-pqc/src/envelope.rs"))
    doc_text = _read("docs/CRYPTOGRAPHY_ARCHITECTURE.md")

    magic = re.search(r'pub const ENVELOPE_MAGIC:\s*\[u8;\s*4\]\s*=\s*\*b"([^"]+)";', env_code)
    version = re.search(r"pub const ENVELOPE_VERSION:\s*u8\s*=\s*(\d+);", env_code)
    header_len = re.search(r"pub const ENVELOPE_HEADER_LEN:\s*usize\s*=\s*(\d+);", env_code)
    key_id_len = re.search(r"pub const KEY_ID_LEN:\s*usize\s*=\s*(\d+);", env_code)
    digest_len = re.search(r"pub const DIGEST_LEN:\s*usize\s*=\s*(\d+);", env_code)
    max_sigs = re.search(r"pub const MAX_SIGNATURES:\s*usize\s*=\s*(\d+);", env_code)
    domain = re.search(r'pub const SIGNING_DOMAIN:\s*&\[u8\]\s*=\s*b"([^"]+)";', env_code)

    assert magic and magic.group(1) == "IOSQ"
    assert version and int(version.group(1)) == 1
    assert header_len and int(header_len.group(1)) == 40
    assert key_id_len and int(key_id_len.group(1)) == 32
    assert digest_len and int(digest_len.group(1)) == 32
    assert max_sigs and int(max_sigs.group(1)) == 4
    assert domain and domain.group(1) == "INTEROS-SIG-ENV-V1"

    assert 'magic "IOSQ"' in doc_text
    assert "format version (1)" in doc_text
    assert "40   .." in doc_text
    assert "32  payload digest" in doc_text
    assert "32  key identifier" in doc_text
    assert "algorithm count (1..=4)" in doc_text
    assert '"INTEROS-SIG-ENV-V1"' in doc_text


def test_device_policy_lives_in_kernel_and_depends_on_interos_pqc_by_path() -> None:
    """Case 4: Device policy lives in `kernel/src/crypto/signature_envelope.rs` and `kernel/Cargo.toml` uses path dep."""
    kernel_manifest = tomllib.loads(_read("kernel/Cargo.toml"))
    deps = kernel_manifest.get("dependencies", {})
    assert "interos-pqc" in deps, "kernel/Cargo.toml must depend on interos-pqc"
    pqc_dep = deps["interos-pqc"]
    assert isinstance(pqc_dep, dict) and pqc_dep.get("path") == "../crates/interos-pqc", (
        "kernel/Cargo.toml must depend on interos-pqc by relative path"
    )
    assert "version" not in pqc_dep, "kernel/Cargo.toml must not fetch interos-pqc from a registry"

    crypto_mod = _code_only(_read("kernel/src/crypto/mod.rs"))
    assert "pub mod signature_envelope;" in crypto_mod

    seam = _code_only(_read("kernel/src/crypto/signature_envelope.rs"))
    assert "pub fn policy_for(class: ArtifactClass) -> SignaturePolicy" in seam


def test_policy_table_names_artifact_classes_and_verifies_only_what_is_implemented() -> None:
    """Case 5: The policy table names all four artifact classes, and the seam claims only the
    algorithms this build can actually verify."""
    seam = _code_only(_read("kernel/src/crypto/signature_envelope.rs"))

    enum_match = re.search(r"pub enum ArtifactClass\s*\{(.*?)\}", seam, flags=re.S)
    assert enum_match, "ArtifactClass enum missing in kernel/src/crypto/signature_envelope.rs"
    enum_body = enum_match.group(1)
    for variant in ("Package", "Update", "Recovery", "BootImage"):
        assert re.search(rf"\b{variant}\b", enum_body), (
            f"ArtifactClass missing variant {variant}"
        )

    supported_match = re.search(
        r"pub fn supported_algorithms\(\)\s*->\s*AlgorithmSet\s*\{(.*?)\n\}",
        seam,
        flags=re.S,
    )
    assert supported_match, "supported_algorithms() missing"
    supported_body = supported_match.group(1)
    for implemented in ("Ed25519", "MlDsa65", "MlDsa87"):
        assert f"SignatureAlgorithm::{implemented}" in supported_body, (
            f"supported_algorithms() must claim the implemented {implemented}"
        )
    for unimplemented in ("SlhDsa128s", "EcdsaP256Sha256"):
        assert unimplemented not in supported_body, (
            f"supported_algorithms() must not claim the unimplemented {unimplemented}"
        )

    is_supported_match = re.search(
        r"pub const fn is_algorithm_supported\([^)]*\)\s*->\s*bool\s*\{(.*?)\n\}",
        seam,
        flags=re.S,
    )
    assert is_supported_match, "is_algorithm_supported() missing"
    is_supported_body = is_supported_match.group(1)
    assert "SignatureAlgorithm::Ed25519" in is_supported_body
    assert "SignatureAlgorithm::MlDsa65" in is_supported_body
    assert "SignatureAlgorithm::MlDsa87" in is_supported_body
    assert "SlhDsa128s" not in is_supported_body
    assert "EcdsaP256Sha256" not in is_supported_body

    verify_match = re.search(
        r"impl SignatureVerifier for KernelSignatureVerifier\s*\{(.*?)\n\}",
        seam,
        flags=re.S,
    )
    assert verify_match, "KernelSignatureVerifier impl missing"
    verify_body = verify_match.group(1)
    assert "ml_dsa_65_verify" in verify_body, "the seam must call the ML-DSA-65 verifier"
    assert "ml_dsa_87_verify" in verify_body, "the seam must call the ML-DSA-87 verifier"
    assert re.search(
        r"SignatureAlgorithm::SlhDsa128s\s*\|\s*SignatureAlgorithm::EcdsaP256Sha256\s*=>\s*false",
        verify_body,
    ), "KernelSignatureVerifier must explicitly return false for unimplemented PQ schemes"

    # The device's own policy is the hybrid one, and it is constructed by the
    # device: the envelope carries no policy field of its own.
    assert "SignaturePolicy::hybrid(SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65)" in seam
    policy_match = re.search(
        r"pub fn policy_for\([^)]*\)\s*->\s*SignaturePolicy\s*\{(.*?)\n\}", seam, flags=re.S
    )
    assert policy_match, (
        "policy_for must take the device's own table, not one supplied by the artifact"
    )
    policy_body = policy_match.group(1)
    assert "SignatureAlgorithm::Ed25519" in policy_body
    assert "SignatureAlgorithm::MlDsa65" in policy_body
    # PQ-05: the enforced policy is strict -- it permits exactly the
    # algorithms it requires, so an envelope that smuggles in an extra scheme
    # is refused (AlgorithmNotPermitted) rather than ignored. An ignored
    # entry is an entry whose signature was never verified and whose key was
    # never resolved. The tolerant table stays in target_policy_for for host
    # tooling that must read artifacts signed under the platform's wider
    # interop set; the enforcement seam must not inherit its tolerance.
    for tolerated in ("EcdsaP256Sha256", "SlhDsa128s", "MlDsa87"):
        assert tolerated not in policy_body, (
            f"policy_for must not tolerate an unverified {tolerated} entry"
        )
    envelope_src = _read("crates/interos-pqc/src/envelope.rs")
    envelope_struct = re.search(r"pub struct SignatureEnvelope\s*\{(.*?)\n\}", envelope_src, flags=re.S)
    assert envelope_struct, "SignatureEnvelope struct missing"
    assert "policy" not in envelope_struct.group(1).lower(), (
        "the envelope must not carry a policy: the device decides what must validate"
    )


def test_cryptography_architecture_stage_table_matches_codebase() -> None:
    """Case 6: Stage table in `docs/CRYPTOGRAPHY_ARCHITECTURE.md` matches implemented and unimplemented paths."""
    doc_text = _read("docs/CRYPTOGRAPHY_ARCHITECTURE.md")
    section_match = re.search(
        r"## 7\. Staged adoption plan\s*(.*?)\n## 8\.",
        doc_text,
        flags=re.S,
    )
    assert section_match, "Section 7 (Staged adoption plan) not found"

    stage_rows = re.findall(
        r"^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|$",
        section_match.group(1),
        flags=re.M,
    )
    assert len(stage_rows) == 11, f"Expected stages 0..=10, found {len(stage_rows)}"

    stages = {int(num): (content.strip(), status.strip()) for num, content, status in stage_rows}
    seam = _code_only(_read("kernel/src/crypto/signature_envelope.rs"))
    is_supported_match = re.search(
        r"pub const fn is_algorithm_supported\([^)]*\)\s*->\s*bool\s*\{(.*?)\n\}",
        seam,
        flags=re.S,
    )
    assert is_supported_match, "is_algorithm_supported() missing"
    is_supported_body = is_supported_match.group(1)

    for stage_num, (_content, status) in stages.items():
        if status.startswith("**Implemented"):
            if stage_num == 1:
                assert (ROOT / "crates/interos-pqc/src/sha3.rs").is_file()
            elif stage_num == 2:
                assert (ROOT / "crates/interos-pqc/src/mlkem.rs").is_file()
            elif stage_num == 3:
                # FIPS 204 ML-DSA: the first-party implementation must exist and
                # the seam must be able to verify it.
                assert (ROOT / "crates/interos-pqc/src/mldsa.rs").is_file()
                assert "SignatureAlgorithm::MlDsa65" in is_supported_body
                assert (ROOT / "crates/interos-pqc/tests/mldsa_wycheproof_kat.rs").is_file()
            elif stage_num == 5:
                assert (ROOT / "crates/interos-pqc/src/envelope.rs").is_file()
            elif stage_num == 6:
                assert (ROOT / "kernel/src/crypto/signature_envelope.rs").is_file()
            elif stage_num == 8:
                hs = _code_only(_read("sdk/rust/interos-std/src/tls/handshake.rs"))
                assert "0x11EC" in hs or "0x11ec" in hs, (
                    "Stage 8 marked Implemented but 0x11EC not found in tls/handshake.rs"
                )
        elif "not implemented" in status.lower():
            if stage_num == 3:
                assert "MlDsa65" not in is_supported_body
            elif stage_num == 4:
                assert "SlhDsa128s" not in is_supported_body

    # The stage rows are keyed by what they describe, so a renumbering of the
    # table cannot make an implemented scheme look unimplemented.
    for _num, (content, status) in stages.items():
        if "ML-DSA" in content:
            assert "SignatureAlgorithm::MlDsa65" in is_supported_body, (
                "the staged plan names ML-DSA but the seam cannot verify ML-DSA-65"
            )
        if "SLH-DSA" in content:
            assert "SlhDsa128s" not in is_supported_body, (
                "the staged plan says SLH-DSA is not implemented, so the seam must refuse it"
            )


def test_no_forbidden_overclaiming_phrases_in_repo() -> None:
    """Case 7: No file in repo claims 'quantum-safe', 'post-quantum secure', or 'fully secure'."""
    forbidden = ("quantum-safe", "post-quantum secure", "fully secure")
    skip_dirs = {".git", ".kilo", "target", "__pycache__", ".pytest_cache"}
    self_path = Path(__file__).resolve()

    # Only the explicit *prohibition* notices may quote these phrases. A denial
    # ("the repository does not describe it as audited or as making the device
    # quantum-safe") is not a claim, so the denial markers are exempt too.
    prohibition_markers = (
        "never describe interos as",
        "must not be described as",
        "does not describe it as",
        "not describe it as",
    )

    violations = []
    for path in ROOT.rglob("*"):
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file() or path.resolve() == self_path:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        low = text.lower()
        if not any(phrase in low for phrase in forbidden):
            continue
        lines = text.splitlines()
        for idx, line in enumerate(lines, 1):
            line_low = line.lower()
            if any(phrase in line_low for phrase in forbidden):
                context = " ".join(lines[max(0, idx - 3) : idx + 1]).lower()
                if any(marker in context for marker in prohibition_markers):
                    continue
                rel = path.relative_to(ROOT).as_posix()
                violations.append(f"{rel}:{idx}: {line.strip()}")

    assert not violations, "Forbidden PQC security claims found:\n" + "\n".join(violations)


def test_mlkem768_constants_and_hybrid_tls_secret_order() -> None:
    """Case 8: ML-KEM-768 constants (1184/2400/1088/32) and ML-KEM-first secret order in TLS handshake."""
    mlkem = _code_only(_read("crates/interos-pqc/src/mlkem.rs"))
    expected_consts = {
        "ML_KEM_768_EK_LEN": 1184,
        "ML_KEM_768_DK_LEN": 2400,
        "ML_KEM_768_CT_LEN": 1088,
        "ML_KEM_768_SS_LEN": 32,
    }
    for name, expected in expected_consts.items():
        m = re.search(rf"pub const {name}:\s*usize\s*=\s*(\d+);", mlkem)
        assert m and int(m.group(1)) == expected, f"{name} must equal {expected}"

    hs_code = _code_only(_read("sdk/rust/interos-std/src/tls/handshake.rs"))
    assert re.search(
        r"pub const GROUP_X25519_MLKEM768:\s*u16\s*=\s*0x11ec;", hs_code, flags=re.I
    ), "TLS handshake must define GROUP_X25519_MLKEM768 = 0x11ec"
    assert "ML_KEM_768_EK_LEN + X25519_KEY_LEN" in hs_code
    assert "ML_KEM_768_CT_LEN + X25519_KEY_LEN" in hs_code
    # Verify ML-KEM shared secret comes first in the 64-byte hybrid shared secret (mlkem_ss || x25519_ss).
    assert re.search(
        r"hybrid_ikm\[\.\.ML_KEM_768_SS_LEN\]\.copy_from_slice\(&mlkem_ss\);\s*"
        r"hybrid_ikm\[ML_KEM_768_SS_LEN\.\.\]\.copy_from_slice\(&dhe\);",
        hs_code,
    ), "Hybrid TLS shared secret must place ML-KEM secret first (mlkem_ss || x25519_ss)"


def test_post_quantum_roots_live_in_the_device_trust_store_and_not_in_the_artifact() -> None:
    """Case 9: The post-quantum roots are device state in two separated trust domains."""
    revocation = _code_only(_read("kernel/src/package/revocation.rs"))
    seam = _code_only(_read("kernel/src/crypto/signature_envelope.rs"))

    # The roots are held by the device, in two maps that never mix.
    assert "pub trusted_pq_keys:" in revocation
    assert "pub trusted_update_pq_keys:" in revocation
    assert "pub struct PqTrustRoot" in revocation
    assert "pub fn pq_key_id(" in revocation
    assert "pub fn trust_pq_key(" in revocation
    assert "pub fn trust_update_pq_key(" in revocation
    assert "pub fn pq_trust_root(" in revocation
    assert "pub fn update_pq_trust_root(" in revocation

    # The seam resolves a root through the registry, never from the envelope.
    assert "fn resolve_trusted_pq_key(" in seam
    assert "registry.pq_trust_root(key_id)" in seam
    assert "registry.update_pq_trust_root(key_id)" in seam

    # A root is installed only by the owner's act, and the platform publisher
    # namespace is not reachable over an unauthenticated channel.
    assert "platform publisher authority requires an authenticated provisioning channel" in revocation
    assert "is_system_publisher_identity(publisher)" in revocation

    # A revoked root stops being handed out.
    assert re.search(
        r"pub fn pq_trust_root\(&self, key_id: &\[u8; 32\]\) -> Option<&PqTrustRoot> \{\s*"
        r"if self\.revoked_keys\.contains_key\(key_id\) \{ return None; \}",
        revocation,
    ), "a revoked post-quantum root must not be handed out"


def test_post_quantum_roots_and_the_rollback_floor_own_separate_journal_kinds() -> None:
    """Case 10: The post-quantum roots, the update trust store and the rollback floor each
    own a journal kind, so no two of them can hide one another."""
    revocation = _code_only(_read("kernel/src/package/revocation.rs"))
    update = _code_only(_read("kernel/src/update.rs"))
    persistent = _code_only(_read("kernel/src/storage/persistent.rs"))

    assert re.search(r"const PQ_TRUST_JOURNAL_KIND:\s*u8\s*=\s*11;", revocation), (
        "the post-quantum trust roots must own a journal kind of their own"
    )
    assert 'PQ_TRUST_MAGIC: &[u8; 4] = b"PQT1"' in revocation

    assert re.search(
        r"const VERIFIED_BOOT_FLOOR_JOURNAL_KIND:\s*u8\s*=\s*12;", update
    ), "the verified-boot rollback floor must own a journal kind of its own"
    assert re.search(
        r"const LEGACY_VERIFIED_BOOT_FLOOR_JOURNAL_KIND:\s*u8\s*=\s*9;", update
    ), "the kind the rollback floor used to share must still be read on the way in"

    # The update publisher trust store keeps kind 9; the floor no longer uses it.
    assert "commit_kind(&buf[..pos], 9)" in revocation
    assert "commit_kind(&version.to_le_bytes(), VERIFIED_BOOT_FLOOR_JOURNAL_KIND)" in update

    # The journal must be large enough to hold the new kinds, and each kind must
    # have a slot pair of its own. WHY the bounds moved from 13/10 to 14/12: kind
    # 14 (the x86 TLS trust-anchor store, `kernel/src/crypto/tls_trust.rs`) is
    # the first kind whose pair did not fit the slots kinds 9..=13 own, so the
    # extension region grew by two slots below every existing pair. This is the
    # x86 journal; the kernel-core journal on the qemu-virt boards is a different
    # device's records with its own layout, and kind 13 there carries the AArch64
    # OTA trust registry -- the two never meet.
    assert re.search(r"pub const JOURNAL_MAX_KIND:\s*u8\s*=\s*14;", persistent)
    assert re.search(r"const EXTENSION_SLOT_COUNT:\s*u32\s*=\s*12;", persistent)
    pair_match = re.search(
        r"fn pair_start_for_kind\(kind: u8\) -> Option<usize> \{(.*?)\n\}", persistent, flags=re.S
    )
    assert pair_match, "pair_start_for_kind() missing"
    pair_body = pair_match.group(1)
    for kind, slot in ((9, 18), (10, 16), (11, 20), (12, 22), (13, 24), (14, 26)):
        assert re.search(rf"\b{kind}\s*=>\s*{slot}usize", pair_body), (
            f"journal kind {kind} must keep its own slot pair"
        )


def test_post_quantum_root_provisioning_is_a_debug_only_console_verb() -> None:
    """Case 11: The console path that installs a post-quantum root exists only in a debug build."""
    serial = _read("kernel/src/serial.rs")
    kernel_manifest = tomllib.loads(_read("kernel/Cargo.toml"))
    features = kernel_manifest.get("features", {})

    assert "debug-control-plane" in features, (
        "the debug control plane must be a declared, non-default kernel feature"
    )
    assert "debug-control-plane" not in (features.get("default") or []), (
        "the debug control plane must not be part of the default feature set"
    )

    for verb in ("PQ_TRUST_BEGIN", "PQ_TRUST_CHUNK", "PQ_TRUST_COMMIT"):
        assert re.search(
            r'#\[cfg\(feature = "debug-control-plane"\)\]\s*\n\s*'
            rf'if verb\.eq_ignore_ascii_case\("{verb}"\)',
            serial,
        ), f"{verb} must be compiled out of a production image"


def test_cryptography_doc_states_the_measured_status_without_claiming_an_audit() -> None:
    """Case 12: The cryptography document must say what was measured and must not claim an audit."""
    doc_text = _read("docs/CRYPTOGRAPHY_ARCHITECTURE.md")
    low = _flattened(doc_text)

    assert "no third-party audit" in low, (
        "the document must say that the post-quantum code has no third-party audit"
    )
    assert "no formal verification" in low, (
        "the document must say that the post-quantum code has no formal verification"
    )
    assert re.search(r"kind\s*`?11`?", doc_text, flags=re.I), (
        "the document must name the journal kind the post-quantum roots use"
    )
    assert re.search(r"kind\s*`?12`?", doc_text, flags=re.I), (
        "the document must name the journal kind the verified-boot rollback floor uses"
    )


def test_the_crate_implements_all_three_ml_dsa_parameter_sets_against_published_vectors() -> None:
    """Case 13: The first-party ML-DSA implementation covers ML-DSA-44/65/87, is checked
    against the published vectors, and allocates nothing."""
    mldsa = _read("crates/interos-pqc/src/mldsa.rs")
    mldsa_code = _code_only(mldsa)
    lib_src = _read("crates/interos-pqc/src/lib.rs")

    expected_consts = {
        "ML_DSA_44_PUBLIC_KEY_LEN": 1312,
        "ML_DSA_44_SECRET_KEY_LEN": 2560,
        "ML_DSA_44_SIGNATURE_LEN": 2420,
        "ML_DSA_65_PUBLIC_KEY_LEN": 1952,
        "ML_DSA_65_SECRET_KEY_LEN": 4032,
        "ML_DSA_65_SIGNATURE_LEN": 3309,
        "ML_DSA_87_PUBLIC_KEY_LEN": 2592,
        "ML_DSA_87_SECRET_KEY_LEN": 4896,
        "ML_DSA_87_SIGNATURE_LEN": 4627,
    }
    for name, expected in expected_consts.items():
        m = re.search(rf"pub const {name}:\s*usize\s*=\s*(\d+);", mldsa_code)
        assert m and int(m.group(1)) == expected, f"{name} must equal {expected}"

    for parameter_set in (44, 65, 87):
        for operation in ("keygen", "sign", "sign_deterministic", "verify"):
            symbol = f"ml_dsa_{parameter_set}_{operation}"
            assert re.search(rf"pub fn {symbol}\(", mldsa_code), f"{symbol} must exist in mldsa.rs"
            assert symbol in lib_src, f"{symbol} must be re-exported by the crate"

    # The implementation must stay first-party and allocation-free: it runs in
    # the constrained kernel, so it cannot reach for the heap.
    assert not re.search(r"\bstd::", mldsa_code), "mldsa.rs must not reference std::"
    assert not re.search(r"\bextern crate std\b", mldsa_code), "mldsa.rs must not link std"
    assert not re.search(r"\bVec\s*<", mldsa_code), "mldsa.rs must not allocate on the heap"
    assert not re.search(r"\balloc::", mldsa_code), "mldsa.rs must not use alloc::"
    assert not re.search(r"\b(Box|String)\b", mldsa_code), "mldsa.rs must not use Box or String"

    # The published-vector known-answer tests must exist for every parameter set.
    kat_path = ROOT / "crates/interos-pqc/tests/mldsa_wycheproof_kat.rs"
    assert kat_path.is_file(), "the ML-DSA known-answer test file must exist"
    kat = kat_path.read_text(encoding="utf-8")
    for parameter_set in (44, 65, 87):
        assert f"mldsa_{parameter_set}_matches_the_published_vectors" in kat, (
            f"the known-answer test for ML-DSA-{parameter_set} must exist"
        )
    assert (ROOT / "crates/interos-pqc/tests/fixtures/mldsa_wycheproof_vectors.rs").is_file(), (
        "the published ML-DSA vector bytes must be checked in"
    )

    # The envelope must name the schemes it can carry, with stable identifiers.
    envelope_src = _read("crates/interos-pqc/src/envelope.rs")
    for algorithm, identifier in (
        ("Ed25519", 1),
        ("MlDsa65", 2),
        ("SlhDsa128s", 3),
        ("MlDsa87", 4),
        ("EcdsaP256Sha256", 5),
    ):
        assert re.search(
            rf"\b{algorithm}\s*=\s*{identifier}\s*,", envelope_src
        ), f"SignatureAlgorithm::{algorithm} must carry identifier {identifier}"
        assert re.search(
            rf"{identifier}\s*=>\s*Some\(SignatureAlgorithm::{algorithm}\)", envelope_src
        ), f"identifier {identifier} must decode back to {algorithm}"

    # The document's algorithm table must state the same measured status the
    # code has: ML-DSA verified, SLH-DSA and ECDSA not implemented.
    doc_text = _read("docs/CRYPTOGRAPHY_ARCHITECTURE.md")
    table_match = re.search(
        r"### 3\.4 Algorithm identifiers\s*(.*?)\nThe identifiers exist", doc_text, flags=re.S
    )
    assert table_match, "the algorithm-identifier table was not found in the document"
    table_rows = re.findall(r"^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|[^|]*\|\s*([^|]+?)\s*\|$", table_match.group(1), flags=re.M)
    assert len(table_rows) == 5, f"expected five algorithm rows, found {len(table_rows)}"
    status_by_id = {int(identifier): (scheme.strip(), status.strip()) for identifier, scheme, status in table_rows}
    for identifier, scheme in ((2, "ML-DSA-65"), (4, "ML-DSA-87")):
        assert scheme in status_by_id[identifier][0], (
            f"the document must name {scheme} at identifier {identifier}"
        )
        assert status_by_id[identifier][1].lower().startswith("implemented"), (
            f"the document must say {scheme} is implemented"
        )
    for identifier, scheme in ((3, "SLH-DSA-SHA2-128s"), (5, "ECDSA-P256-SHA256")):
        assert scheme in status_by_id[identifier][0], (
            f"the document must name {scheme} at identifier {identifier}"
        )
        assert "not implemented" in status_by_id[identifier][1].lower(), (
            f"the document must say {scheme} is not implemented"
        )


def test_each_journal_kind_has_exactly_one_writer() -> None:
    """Case 14: The journal kinds the document separates are written by exactly one owner."""
    kernel_src = ROOT / "kernel/src"
    sources = {path: path.read_text(encoding="utf-8") for path in sorted(kernel_src.rglob("*.rs"))}

    # Resolve the symbolic kind constants so a writer that names its kind
    # cannot hide behind the name.
    constants: dict[str, int] = {}
    for text in sources.values():
        for name, value in re.findall(r"\bconst\s+([A-Z_][A-Z0-9_]*)\s*:\s*u8\s*=\s*(\d+)\s*;", text):
            constants[name] = int(value)

    writers: dict[int, set[str]] = {}
    for path, text in sources.items():
        for match in re.finditer(r"(?<!fn )commit_kind\(", text):
            depth = 1
            index = match.end()
            arguments: list[str] = []
            current = ""
            while index < len(text) and depth > 0:
                char = text[index]
                if char in "([{":
                    depth += 1
                elif char in ")]}":
                    depth -= 1
                    if depth == 0:
                        break
                if char == "," and depth == 1:
                    arguments.append(current)
                    current = ""
                else:
                    current += char
                index += 1
            arguments.append(current)
            kind_expression = arguments[-1].strip()
            literal = re.fullmatch(r"(\d+)", kind_expression)
            if literal:
                kind = int(literal.group(1))
            else:
                name = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", kind_expression)
                assert name and name.group(0) in constants, (
                    f"{path.relative_to(ROOT).as_posix()} writes journal kind {kind_expression!r}, "
                    "which this contract cannot resolve to a number"
                )
                kind = constants[name.group(0)]
            writers.setdefault(kind, set()).add(path.relative_to(ROOT).as_posix())

    # The update publisher trust store (kind 9), the post-quantum trust roots
    # (kind 11) and the verified-boot rollback floor (kind 12) must each have
    # exactly one writer, or two of them can hide one another at every boot.
    for kind, owner in (
        (7, "kernel/src/recovery.rs"),
        (9, "kernel/src/package/revocation.rs"),
        (11, "kernel/src/package/revocation.rs"),
        (12, "kernel/src/update.rs"),
        (13, "kernel/src/crypto/keystore.rs"),
    ):
        owners = writers.get(kind, set())
        assert owners == {owner}, (
            f"journal kind {kind} must be written only by {owner}, found {sorted(owners)}"
        )


def test_the_verification_table_names_only_verifiers_that_verify() -> None:
    """Case 15: Every row of the Section 6 verification table names a path that really
    verifies, and the document cannot claim an authority a path does not exercise."""
    doc_text = _read("docs/CRYPTOGRAPHY_ARCHITECTURE.md")
    table_match = re.search(
        r"## 6\. Verification order per artifact\s*(.*?)\n## 7\.", doc_text, flags=re.S
    )
    assert table_match, "Section 6 (Verification order per artifact) not found"

    rows = re.findall(
        r"^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|$",
        table_match.group(1),
        flags=re.M,
    )
    artifact_rows = {
        artifact: (where, binding, authority)
        for artifact, where, binding, authority in rows
        if artifact != "Artifact" and not artifact.startswith(":")
    }

    # A row may not be dropped silently: every artifact class the standing
    # requirement names must still have a row of its own.
    for required in (
        "native `.rapp`",
        "OTA package",
        "OTA metadata",
        "boot image (slot package)",
        "boot image (task images inside the kernel)",
        "recovery artifact",
        "update record",
    ):
        assert required in artifact_rows, (
            f"the verification table has no row for {required!r}"
        )

    # Every path a row names must exist: a row that names a file as its
    # verifier must name a file that is there.
    for artifact, (where, _binding, _authority) in artifact_rows.items():
        paths = re.findall(r"`([^`]+)`", where)
        assert paths, f"the {artifact!r} row must name the path that verifies it"
        for path in paths:
            assert (ROOT / path).exists(), (
                f"the {artifact!r} row names {path!r}, which does not exist in the repository"
            )

    # A row that claims the hybrid policy must be backed by a call into the
    # kernel's envelope seam, under the artifact class the row names.
    expected_class = {
        "OTA package": "Update",
        "boot image (slot package)": "BootImage",
        "update record": "Update",
    }
    for artifact, artifact_class in expected_class.items():
        where, _binding, authority = artifact_rows[artifact]
        assert artifact_class in authority, (
            f"the {artifact!r} row must name the {artifact_class!r} policy it enforces"
        )
        sources = [
            (ROOT / path).read_text(encoding="utf-8")
            for path in re.findall(r"`([^`]+)`", where)
            if path.endswith(".rs")
        ]
        assert sources, f"the {artifact!r} row must name a Rust source that verifies it"
        assert any(
            "verify_package_envelope" in source
            or "verify_envelope_with_policy" in source
            for source in sources
        ), (
            f"the {artifact!r} row claims the hybrid policy, but none of its named "
            "paths calls the kernel's envelope seam"
        )
        assert any(
            f"ArtifactClass::{artifact_class}" in source for source in sources
        ), (
            f"the {artifact!r} row claims the {artifact_class!r} policy, but none of "
            "its named paths selects that artifact class"
        )

    # Two rows name a path that verifies no signature, and they must say so
    # rather than borrowing the authority of a neighbouring row.
    no_signature_markers = (
        "SignatureEnvelope",
        "verify_signature",
        "verify_package_envelope",
        "verify_envelope_with_policy",
        "ed25519::verify",
    )
    for artifact in ("recovery artifact", "boot image (task images inside the kernel)"):
        where, _binding, authority = artifact_rows[artifact]
        assert (
            "no authenticity" in authority.lower()
            or "verifies no signature" in authority.lower()
        ), (
            f"the {artifact!r} row must state that its path verifies no signature"
        )
        for path in re.findall(r"`([^`]+)`", where):
            source = _code_only((ROOT / path).read_text(encoding="utf-8"))
            for marker in no_signature_markers:
                assert marker not in source, (
                    f"the {artifact!r} row says {path!r} verifies no signature, but "
                    f"that file contains {marker!r}"
                )

    # The recovery artifact and the OTA metadata record have no trust-store
    # authority: the first has no signature verification path at all, and the
    # second's digest is unkeyed.
    assert "trust store" not in artifact_rows["recovery artifact"][2].lower(), (
        "the recovery artifact row must not claim a trust store authority: "
        "kernel/src/recovery.rs verifies no signature"
    )
    assert "trust store" not in artifact_rows["OTA metadata"][2].lower(), (
        "the OTA metadata row must not claim a trust store authority: its digest is unkeyed"
    )
    assert "unkeyed SHA-256" in _read("crates/interos-ota/src/lib.rs"), (
        "the OTA crate must keep stating that its metadata digest is unkeyed"
    )

    # `ArtifactClass::Recovery` may name a target policy in the seam, but no
    # path outside the seam may verify a recovery artifact with it.
    outside_seam = []
    for path in sorted((ROOT / "kernel/src").rglob("*.rs")):
        if path.name == "signature_envelope.rs":
            continue
        if "ArtifactClass::Recovery" in _code_only(path.read_text(encoding="utf-8")):
            outside_seam.append(path.relative_to(ROOT).as_posix())
    assert not outside_seam, (
        "a path outside the kernel seam now verifies a recovery artifact under "
        f"the Recovery policy: {outside_seam}; the document must be updated to match"
    )


def main() -> int:
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for test in tests:
        try:
            test()
        except AssertionError as error:
            failures += 1
            print(f"FAIL {test.__name__}: {error}")
        except Exception as error:  # noqa: BLE001 - the report must name it
            failures += 1
            print(f"ERROR {test.__name__}: {error}")
        else:
            print(f"ok   {test.__name__}")
    print(f"{len(tests) - failures} passed; {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
