# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Post-quantum readiness contract tests.

Pins the architectural invariants of `crates/interos-pqc`, the kernel's
device-owned signature-envelope seam (`kernel/src/crypto/signature_envelope.rs`),
the TLS 1.3 hybrid key-exchange constants (`X25519MLKEM768` / `0x11EC`), and the
honest status / language-discipline rules in `docs/CRYPTOGRAPHY_ARCHITECTURE.md`.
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


def test_policy_table_names_artifact_classes_and_refuses_unimplemented_pq() -> None:
    """Case 5: Policy table names all 4 `ArtifactClass` variants and refuses unimplemented PQ schemes."""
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
    assert "SignatureAlgorithm::Ed25519" in supported_body
    for pq_alg in ("MlDsa65", "MlDsa87", "SlhDsa128s"):
        assert pq_alg not in supported_body, (
            f"supported_algorithms() must not claim unimplemented {pq_alg}"
        )

    verify_match = re.search(
        r"impl SignatureVerifier for KernelSignatureVerifier\s*\{(.*?)\n\}",
        seam,
        flags=re.S,
    )
    assert verify_match, "KernelSignatureVerifier impl missing"
    verify_body = verify_match.group(1)
    assert re.search(
        r"SignatureAlgorithm::MlDsa65\s*\|\s*SignatureAlgorithm::SlhDsa128s\s*\|\s*SignatureAlgorithm::MlDsa87\s*\|\s*SignatureAlgorithm::EcdsaP256Sha256\s*=>\s*false",
        verify_body,
    ), "KernelSignatureVerifier must explicitly return false for unimplemented PQ schemes"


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


def test_no_forbidden_overclaiming_phrases_in_repo() -> None:
    """Case 7: No file in repo claims 'quantum-safe', 'post-quantum secure', or 'fully secure'."""
    forbidden = ("quantum-safe", "post-quantum secure", "fully secure")
    skip_dirs = {".git", "target", "__pycache__", ".pytest_cache"}
    self_path = Path(__file__).resolve()

    # Only the explicit *prohibition* notices in AGENTS.md and
    # docs/CRYPTOGRAPHY_ARCHITECTURE.md may quote these phrases.
    prohibition_markers = ("never describe interos as", "must not be described as")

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
                context = " ".join(lines[max(0, idx - 3) : idx]).lower()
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
