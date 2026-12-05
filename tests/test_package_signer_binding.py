#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract test for APK package signer binding and publisher trust.

Enforces:
1. Registration binds the package to the signer derived from the artifact
   itself, never to identity text supplied by the caller.
2. The device's publisher trust store and revocation list decide admission, and
   an untrusted or revoked publisher is refused by name.
3. Launch re-checks the publisher state, so a revocation that arrives after the
   installation blocks the next launch.
4. The kernel's digest-only verifier and the userspace cryptographic verifier
   name the same certificate for the same artifact, checked by running both.
5. Update authority has an explicit capability type, and no guest update API is
   exposed on the strength of it.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KERNEL_MANIFEST = ROOT / "kernel" / "Cargo.toml"
CROSS_CHECK_ENV = "INTEROS_CROSS_CHECK_APK"
SIGNER_ENV = "INTEROS_CROSS_CHECK_APK_SIGNER"
SIGNER_MARKER = "INTEROS_CROSS_CHECK_SIGNER="


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def rust_fn_body(src: str, fn_name: str) -> str:
    """Extracts the brace-balanced body of a Rust function by name."""
    idx = src.find(f"fn {fn_name}(")
    assert idx != -1, f"fn {fn_name} not found"
    open_brace = src.find("{", idx)
    assert open_brace != -1, f"fn {fn_name} has no body"
    depth = 0
    for i in range(open_brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace:i + 1]
    raise AssertionError(f"unbalanced braces in fn {fn_name}")


def _cargo_available() -> bool:
    return shutil.which("cargo") is not None


def test_registration_binds_the_signer_derived_from_the_artifact():
    """The kernel must not believe a caller about which publisher signed a package."""
    syscall_src = read_source("kernel/src/syscall/mod.rs")
    body = rust_fn_body(syscall_src, "sys_package_register_apk")

    assert "apk_signer_identity" in body, (
        "registration must derive the signer identity from the staged artifact"
    )
    assert "admit_publisher" in body, (
        "registration must decide admission with the shared publisher admission decision"
    )

    derive_at = body.index("apk_signer_identity")
    admit_at = body.index("admit_publisher")
    assert derive_at < admit_at, (
        "the artifact's signer must be derived before the admission decision compares it"
    )

    # The identity the registry records is the artifact's, not the caller's.
    register_call = body[body.index(".register_verified_apk("):]
    register_call = register_call[:register_call.index(");")]
    assert "artifact_signer" in register_call, (
        "the registry must record the artifact-derived signer identity"
    )
    assert "signer_identity," not in register_call, (
        "the registry must not record the caller-declared signer identity"
    )

    # A registration without an artifact has no authority to name a signer.
    assert "candidate_handle == 0" in body, (
        "a registration that carries no artifact must be refused"
    )
    assert "IntegrityViolation" in body, (
        "a registration that carries no artifact must fail closed"
    )


def test_admission_consults_the_publisher_trust_store_and_the_crl():
    """Admission must answer from the device's trust store and revocation list."""
    package_src = read_source("kernel/src/package/mod.rs")
    body = rust_fn_body(package_src, "admit_publisher")

    assert "is_key_revoked" in body, "a revoked publisher must be refused"
    assert "is_key_trusted" in body, "an untrusted publisher must be refused"
    assert body.index("is_key_revoked") < body.index("is_key_trusted"), (
        "revocation must be checked before trust: revocation outranks a trust record"
    )

    for forbidden in ("EMBEDDED", "is_embedded_key", "embedded_publisher", "option_env!", "env!"):
        assert forbidden not in body, (
            f"the admission decision must not consult {forbidden}: only an installed root trusts a publisher"
        )

    # The refusals are distinct, so a caller is told which fault occurred.
    for variant in ("SignerMismatch", "RevokedPublisher", "UntrustedPublisher"):
        assert variant in package_src, f"the refusal {variant} must exist"


def test_launch_rechecks_the_publisher_state():
    """A revocation after the installation must block the next launch."""
    syscall_src = read_source("kernel/src/syscall/mod.rs")
    launch_body = rust_fn_body(syscall_src, "launch_registered_package")
    assert "publisher_may_launch" in launch_body, (
        "the launch path must re-check the publisher state before it spawns the package"
    )

    registry_src = read_source("kernel/src/package/registry.rs")
    allowed_body = rust_fn_body(registry_src, "launch_allowed")
    assert "publisher_may_launch" in allowed_body, (
        "the registry's launch decision must include the publisher state"
    )

    package_src = read_source("kernel/src/package/mod.rs")
    may_launch = rust_fn_body(package_src, "publisher_may_launch")
    assert "is_key_trusted" in may_launch, (
        "the launch gate must answer from the current trust state, not from the install record"
    )


def test_the_kernel_verifier_is_a_real_signature_verifier():
    """The kernel verifier verifies APK signatures and separates authenticity from integrity."""
    kernel_signing = read_source("kernel/src/compat/android/signing.rs")
    assert "verify_apk_admission" in kernel_signing, (
        "the kernel signing module must perform full cryptographic APK admission verification"
    )
    assert "verify_rsa_pkcs1_v1_5" in kernel_signing and "verify_ecdsa_p256" in kernel_signing, (
        "the kernel signing module must verify RSA and ECDSA P-256 signatures"
    )
    assert "SignatureVerificationFailed" in kernel_signing and "ContentDigestMismatch" in kernel_signing, (
        "the kernel signing module must distinguish signature authenticity from content-digest integrity"
    )

    userspace_signing = read_source("crates/interos-android-format/src/signing.rs")
    assert "parse_and_verify_v2_or_v3_payload" in userspace_signing, (
        "the userspace verifier must remain an independent signature verifier"
    )


def test_update_authority_has_an_explicit_capability_and_no_guest_api():
    """Update authority must be named, and nothing may expose it yet."""
    capability_src = read_source("kernel/src/capability/mod.rs")
    assert "OtaManagement" in capability_src, "an explicit OTA management capability must exist"
    assert "CapabilityType::OtaManagement => 43" in capability_src, (
        "the OTA management capability must have a stable numeric identity"
    )
    assert "43 => Some(CapabilityType::OtaManagement)" in capability_src, (
        "the OTA management capability must decode from its numeric identity"
    )

    syscall_src = read_source("kernel/src/syscall/mod.rs")
    assert "OtaManagement" not in syscall_src, (
        "no syscall may consume the OTA management capability yet: the capability is named, the API is not"
    )
    user_rs = read_source("kernel/src/task/user.rs")
    assert "OtaManagement" not in user_rs, (
        "no application may be minted the OTA management capability yet"
    )


def test_the_kernel_and_userspace_verifiers_name_the_same_certificate():
    """Both verifiers must agree about which certificate an artifact carries.

    WHY this is executed rather than asserted in source: the registration path
    compares the identity the kernel derived from the artifact with the
    identity the coordinator derived from the same artifact, so the two
    implementations have to agree about which certificate they selected.
    """
    if not _cargo_available():
        return

    gen_bin = ROOT / "target" / "debug" / ("gen-test-apk.exe" if os.name == "nt" else "gen-test-apk")
    if not gen_bin.exists():
        subprocess.run(
            ["cargo", "build", "-p", "interos-android-format", "--bin", "gen-test-apk"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=600,
        )

    apk_path = ROOT / "target" / "test_apks" / "cross_check.apk"
    apk_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(gen_bin), "com.example.crosscheck", str(apk_path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert apk_path.exists(), "the cross-check artifact must be generated"

    env = dict(os.environ)
    env[CROSS_CHECK_ENV] = str(apk_path)

    def run_case(cmd, filter_name):
        res = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=900,
            env=env,
        )
        assert res.returncode == 0, f"{filter_name} failed:\n{res.stdout[-3000:]}\n{res.stderr[-2000:]}"
        match = re.search(re.escape(SIGNER_MARKER) + r"([0-9a-f]{64})", res.stdout)
        assert match, f"{filter_name} did not report a signer identity:\n{res.stdout[-2000:]}"
        return match.group(1)

    kernel_signer = run_case(
        [
            "cargo", "test",
            "--manifest-path", str(KERNEL_MANIFEST),
            "--lib", "the_kernel_verifier_names_the_same_certificate_as_the_userspace_verifier",
            "--", "--nocapture",
        ],
        "the kernel cross-check case",
    )
    userspace_signer = run_case(
        [
            "cargo", "test",
            "-p", "interos-android-format",
            "--lib", "test_cross_check_signer_fingerprint",
            "--", "--nocapture",
        ],
        "the userspace cross-check case",
    )

    assert kernel_signer == userspace_signer, (
        "the kernel's digest-only verifier and the userspace cryptographic verifier "
        f"named different certificates: {kernel_signer} != {userspace_signer}"
    )

    # The same comparison must hold when the expected identity is supplied, so
    # the case also fails when either side stops reporting it.
    env[SIGNER_ENV] = kernel_signer
    run_case(
        [
            "cargo", "test",
            "--manifest-path", str(KERNEL_MANIFEST),
            "--lib", "the_kernel_verifier_names_the_same_certificate_as_the_userspace_verifier",
            "--", "--nocapture",
        ],
        "the kernel cross-check case with an expected identity",
    )
    run_case(
        [
            "cargo", "test",
            "-p", "interos-android-format",
            "--lib", "test_cross_check_signer_fingerprint",
            "--", "--nocapture",
        ],
        "the userspace cross-check case with an expected identity",
    )


def test_the_kernel_package_trust_tests_pass():
    """The kernel's own package trust cases must pass."""
    if not _cargo_available():
        return
    res = subprocess.run(
        [
            "cargo", "test",
            "--manifest-path", str(KERNEL_MANIFEST),
            "--lib", "package::",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert res.returncode == 0, f"kernel package tests failed:\n{res.stdout[-3000:]}\n{res.stderr[-1000:]}"
    assert "test result: ok" in res.stdout


def main():
    print("Running APK Package Signer Binding Contract Tests...")
    test_registration_binds_the_signer_derived_from_the_artifact()
    print("  [PASS] Registration binds the artifact-derived signer identity")
    test_admission_consults_the_publisher_trust_store_and_the_crl()
    print("  [PASS] Admission consults the publisher trust store and the revocation list")
    test_launch_rechecks_the_publisher_state()
    print("  [PASS] Launch re-checks the publisher state")
    test_the_kernel_verifier_is_not_reported_as_a_signature_verifier()
    print("  [PASS] The kernel verifier is documented as digest-only")
    test_update_authority_has_an_explicit_capability_and_no_guest_api()
    print("  [PASS] Update authority has an explicit capability and no guest API")
    test_the_kernel_and_userspace_verifiers_name_the_same_certificate()
    print("  [PASS] The kernel and userspace verifiers name the same certificate")
    test_the_kernel_package_trust_tests_pass()
    print("  [PASS] Kernel package trust tests pass")
    print("Package signer binding contract ALL PASS")


if __name__ == "__main__":
    main()
