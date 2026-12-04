#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract test for APK publisher trust, package revocation and candidate ownership.

WHAT THIS FILE IS FOR:
The Android package path had three gaps that the native RAPP path did not:

1. A staged candidate artifact could be read or consumed by any task that held
   the PackageInstall capability, and the refusal it produced was reported as a
   missing file rather than as an authorization failure.
2. The registry recorded an APK registration without asking the device's trust
   store or revocation list anything, so the gate existed only inside one
   caller.
3. A package identifier the owner of this device withdrew was never consulted
   on the APK path, at registration or at launch.

The contract pins the fixed behaviour:

1. The candidate store distinguishes a missing handle from a handle that
   belongs to another task, and the syscalls report an ownership violation as
   PermissionDenied.
2. The registry itself refuses an APK whose publisher is untrusted or revoked,
   and whose package identifier is withdrawn.
3. A withdrawn package identifier blocks both the registration and the next
   launch, and the publisher check still runs at launch.
4. The kernel's own package trust cases pass.
"""

import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KERNEL_MANIFEST = ROOT / "kernel" / "Cargo.toml"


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


def rust_fn_signature(src: str, fn_name: str) -> str:
    """Extracts the signature of a Rust function by name."""
    idx = src.find(f"fn {fn_name}(")
    assert idx != -1, f"fn {fn_name} not found"
    open_brace = src.find("{", idx)
    assert open_brace != -1, f"fn {fn_name} has no body"
    return src[idx:open_brace]


def syscall_arm(src: str, opcode: int, next_opcode: int) -> str:
    """Extracts one syscall dispatch arm by its opcode number."""
    start = src.find(f"{opcode} => {{")
    assert start != -1, f"syscall arm {opcode} not found"
    end = src.find(f"{next_opcode} => {{", start)
    assert end != -1, f"syscall arm {next_opcode} not found"
    return src[start:end]


def _cargo_available() -> bool:
    return shutil.which("cargo") is not None


def test_the_candidate_store_names_the_reason_for_a_refusal():
    """A missing handle and a foreign handle are different faults."""
    store_src = read_source("kernel/src/package/store.rs")

    assert "pub enum CandidateError" in store_src, (
        "the candidate store must name the reason it refuses"
    )
    for variant in ("NotFound", "NotOwner", "Refused"):
        assert variant in store_src, f"the refusal {variant} must exist"

    for fn_name, ret in (
        ("read_chunk", "Result<usize, CandidateError>"),
        ("take_candidate", "Result<CandidateArtifact, CandidateError>"),
        ("stage_chunk", "Result<u32, CandidateError>"),
    ):
        signature = rust_fn_signature(store_src, fn_name)
        assert ret in signature, f"{fn_name} must report why it refused: {ret}"
        body = rust_fn_body(store_src, fn_name)
        assert "CandidateError::NotOwner" in body, (
            f"{fn_name} must report a foreign handle as an ownership violation"
        )
        assert "CandidateError::NotFound" in body, (
            f"{fn_name} must report an unknown handle as missing"
        )


def test_there_is_no_ownership_exemption_for_the_kernel_task_id():
    """No caller may write into a candidate it does not own."""
    store_src = read_source("kernel/src/package/store.rs")

    assert "fn is_owned_by(" in store_src, (
        "the ownership predicate must be a single named decision"
    )
    owned = rust_fn_body(store_src, "is_owned_by")
    assert "caller_task_id != 0" in owned, (
        "an unclaimed candidate must belong to nobody, including the kernel's own task id"
    )

    for fn_name in ("read_chunk", "take_candidate", "stage_chunk"):
        body = rust_fn_body(store_src, fn_name)
        assert "caller_task_id != 0" not in body, (
            f"{fn_name} must not carry an ownership exemption for the kernel's task id"
        )
        assert "is_owned_by" in body, (
            f"{fn_name} must answer ownership with the shared predicate"
        )


def test_an_ownership_violation_is_refused_with_permission_denied():
    """A foreign candidate is an authorization failure, not a missing file."""
    syscall_src = read_source("kernel/src/syscall/mod.rs")

    # 171: stage a chunk into a candidate.
    stage_arm = syscall_arm(syscall_src, 171, 172)
    assert "CandidateError::NotOwner" in stage_arm, (
        "the staging syscall must distinguish an ownership violation"
    )
    assert re.search(
        r"CandidateError::NotOwner[\s\S]{0,600}?PermissionDenied", stage_arm
    ), "a foreign candidate must be refused with PermissionDenied"

    # 172: read a chunk from a candidate.
    read_arm = syscall_arm(syscall_src, 172, 173)
    assert "CandidateError::NotOwner" in read_arm, (
        "the read syscall must distinguish an ownership violation"
    )
    assert re.search(
        r"CandidateError::NotOwner[\s\S]{0,600}?PermissionDenied", read_arm
    ), "a foreign candidate must be refused with PermissionDenied"

    # 168: consume the candidate into a registration.
    registration = rust_fn_body(syscall_src, "sys_package_register_apk")
    assert "CandidateError::NotOwner" in registration, (
        "the registration syscall must distinguish an ownership violation"
    )
    assert re.search(
        r"CandidateError::NotOwner[\s\S]{0,600}?PermissionDenied", registration
    ), "a foreign candidate must be refused with PermissionDenied"


def test_the_registry_answers_the_trust_question_itself():
    """The registry is a public entry point and must not take a caller's word."""
    registry_src = read_source("kernel/src/package/registry.rs")
    body = rust_fn_body(registry_src, "register_verified_apk")

    assert "is_key_trusted" in body, (
        "the registry must consult the device's publisher trust store"
    )
    assert "is_key_revoked" in body, (
        "the registry must consult the revocation list"
    )
    assert "is_package_revoked" in body, (
        "the registry must consult the package revocation list"
    )
    assert body.index("is_key_revoked") < body.index("is_key_trusted"), (
        "revocation must be checked before trust: revocation outranks a trust record"
    )

    # The refusals are distinct, so a caller is told which fault occurred.
    for variant in ("UntrustedPublisher", "RevokedPublisher", "RevokedPackage"):
        assert variant in registry_src, f"the refusal {variant} must exist"

    for forbidden in ("EMBEDDED", "is_embedded_key", "embedded_publisher", "option_env!", "env!"):
        assert forbidden not in body, (
            f"the registry must not consult {forbidden}: only an installed root trusts a publisher"
        )


def test_a_withdrawn_package_id_blocks_registration_and_launch():
    """A package the owner withdrew stays withdrawn on the APK path too."""
    syscall_src = read_source("kernel/src/syscall/mod.rs")
    registration = rust_fn_body(syscall_src, "sys_package_register_apk")
    assert "is_package_revoked" in registration, (
        "the registration path must consult the package revocation list"
    )
    assert re.search(
        r"is_package_revoked[\s\S]{0,600}?PermissionDenied", registration
    ), "a withdrawn package must be refused with PermissionDenied"

    launch = rust_fn_body(syscall_src, "launch_registered_package")
    assert "is_package_revoked" in launch, (
        "the launch path must consult the package revocation list"
    )
    assert re.search(
        r"is_package_revoked[\s\S]{0,600}?PermissionDenied", launch
    ), "a withdrawn package must be refused with PermissionDenied"

    registry_src = read_source("kernel/src/package/registry.rs")
    allowed = rust_fn_body(registry_src, "launch_allowed")
    assert "is_package_revoked" in allowed, (
        "the registry's launch decision must include the package revocation list"
    )
    # The publisher check must survive alongside it.
    assert "publisher_may_launch" in allowed, (
        "the registry's launch decision must still include the publisher state"
    )
    assert "publisher_may_launch" in launch, (
        "the launch path must still re-check the publisher state"
    )


def test_the_ownership_refusal_does_not_report_a_missing_handle():
    """An ownership violation must not be disguised as a lookup failure."""
    syscall_src = read_source("kernel/src/syscall/mod.rs")
    for opcode, nxt in ((171, 172), (172, 173)):
        arm = syscall_arm(syscall_src, opcode, nxt)
        not_owner = arm.find("CandidateError::NotOwner")
        assert not_owner != -1, f"syscall {opcode} must name the ownership refusal"
        not_found = arm.find("CandidateError::NotFound")
        assert not_found != -1, f"syscall {opcode} must name the missing-handle refusal"
        segment = arm[not_owner:not_found]
        assert "FileNotFound" not in segment, (
            f"syscall {opcode} must not report an ownership violation as a missing file"
        )
        assert "PermissionDenied" in segment, (
            f"syscall {opcode} must report an ownership violation as PermissionDenied"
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
    print("Running APK Trust and Revocation Contract Tests...")
    test_the_candidate_store_names_the_reason_for_a_refusal()
    print("  [PASS] The candidate store names the reason for a refusal")
    test_there_is_no_ownership_exemption_for_the_kernel_task_id()
    print("  [PASS] No ownership exemption for the kernel's own task id")
    test_an_ownership_violation_is_refused_with_permission_denied()
    print("  [PASS] An ownership violation is refused with PermissionDenied")
    test_the_ownership_refusal_does_not_report_a_missing_handle()
    print("  [PASS] An ownership violation is not reported as a missing handle")
    test_the_registry_answers_the_trust_question_itself()
    print("  [PASS] The registry answers the trust question itself")
    test_a_withdrawn_package_id_blocks_registration_and_launch()
    print("  [PASS] A withdrawn package id blocks registration and launch")
    test_the_kernel_package_trust_tests_pass()
    print("  [PASS] Kernel package trust tests pass")
    print("APK trust and revocation contract ALL PASS")


if __name__ == "__main__":
    main()
