#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the production OTA daemon to the kernel-owned admission policy.

WHAT THIS FILE IS FOR: the update service had two implementations. One lived
in `userspace/update-agent` and asked the device whether the device's own
signature policy admitted a staged package before it reported an update as
available. The other lived in `userspace/system-service`, was the code the
`updated` daemon actually ran in a device, and had no admission step at all:
it staged whatever bytes it found, and the kernel refused the package later,
at a point where the user had already been told an update was on the way.

A second implementation of a security decision is not a harmless duplication.
The one in the image was the one that ran.

WHAT IS CHECKED, and what each check is for:

  1. The daemon in the image runs the crate that asks the device.
  2. The staged-package logic exists in exactly one place in userspace.
  3. The crate asks the device before it reports availability, and a refusal
     is a refusal rather than an error the caller retries.
  4. The update service holds no filesystem-write or raw-block authority, and
     the OTA management authority is what lets it publish the `ota.` status
     namespace.
  5. The kernel's admission decision is made once and shared by the staging
     path and the query.
  6. Each architecture states its own OTA boundary: the architectures that do
     not implement the OTA management syscalls say so instead of pretending
     the query is everywhere, and an architecture that does implement them is
     pinned to the same admission-once rules the x86 kernel is.
  7. The forward-only rules of increment O2 are wired: the x86 kernel's own
     commits are sealed under a device key and unkeyed records are refused or
     clamped fail-closed; the AArch64 trust registry is journal-persisted with
     restore-time re-validation; and the host tool's packaging requires an
     explicit publisher anchor.

WHY THIS IS A SOURCE CONTRACT AND NOT A RUNTIME ONE: the update service's own
cases exercise the behaviour against a mock platform, and the kernel's own
cases exercise the admission decision against real package bytes. What neither
can see is whether the daemon that is *built into the image* is the code those
cases exercised. That is a wiring fact, and a wiring fact is read from the
source that does the wiring.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SYSTEM_SERVICE = ROOT / "userspace" / "system-service" / "src" / "lib.rs"
SYSTEM_SERVICE_MANIFEST = ROOT / "userspace" / "system-service" / "Cargo.toml"
UPDATED_BIN = ROOT / "userspace" / "system-service" / "src" / "bin" / "updated.rs"
UPDATE_AGENT = ROOT / "userspace" / "update-agent" / "src" / "lib.rs"
UPDATE_AGENT_MANIFEST = ROOT / "userspace" / "update-agent" / "Cargo.toml"
KERNEL_SYSCALL = ROOT / "kernel" / "src" / "syscall" / "mod.rs"
KERNEL_OTA = ROOT / "kernel" / "src" / "ota.rs"
KERNEL_SERVICES = ROOT / "kernel" / "src" / "services.rs"
SDK = ROOT / "sdk" / "rust" / "interos-std" / "src" / "lib.rs"

USERSERVICE_SRC_DIRS = [
    ROOT / "userspace",
    ROOT / "apps",
]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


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


def must(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)


def userspace_sources() -> list[Path]:
    out: list[Path] = []
    for base in USERSERVICE_SRC_DIRS:
        for path in base.rglob("*.rs"):
            if "target" in path.parts:
                continue
            out.append(path)
    return out


def test_the_daemon_in_the_image_runs_the_crate_that_asks_the_device():
    """The `updated` binary must reach the update-agent crate's service."""
    service = read(SYSTEM_SERVICE)
    body = rust_fn_body(service, "run_update_agent")
    must(
        "update_agent::run_service()" in body,
        "the update daemon must run the update-agent crate's service; the "
        "daemon in the image is the one that runs on a device",
    )
    must(
        len(body) < 400,
        "the update daemon must not carry its own OTA implementation again: "
        "two implementations of a security decision are two decisions",
    )

    bin_src = read(UPDATED_BIN)
    must(
        "interos_system_service::run_update_agent()" in bin_src,
        "the `updated` binary must enter through the system service's "
        "registered entrypoint",
    )

    manifest = read(SYSTEM_SERVICE_MANIFEST)
    must(
        "update-agent = { path = \"../update-agent\" }" in manifest,
        "the system service must depend on the update-agent crate, or the "
        "delegation names a crate the daemon does not carry",
    )


def test_the_crate_is_built_and_tested_with_everything_else():
    """A crate outside the workspace is a crate nobody's gate runs."""
    root_manifest = read(ROOT / "Cargo.toml")
    must(
        '"userspace/update-agent"' in root_manifest,
        "the update-agent crate must be a root workspace member, so its cases "
        "run in the same gate as the daemon that uses it",
    )
    crate_manifest = read(UPDATE_AGENT_MANIFEST)
    must(
        "[workspace]" not in crate_manifest,
        "the update-agent crate must not be its own workspace any more: a "
        "separate workspace is how the image and the crate's cases became two "
        "implementations",
    )


def test_the_staged_package_logic_exists_in_exactly_one_place():
    """Two implementations of the OTA path are two answers."""
    owners = []
    for path in userspace_sources():
        text = read(path)
        if "ota_stage_package" not in text:
            continue
        # The SDK binding is the syscall wrapper, not an implementation.
        if path.suffix == ".rs" and path.name == "lib.rs" and "sdk" in path.parts:
            continue
        owners.append(path.relative_to(ROOT).as_posix())
    must(
        owners == ["userspace/update-agent/src/lib.rs"],
        "the staged-package path must exist in exactly one userspace "
        f"implementation, found {owners}",
    )


def test_the_device_is_asked_before_an_update_is_reported_as_available():
    """The availability report must be the device's answer."""
    agent = read(UPDATE_AGENT)
    check = rust_fn_body(agent, "check_for_update")
    must(
        "package_admitted_by_device" in check,
        "the update service must ask the device whether it would admit the "
        "package before it reports an update as available",
    )
    must(
        check.index("package_admitted_by_device") < check.index("UpdateState::Available"),
        "the device must be asked before the package is reported as available",
    )
    must(
        "UpdateError::DevicePolicyRefused" in check,
        "a package the device refuses must be reported as refused",
    )
    must(
        "self.available_version = 0;" in check,
        "a refused package must not leave an available version published",
    )
    # The kernel owns the answer, so the SDK must expose the question.
    must(
        "OtaPackageAdmitted = 189" in read(SDK),
        "the SDK must bind the admission query's syscall number",
    )
    must(
        "pub fn ota_package_admitted" in read(SDK),
        "the SDK must expose the admission query to the update service",
    )


def test_the_update_service_publishes_its_status_without_filesystem_write():
    """The status namespace is part of the OTA authority; the filesystem is not."""
    services = read(KERNEL_SERVICES)
    policy = services.split("pub fn capability_policy(", 1)[1]
    update_arm = policy.split("ServiceId::Update =>", 1)[1].split("ServiceId::Input =>", 1)[0]
    must(
        "CapabilityType::OtaManagement" in update_arm,
        "the update service must hold the OTA management authority",
    )
    must(
        "StorageRawBlock" not in update_arm and "FileSystemWrite" not in update_arm,
        "the update service must not hold raw-block or filesystem-write "
        "authority: the kernel mediates every slot write behind the OTA "
        "authority",
    )

    syscall_src = read(KERNEL_SYSCALL)
    body = rust_fn_body(syscall_src, "sys_settings_set")
    must(
        "settings_namespace_owned_by_ota" in body,
        "the settings write path must recognize the namespace the OTA "
        "authority owns",
    )
    must(
        "CapabilityType::OtaManagement" in body,
        "the OTA authority must be what lets the update service publish its "
        "status",
    )
    namespace = rust_fn_body(syscall_src, "settings_namespace_owned_by_ota")
    must(
        'key.starts_with("ota.")' in namespace,
        "the owned namespace must be the OTA status namespace and nothing else",
    )


def test_the_daemon_publishes_and_consumes_under_the_ota_authority():
    """The daemon must be able to report, and must not re-run a command.

    WHY BOTH HALVES ARE PINNED: the kernel's namespace rule is only half of the
    fix. A daemon that still demanded filesystem-write authority before it
    would publish would never publish, because the update service holds none.
    And a command the daemon never clears would be re-run on every tick, so an
    `apply` would write the media over and over.
    """
    agent = read(UPDATE_AGENT)

    publish = rust_fn_body(agent, "publish_settings")
    must(
        "require_status_write" in publish,
        "publishing the status must be gated on the status authority, not on "
        "filesystem-write authority the update service does not hold",
    )
    must(
        'require(self.caps.fs_write, "fs_write")' not in publish,
        "publishing must not demand filesystem-write authority",
    )

    may_write = rust_fn_body(agent, "may_write_status")
    must(
        "self.ota_management.is_some()" in may_write,
        "the OTA management authority must be enough to publish the status",
    )

    poll = rust_fn_body(agent, "poll_settings_command")
    must(
        "may_write_status()" in poll,
        "the command must be cleared under the same authority that publishes "
        "the status, or it would be re-run on every tick",
    )


def test_the_kernel_makes_the_admission_decision_once():
    """The query and the staging path must not be able to disagree."""
    ota = read(KERNEL_OTA)
    must(
        "fn admit_package(" in ota,
        "the kernel must make the admission decision in one place",
    )
    for fn_name in ("stage_verified_package_on_device", "package_admitted_on_device"):
        idx = ota.find(f"fn {fn_name}")
        assert idx != -1, f"fn {fn_name} not found"
        body = ota[idx:ota.find("\n}\n", idx)]
        must(
            "admit_package(" in body,
            f"{fn_name} must use the shared admission decision",
        )
    query_idx = ota.find("fn package_admitted_on_device")
    query = ota[query_idx:ota.find("\n}\n", query_idx)]
    must(
        "write_slot" not in query,
        "the admission query must not write to the media: a question must not "
        "change what is on the media",
    )


def test_the_architectures_state_their_ota_boundary():
    """Each architecture says what its OTA surface is, and no more.

    WHY THIS IS CHECKED: the SDK binds the admission query for every
    architecture, because the SDK is architecture-neutral. The kernels are not,
    and their boundaries have moved: the AArch64 kernel now implements the
    ring-3 OTA path (parity increment #1b) over the architecture-neutral
    `interos-ota` crate — the admission query, the state read, the publisher
    query, staging, trial confirmation and rollback — gated on
    `CapabilityType::OtaUpdateManagement`, which no application holds. The
    RISC-V64 kernel still carries no OTA management syscalls at all. A contract
    that said nothing would let the SDK's binding read as a promise on every
    architecture; this says each truth out loud and pins it, and the
    architecture that gained the path is held to the same admission-once rules
    the x86 kernel is held to.
    """
    # The RISC-V64 kernel carries no OTA management syscalls, and must not
    # claim to.
    kernel_dir = ROOT / "kernel-riscv64" / "src"
    must(kernel_dir.exists(), "kernel-riscv64 must exist")
    syscall_src = (kernel_dir / "syscall.rs").read_text(encoding="utf-8")
    must(
        "OtaStagePackage" not in syscall_src and "OtaPackageAdmitted" not in syscall_src,
        "kernel-riscv64 does not implement the OTA management syscalls, so it "
        "must not claim to; if this fires, the architecture gained an OTA path "
        "and this contract must be updated to describe it",
    )
    must(
        "189 =>" not in syscall_src,
        "kernel-riscv64 must not dispatch the admission query's syscall number "
        "unless it implements the OTA admission decision",
    )

    # The AArch64 kernel implements the ring-3 OTA path, and it must: the
    # syscall numbers are the SDK's, the admission arm dispatches, the ring-3
    # backend exists, and the admission decision is made once and shared by the
    # staging path and the query — the same rules as x86.
    kernel_dir = ROOT / "kernel-aarch64" / "src"
    must(kernel_dir.exists(), "kernel-aarch64 must exist")
    syscall_src = (kernel_dir / "syscall.rs").read_text(encoding="utf-8")
    must(
        "SYS_OTA_STAGE_PACKAGE: u64 = 178" in syscall_src
        and "SYS_OTA_PACKAGE_ADMITTED: u64 = 189" in syscall_src,
        "the AArch64 kernel must bind the OTA management syscall numbers the "
        "SDK uses (OtaStagePackage = 178, OtaPackageAdmitted = 189)",
    )
    must(
        "SYS_OTA_PACKAGE_ADMITTED =>" in syscall_src,
        "the AArch64 kernel must dispatch the admission query",
    )
    ota = (kernel_dir / "ota.rs").read_text(encoding="utf-8")
    must(
        "pub fn ring3_package_admitted" in ota,
        "the AArch64 kernel must own the ring-3 admission query",
    )
    must(
        "fn admit_package(" in ota,
        "the AArch64 kernel must make the admission decision in one place",
    )
    for fn_name in ("stage_verified_package_on_device", "package_admitted_on_device"):
        idx = ota.find(f"fn {fn_name}")
        assert idx != -1, f"fn {fn_name} not found"
        body = ota[idx:ota.find("\n}\n", idx)]
        must(
            "admit_package(" in body,
            f"AArch64 {fn_name} must use the shared admission decision",
        )
    query_idx = ota.find("fn package_admitted_on_device")
    query = ota[query_idx:ota.find("\n}\n", query_idx)]
    must(
        "write_slot" not in query,
        "the AArch64 admission query must not write to the media: a question "
        "must not change what is on the media",
    )
    must(
        "CapabilityType::OtaUpdateManagement" in syscall_src,
        "the AArch64 OTA syscalls must be gated on the OTA management "
        "capability: zero ambient authority",
    )

    # The x86_64 kernel owns the full path, and it must.
    ota = read(KERNEL_OTA)
    must(
        "pub fn ring3_package_admitted" in ota,
        "the x86_64 kernel must own the ring-3 admission query",
    )
    syscall_src = read(KERNEL_SYSCALL)
    must(
        "189 =>" in syscall_src,
        "the x86_64 kernel must dispatch the admission query",
    )


def test_the_forward_only_commit_rules_are_pinned():
    """The device's own OTA commits are authenticated, and unkeyed records are
    never trusted as authenticated (increment O2).

    WHY THIS IS A SOURCE CONTRACT: the seal, the clamp and the registry
    persistence are wiring facts — which code path holds the key, which path
    refuses an unkeyed record, and where the AArch64 registry is committed.
    The QEMU journeys observe them on real media; this pins that the wiring is
    still there, so a refactor cannot quietly drop the rule.
    """
    # x86: the commit-auth key is published at the journal key's publication
    # point, under its own domain separator.
    persistent = read(ROOT / "kernel" / "src" / "storage" / "persistent.rs")
    must(
        "pub fn set_journal_auth_key" in persistent
        and "interos.ota.meta.v1" in persistent,
        "the x86 kernel must publish the OTA commit-auth key at the journal "
        "key's publication point, under its own domain",
    )
    must(
        "pub fn ota_commit_auth_key" in persistent,
        "the x86 kernel must expose the OTA commit-auth key to the OTA paths",
    )

    # x86: the decision paths source the key and refuse unauthenticated state.
    ota = read(KERNEL_OTA)
    must(
        "fn device_commit_auth_key(" in ota,
        "the x86 OTA paths must source the commit-auth key from the "
        "keystore's publication, not from a constant",
    )
    must(
        "UnauthenticatedState" in ota and "CommitAuthUnavailable" in ota,
        "the x86 OTA decision paths must refuse unauthenticated state and "
        "keyless commits",
    )
    must(
        "with_commit_auth_key" in ota,
        "the x86 OTA commits must be sealed under the device key",
    )

    # x86: the boot stage reports provenance and refuses confirmation on
    # unauthenticated state.
    boot = read(ROOT / "kernel" / "src" / "boot" / "mod.rs")
    must(
        "record_authenticated" in boot,
        "the x86 boot stage must report whether the committed record is the "
        "device's own authenticated commit",
    )
    must(
        "UnauthenticatedState" in boot,
        "the x86 boot stage must refuse confirmation on unauthenticated state",
    )

    # AArch64: the trust registry is journal-persisted with restore-time
    # re-validation — not RAM-only.
    a64_ota = read(ROOT / "kernel-aarch64" / "src" / "ota.rs")
    must(
        "restore_from_journal" in a64_ota and "provision_update_key_durable" in a64_ota,
        "the AArch64 trust registry must be journal-persisted with "
        "restore-time re-validation",
    )
    must(
        "OTA_TRUST_JOURNAL_KIND" in a64_ota,
        "the AArch64 trust registry must have a journal kind of its own",
    )

    # The host tool: packaging requires an explicit publisher anchor, and the
    # developer/test-signed path is an explicit opt-in.
    tool = read(ROOT / "crates" / "ota-qemu-tool" / "src" / "main.rs")
    must(
        "package needs a publisher anchor" in tool,
        "ota-qemu-tool package must refuse without an explicit publisher "
        "anchor",
    )
    must(
        "--developer-anchor" in tool,
        "the developer/test-signed packaging path must be an explicit opt-in",
    )


def main():
    print("Running OTA update-service admission contract tests...")

    test_the_daemon_in_the_image_runs_the_crate_that_asks_the_device()
    print("  [PASS] The daemon in the image runs the crate that asks the device")

    test_the_crate_is_built_and_tested_with_everything_else()
    print("  [PASS] The crate is built and tested with everything else")

    test_the_staged_package_logic_exists_in_exactly_one_place()
    print("  [PASS] The staged-package logic exists in exactly one place")

    test_the_device_is_asked_before_an_update_is_reported_as_available()
    print("  [PASS] The device is asked before an update is reported as available")

    test_the_update_service_publishes_its_status_without_filesystem_write()
    print("  [PASS] The update service publishes its status without filesystem write")

    test_the_daemon_publishes_and_consumes_under_the_ota_authority()
    print("  [PASS] The daemon publishes and consumes under the OTA authority")

    test_the_kernel_makes_the_admission_decision_once()
    print("  [PASS] The kernel makes the admission decision once")

    test_the_architectures_state_their_ota_boundary()
    print("  [PASS] The architectures state their OTA boundary")

    test_the_forward_only_commit_rules_are_pinned()
    print("  [PASS] The forward-only commit rules are pinned")

    print("OTA update-service admission contract: PASS")


if __name__ == "__main__":
    main()
