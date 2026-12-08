#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Capability matrix contract.

Enforces:
1. The matrix covers every native application under `apps/`, and covers no
   application that does not exist.
2. Every evidence citation in the matrix points at a real file and line, and
   that line really contains the SDK entry point the row names.
3. The declared side of the matrix matches the applications' own manifests.
4. Every capability name the matrix uses is a capability the kernel knows.
5. The matrix's own gaps section agrees with the per-application sections.

WHY THIS IS A CONTRACT AND NOT A DOC: a capability matrix is a claim about
what the device enforces. A matrix that drifts from the source is worse than
no matrix, because it is read as if it were true. So the matrix is checked
against the source, and the check fails loudly when the two disagree.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "CAPABILITY_MATRIX.md"
CAPABILITY_SOURCE = ROOT / "kernel" / "src" / "capability" / "mod.rs"
APPS_DIR = ROOT / "apps"

APP_HEADING_RE = re.compile(r"^## `([a-z_0-9]+)`$", re.M)
EVIDENCE_RE = re.compile(r"^\| `([a-z_0-9]+)` \| (.+?) \| `([^`]+):(\d+)` \|$", re.M)
CAPABILITY_RE = re.compile(r"`([a-z]+\.[a-z_.]+)`")
MANIFEST_RE = re.compile(r"\*\*Declared\*\* \(`apps/([a-z_0-9]+)/manifest\.json`\): (.+)")


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def matrix_text() -> str:
    assert MATRIX.exists(), (
        "docs/CAPABILITY_MATRIX.md must exist: the matrix is the record of what "
        "each application is allowed to do"
    )
    return MATRIX.read_text(encoding="utf-8")


def app_dirs() -> list:
    return sorted(
        d.name for d in APPS_DIR.iterdir()
        if d.is_dir() and not d.name.startswith(".")
    )


def test_the_matrix_covers_every_application_and_no_other():
    """The matrix must describe the applications that exist."""
    text = matrix_text()
    documented = sorted(APP_HEADING_RE.findall(text))
    present = app_dirs()

    assert documented == present, (
        "the matrix must document exactly the applications under apps/:\n"
        f"  documented: {documented}\n"
        f"  present:    {present}"
    )
    assert len(documented) == 17, (
        f"the matrix must cover all 17 applications, it covers {len(documented)}"
    )


def test_every_citation_points_at_a_real_call_site():
    """A citation that does not name its call site is not evidence."""
    text = matrix_text()
    citations = EVIDENCE_RE.findall(text)
    assert citations, "the matrix must cite the call sites it claims"

    for fn, caps, rel_path, line_no in citations:
        path = ROOT / rel_path
        assert path.exists(), f"the matrix cites {rel_path}, which does not exist"
        lines = path.read_text(encoding="utf-8").split("\n")
        index = int(line_no)
        assert 1 <= index <= len(lines), (
            f"{rel_path}:{line_no} is outside the file"
        )
        body = lines[index - 1]
        assert fn in body, (
            f"the matrix cites {rel_path}:{line_no} for `{fn}`, but that line "
            f"does not mention it: {body.strip()[:120]}"
        )
        for cap in CAPABILITY_RE.findall(caps):
            assert "." in cap, (
                f"the matrix names capability `{cap}` for {fn}, which is not a "
                "kernel wire name"
            )


def test_the_declared_side_matches_the_applications_own_manifests():
    """The matrix's declared column must be the manifest's own list."""
    text = matrix_text()
    for app, declared in MANIFEST_RE.findall(text):
        manifest = json.loads(
            (APPS_DIR / app / "manifest.json").read_text(encoding="utf-8")
        )
        expected = manifest.get("permissions", []) or []
        named = re.findall(r"`([A-Z_]+)`", declared)
        assert named == expected, (
            f"the matrix declares {named} for {app}, but its manifest declares "
            f"{expected}"
        )


def test_every_capability_the_matrix_names_is_one_the_kernel_knows():
    """A capability name the kernel cannot decode is a claim about nothing."""
    kernel = read_source("kernel/src/capability/mod.rs")
    known = set(re.findall(r'"([a-z]+\.[a-z_.]+)"\s*=>\s*Some\(CapabilityType::', kernel))
    assert known, "the kernel's capability table must be readable"

    text = matrix_text()
    used = set()
    # The capability column of every evidence row.
    for _fn, caps, _path, _line in EVIDENCE_RE.findall(text):
        used |= set(CAPABILITY_RE.findall(caps))
    # The "exercised but not declared" line of every application.
    for body in re.findall(r"^\*\*Exercised but not declared\*\*: (.+)$", text, re.M):
        used |= set(CAPABILITY_RE.findall(body))
    # The ambient-authority summary.
    summary = text.split("### Used but not declared (ambient authority)", 1)[1]
    used |= set(CAPABILITY_RE.findall(summary.split("###", 1)[0]))

    unknown = sorted(
        name for name in used
        if name not in known and not name.endswith((".json", ".md", ".rs", ".py"))
    )
    assert not unknown, (
        f"the matrix names capabilities the kernel does not know: {unknown}"
    )


def test_applications_without_a_manifest_are_named_as_such():
    """An application with no manifest declares nothing, and the matrix says so."""
    text = matrix_text()
    without = [app for app in app_dirs() if not (APPS_DIR / app / "manifest.json").exists()]

    section = text.split("### Applications with no manifest", 1)
    assert len(section) == 2, "the matrix must have a no-manifest section"
    named = set(re.findall(r"^- `([a-z_0-9]+)`$", section[1], re.M))
    assert named == set(without), (
        f"the matrix names {sorted(named)} as having no manifest; the "
        f"applications without one are {sorted(without)}"
    )

    for app in without:
        heading = text.split("## `%s`" % app, 1)
        assert len(heading) == 2, f"the matrix must have a section for {app}"
        body = heading[1].split("## `", 1)[0]
        assert "no `manifest.json`" in body, (
            f"the matrix's {app} section must say that it has no manifest"
        )


def test_the_gap_sections_agree_with_the_per_application_sections():
    """The summary of the gaps must be the gaps the per-app sections report."""
    text = matrix_text()
    gap_section = text.split("### Used but not declared (ambient authority)", 1)
    assert len(gap_section) == 2, "the matrix must summarise the ambient-authority gaps"
    summary = gap_section[1].split("###", 1)[0]
    listed = set(re.findall(r"\*\*`([a-z_0-9]+)`\*\*", summary))

    reported = set()
    for app, body in re.findall(r"^## `([a-z_0-9]+)`$(.*?)(?=^## `|\Z)", text, re.M | re.S):
        line = re.search(r"\*\*Exercised but not declared\*\*: (.+)", body)
        if line and line.group(1).strip() != "none":
            reported.add(app)

    assert listed == reported, (
        "the gap summary names %s but the per-application sections report %s"
        % (sorted(listed), sorted(reported))
    )


def test_the_structural_findings_are_still_true():
    """The findings about the enforcement path must not rot.

    WHY THIS MATTERS: each finding below is a claim about the kernel that a
    reader would act on. If the kernel changes and the matrix keeps the old
    sentence, the matrix becomes the thing that is wrong.
    """
    text = matrix_text()
    syscalls = read_source("kernel/src/syscall/mod.rs")
    sdk = read_source("sdk/rust/interos-std/src/lib.rs")
    vfs = read_source("kernel/src/fs/vfs.rs")
    host = read_source("tools/interos.py")

    # 1. The kernel authorises by type and ignores the slot argument.
    assert "RESERVED_CAP_SLOT: u64 = 0;" in sdk, (
        "the SDK must still pass the reserved slot, or the matrix's claim about "
        "type-based authorisation needs revisiting"
    )
    assert "_cap_slot" in vfs, (
        "the filesystem check must still ignore the slot argument"
    )
    assert "has_capability(CapabilityType::FileSystemRead" in vfs, (
        "the filesystem check must still ask for the capability by type"
    )

    # 2. The SDK's cap helpers are not called by the syscall wrappers.
    assert "pub mod cap {" in sdk, "the SDK must still expose the cap helpers"
    for helper in ("fs_read_slot", "event_poll_slot", "rtc_slot"):
        assert helper in sdk, f"the SDK must still expose cap::{helper}"

    # 3. `service_heartbeat` still performs no capability check.
    start = syscalls.find("fn sys_service_heartbeat")
    assert start != -1, "sys_service_heartbeat must still exist"
    body = syscalls[start:syscalls.find("\n    }", start)]
    assert "CapabilityType::" not in body, (
        "sys_service_heartbeat now checks a capability: the matrix's finding "
        "that liveness is ungated is stale and must be rewritten"
    )

    # 4. The ladder and the kernel still disagree about the scoped domains.
    assert '"CAP_SYSTEM_CONTROL_CAMERA": 22' in host, (
        "the ladder must still name the camera scope"
    )
    assert '"CAP_SYSTEM_CONTROL_AUDIO": 21' in host, (
        "the ladder must still name the audio scope"
    )
    assert "CapabilityType::SystemControl" in syscalls, (
        "the kernel must still enforce the scoped system-control domains"
    )

    # 5. The kernel-only capabilities are still outside the ladder.
    ladder = host.split("RAPP_CAPABILITY_IDS = {", 1)[1].split("}", 1)[0]
    for name in ("CAP_AGENT_TASK", "CAP_INFERENCE_SERVICE", "CAP_SEARCH_SERVICE",
                 "CAP_CRYPTO_ENTROPY_READ", "CAP_TLS_TRUST_READ", "CAP_SURFACE_CREATE"):
        assert name not in ladder, (
            f"{name} has entered the manifest ladder: the matrix's claim that "
            "it cannot be declared must be rewritten"
        )

    # The matrix must actually carry the findings.
    assert "## Structural findings" in text, "the matrix must carry its findings"


def main():
    print("Running Capability Matrix Contract Tests...")
    tests = [
        test_the_matrix_covers_every_application_and_no_other,
        test_every_citation_points_at_a_real_call_site,
        test_the_declared_side_matches_the_applications_own_manifests,
        test_every_capability_the_matrix_names_is_one_the_kernel_knows,
        test_applications_without_a_manifest_are_named_as_such,
        test_the_gap_sections_agree_with_the_per_application_sections,
        test_the_structural_findings_are_still_true,
    ]
    for test in tests:
        test()
        print(f"  [PASS] {test.__name__}")
    print("Capability matrix contract ALL PASS")


if __name__ == "__main__":
    main()
