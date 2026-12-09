#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Hardware Bring-Up Documentation Truthfulness Contract

WHY: Hardware bring-up documentation must never overstate QEMU prototypes as
physical silicon readiness, cite nonexistent kernel paths, or pin stale
commits/test counts. Every claim must be grounded in actual files on disk and
tagged with an explicit evidence class.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BRINGUP_DOCS = [
    os.path.join(ROOT, "docs", "hardware", "PHYSICAL_BRINGUP_BLOCKERS.md"),
    os.path.join(ROOT, "docs", "hardware", "SM8250_FIRST_BOOT_PLAN.md"),
]

EVIDENCE_CLASSES = (
    "plan defined",
    "source-only",
    "QEMU-verified",
    "not implemented",
    "deferred",
)

# WHY: Any backticked path referencing these repo-relative roots or file
# extensions must resolve to an actual file or directory on disk so that
# documentation cannot drift from the codebase.
REPO_ROOT_PREFIXES = (
    "kernel/",
    "kernel-aarch64/",
    "tests/",
    "docs/",
    "apps/",
    "userspace/",
    "tools/",
)

FORBIDDEN_UNGROUNDED_LITERALS = (
    "1,260",
    "b12fd208",
    "READY (",
)

FORBIDDEN_TIMER_CLAIMS = (
    r"19\.2\s*MHz\s+calibrated",
    r"ticking\s+at\s+19\.2\s*MHz",
    r"ARM\s+Generic\s+Timer\s*\(19\.2\s*MHz\)",
)


def extract_backticked_repo_paths(markdown_text: str) -> list[str]:
    """Extract backticked repository-relative paths from Markdown text."""
    paths: list[str] = []
    for span in re.findall(r"`([^`\n]+)`", markdown_text):
        for token in span.split():
            cleaned = token.strip(".,;:()[]{}\"'")
            if not cleaned or cleaned.startswith("/") or "://" in cleaned:
                continue
            if any(cleaned.startswith(prefix) for prefix in REPO_ROOT_PREFIXES):
                paths.append(cleaned)
    return paths


def validate_bringup_doc(text: str, doc_name: str, repo_root: str = ROOT) -> list[str]:
    """
    Validate a single bring-up document against truthfulness & path contracts.
    Returns a list of violation strings (empty if valid).
    """
    violations: list[str] = []

    # 1. WHY: Every backticked repo path must exist on disk.
    for rel_path in extract_backticked_repo_paths(text):
        full_path = os.path.join(repo_root, rel_path.rstrip("/"))
        if not os.path.exists(full_path):
            violations.append(f"{doc_name}: nonexistent repo path `{rel_path}`")

    # 2. WHY: Stale test counts, stale commit pins, and ungrounded READY claims
    # mislead contributors about physical hardware readiness.
    for literal in FORBIDDEN_UNGROUNDED_LITERALS:
        if literal in text:
            violations.append(f"{doc_name}: contains forbidden claim `{literal}`")

    # 3. WHY: kernel-aarch64/src/timer.rs defaults to 62_500_000 Hz and reads
    # CNTFRQ_EL0 dynamically; claiming 19.2 MHz is calibrated/ticking is false.
    for pattern in FORBIDDEN_TIMER_CLAIMS:
        if re.search(pattern, text, re.IGNORECASE):
            violations.append(
                f"{doc_name}: claims 19.2 MHz timer as implemented/calibrated ({pattern})"
            )

    # 4. WHY: An explicit legend must state that nothing is hardware-verified.
    if "not hardware-verified" not in text.lower():
        violations.append(
            f"{doc_name}: missing explicit 'not hardware-verified' legend"
        )

    # 5. WHY: All five evidence-class terms must be defined in the legend.
    for cls in EVIDENCE_CLASSES:
        if cls not in text:
            violations.append(
                f"{doc_name}: missing evidence-class vocabulary `{cls}`"
            )

    return violations


class BringupChecklistContractTests(unittest.TestCase):
    def test_bringup_docs_exist_and_pass_truthfulness_contract(self) -> None:
        for path in BRINGUP_DOCS:
            self.assertTrue(os.path.isfile(path), f"Missing bring-up doc: {path}")
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            violations = validate_bringup_doc(content, os.path.basename(path))
            self.assertEqual(
                violations,
                [],
                f"Truthfulness violations in {path}:\n" + "\n".join(violations),
            )

    def test_validator_rejects_nonexistent_path_and_ready_claim(self) -> None:
        """
        Can-fail test: proves validate_bringup_doc() rejects a nonexistent
        repo path, ungrounded 'READY (' claims, stale commit/count, and
        missing evidence legend.
        """
        bad_doc = (
            "# Bad Bringup Doc\n"
            "Driver at `kernel/src/arch/aarch64/gicv3.rs` is **READY (Code Implemented)**.\n"
            "Verified across 1,260 contract test suites at commit `b12fd208`.\n"
            "ARM Generic Timer (19.2 MHz) ticking at 19.2 MHz calibrated.\n"
        )
        violations = validate_bringup_doc(bad_doc, "bad_doc.md")
        joined = "\n".join(violations)
        self.assertIn("nonexistent repo path", joined)
        self.assertIn("READY (", joined)
        self.assertIn("1,260", joined)
        self.assertIn("b12fd208", joined)
        self.assertIn("19.2 MHz", joined)
        self.assertIn("not hardware-verified", joined)


if __name__ == "__main__":
    unittest.main()
