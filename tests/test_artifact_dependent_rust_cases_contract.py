# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""WHY THIS FILE IS FOR: it proves the CI's exclusion of the model-measuring
cases is exactly the exclusion it claims to be.

THE PROBLEM: the published model artifacts are 2 GB of weights that
`.gitignore` keeps out of the repository, so a fresh CI checkout holds none
of them. The Rust cases that measure a real model file against a real model
file refuse to run without one -- on purpose, because a case that opened
nothing must not be reported as a green one. Run unmodified,
`cargo test --workspace` is therefore red on every fresh checkout for a reason
that has nothing to do with the code under test, and the tempting repair --
a case that passes when it opened nothing -- is the green lie this
repository's truth contract exists to prevent.

THE REPAIR: the cases are left out BY NAME, and the names are printed in the
CI log. That is only honest if the list is exactly right. A list that is too
short leaves a case out that did not need it -- a measurement that could have
happened, silently not happening. A list that is too long excludes a case
that would have run -- a measurement reported as not run when it did happen.

So this file MEASURES the list: it runs the service's own test binary from a
directory that holds no artifacts and compares the cases that fail there
against the declared list. The two sets have to be equal. A case added to the
Rust tree without being added to the list fails that comparison, and a case
removed from the Rust tree but left in the list fails it too.

WHAT IT DOES NOT DO: it does not weaken the cases. The Rust tree is not
edited here. A case in the list still opens the real file on a host that
holds the depot, and still fails if the file says anything other than what it
asserts.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import artifact_cases  # noqa: E402 - the table lives beside this file

SERVICE = ROOT / "userspace" / "system-service" / "src"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

# The directories `real_model_paths` searches, relative to the working
# directory the test binary runs in. A scratch directory that has none of
# them is what a fresh checkout looks like to the binary.
SEARCHED = (
    "models",
    "target/verify/models",
    "../../models",
    "../../target/verify/models",
)


def _failed_case_names(output: str) -> list[str]:
    """The cases libtest reported as failed, named.

    WHY the output is parsed instead of the summary: the summary says how many
    cases failed and nothing about which ones, and a failure nobody can name
    is a failure nobody can act on.
    """
    names = set()
    for line in output.splitlines():
        text = line.strip()
        if text.endswith("... FAILED"):
            names.add(text[: -len("... FAILED")].removeprefix("test ").strip())
        elif text.endswith("--- FAILED"):
            names.add(text[: -len("--- FAILED")].strip())

    blocks = output.split("failures:")
    if len(blocks) > 1:
        for line in blocks[-1].splitlines():
            if not line.strip():
                continue
            if not line.startswith("    ") or line.startswith("     "):
                break
            names.add(line.strip())
    return sorted(name for name in names if name)


def _source_file_for(case: str) -> Path:
    """The Rust file that holds the case named by a libtest path."""
    module = case.rpartition("::")[0]
    if module.endswith("::tests"):
        module = module[: -len("::tests")]
    elif module == "tests":
        module = ""
    return SERVICE / ("lib.rs" if module == "" else f"{module.rsplit('::', 1)[-1]}.rs")


def _test_binary() -> str:
    """The path of the service's host test binary, built by cargo.

    WHY cargo is asked rather than a path being guessed: the binary's name
    carries a hash that changes whenever the crate's inputs change, so a
    guessed path is a path that is wrong the next time somebody edits the
    crate. Cargo reports the path it built.

    WHY the report is read out of cargo's own "Executable" line and not out
    of the JSON stream: cargo emits a `compiler-artifact` message only for a
    unit it actually compiled, so on a warm build the JSON stream says
    nothing about the binary that is already there.
    """
    proc = subprocess.run(
        ["cargo", "test", "-p", "interos-system-service", "--lib", "--no-run"],
        cwd=ROOT, capture_output=True, text=True, timeout=2400,
    )
    if proc.returncode != 0:
        raise AssertionError(
            "the service's host test binary did not build, so the artifact-dependent "
            f"cases cannot be measured:\n{proc.stderr[-4000:]}"
        )
    for line in proc.stderr.splitlines():
        text = line.strip()
        if not text.startswith("Executable "):
            continue
        match = re.search(r"\(([^)]+)\)", text)
        if not match:
            continue
        path = Path(match.group(1).strip())
        if not path.is_absolute():
            path = ROOT / path
        if path.is_file():
            return str(path)
    raise AssertionError(
        "cargo did not report the service's test binary:\n" + proc.stderr[-2000:]
    )


def _cases_that_fail_without_the_artifacts() -> list[str]:
    """The cases that fail when the published artifacts are unreachable.

    WHY the binary is RUN FROM ELSEWHERE rather than being told the
    artifacts are absent: the loader searches for its artifacts relative to
    the working directory, so a scratch directory that holds none of them is
    exactly what a fresh checkout looks like to the binary. Nothing in the
    repository is modified, and no case is told to behave differently.
    """
    binary = _test_binary()
    scratch = Path(tempfile.mkdtemp(prefix="interos-no-artifacts-"))
    try:
        for relative in SEARCHED:
            candidate = (scratch / relative).resolve()
            if candidate.exists():
                raise AssertionError(
                    f"the scratch directory {scratch} can still see {candidate}, so a "
                    "run from it would not be a run without the artifacts"
                )
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("INTEROS_REAL_")
        }
        proc = subprocess.run(
            [binary, "--test-threads=4"],
            cwd=scratch, capture_output=True, text=True, encoding="utf-8",
            errors="replace", env=env, timeout=2400,
        )
        if proc.returncode == 0:
            raise AssertionError(
                "the service's host test binary passed with no artifacts reachable, so "
                "the cases that need the artifacts are not refusing to run -- the "
                "exclusion the CI makes would then be hiding nothing, and the list in "
                "`tests/artifact_cases.py` has nothing to measure"
            )
        return _failed_case_names(proc.stdout + proc.stderr)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _require_the_same_cases(observed, declared) -> None:
    """The comparison the whole file turns on, in one place.

    WHY it is a function and not an inline assertion: the mutation case
    below has to call the SAME comparison with a broken set and see it
    refuse. An assertion written out twice is two assertions, and only one
    of them would be under test.
    """
    observed_set = set(observed)
    declared_set = set(declared)
    if observed_set != declared_set:
        raise AssertionError(
            "the cases that fail without the published artifacts and the cases the "
            "CI excludes are not the same set; the extra ones are "
            f"{sorted(observed_set ^ declared_set)}"
        )


class TestArtifactDependentRustCases(unittest.TestCase):
    def test_every_declared_case_exists_in_the_service_source(self):
        """A name that no longer exists cannot be excluded, and cannot fail either.

        WHY this matters separately from the measurement below: the
        measurement compares sets, and a name that is wrong on BOTH sides
        would still compare equal. So the names are checked against the
        source as well.
        """
        for case in artifact_cases.ARTIFACT_DEPENDENT_RUST_CASES:
            path = _source_file_for(case)
            self.assertTrue(
                path.is_file(), f"{case} names a module the service has not got: {path}"
            )
            source = path.read_text(encoding="utf-8")
            name = case.rpartition("::")[2]
            self.assertIn(
                f"fn {name}(", source,
                f"{case} is in the artifact-dependent list but no such case is in "
                f"{path.name}",
            )

    def test_the_declared_list_is_exactly_what_fails_without_the_artifacts(self):
        """The list is the measurement, not a guess.

        WHY equality and not a superset: a list that is too short leaves a
        case out of the CI sweep that could have run here, and a list that
        is too long excludes a case that would have run. Either way the CI
        log says something about the measurement that is not true.
        """
        _require_the_same_cases(
            _cases_that_fail_without_the_artifacts(),
            artifact_cases.ARTIFACT_DEPENDENT_RUST_CASES,
        )

    def test_the_ci_sweep_leaves_them_out_and_names_them(self):
        """The CI has to exclude the cases by name and say which ones.

        WHY naming matters as much as excluding: a sweep that quietly drops
        fifteen measurements reads exactly like a sweep that ran fifteen
        fewer measurements. The log has to say which.
        """
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "python tests/artifact_cases.py --list",
            workflow,
            "the CI sweep does not print the cases it leaves out",
        )
        self.assertIn(
            "python tests/artifact_cases.py --skip-arguments",
            workflow,
            "the CI sweep does not take its exclusions from the one table",
        )
        self.assertIn(
            "cargo test --workspace -- \"${SKIP_ARGS[@]}\"",
            workflow,
            "the CI sweep does not pass the exclusions to cargo",
        )
        # WHY the exclusions have to come from the table and not be written
        # out in the workflow: a second copy of the list is a list that can
        # drift, and a drifted list is exactly the failure this file exists
        # to catch.
        self.assertNotIn(
            "--skip inference::tests::",
            workflow,
            "the workflow carries its own copy of the exclusion list",
        )

    def test_the_exclusion_arguments_name_every_declared_case(self):
        """The arguments handed to cargo are the table's cases, one filter each."""
        arguments = artifact_cases.skip_arguments()
        self.assertEqual(len(arguments), 2 * len(artifact_cases.ARTIFACT_DEPENDENT_RUST_CASES))
        for index, case in enumerate(artifact_cases.ARTIFACT_DEPENDENT_RUST_CASES):
            self.assertEqual(arguments[2 * index], "--skip")
            self.assertEqual(arguments[2 * index + 1], case)

    def test_the_artifact_cases_gate_can_fail(self):
        """The list's gate has to be able to fail.

        WHY this case exists: every detector above reads the source or runs
        the binary. A detector that cannot fail looks like a protected
        property and protects nothing. The mutations below are applied to
        COPIES of the set; the table in the repository is never written to.
        """
        declared = set(artifact_cases.ARTIFACT_DEPENDENT_RUST_CASES)
        self.assertGreater(len(declared), 0, "the table is empty, so the gate proves nothing")

        # Mutation 1: a case is left out of the table.
        shortened = declared - {
            "weights::tests::the_whole_vector_is_equal_across_input_cases_over_the_real_file"
        }
        with self.assertRaises(AssertionError):
            _require_the_same_cases(declared, shortened)

        # Mutation 2: a case that needs no artifact is added to the table.
        widened = declared | {"weights::tests::a_case_that_opens_no_artifact"}
        with self.assertRaises(AssertionError):
            _require_the_same_cases(declared, widened)

        # Mutation 3: the table is emptied, which is the shape that would let
        # a CI sweep claim a measurement it did not make.
        with self.assertRaises(AssertionError):
            _require_the_same_cases(declared, set())

        # And the unmodified comparison still passes, so the three refusals
        # above are refusals and not a comparison that refuses everything.
        _require_the_same_cases(declared, declared)


if __name__ == "__main__":
    unittest.main()
