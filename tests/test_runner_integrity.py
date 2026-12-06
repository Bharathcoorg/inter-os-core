# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""WHAT THIS FILE IS FOR: it proves the contract runner itself is trustworthy.

WHY: the runner is the gate every other suite depends on, so a bug that lets a
zero-discovery run, a shrunken test floor, a timed-out script, or an unexecuted
suite report success would silently green-light broken code. Each case here drives
run_all_contracts.py against deliberately broken inputs and asserts it fails closed.
The last case is different in kind: it guards kernel-ordering integrity rather than
the runner, because the ordering property has no other home in the contract tree.
"""

import os
import subprocess
import sys
import tempfile
import unittest


def _failing_case_names(output: str) -> list[str]:
    """The cases libtest reported as failed, named.

    WHY the output is parsed instead of the summary: the summary says how many
    cases failed and nothing about which ones, and a failure nobody can name is
    a failure nobody can act on. libtest prints a failed case in the shape its
    output mode uses -- `test <name> ... FAILED` for the pretty mode and
    `<name> --- FAILED` for the terse mode -- and then lists the failed names
    once more under the closing `failures:` header. All three are read, so the
    name survives whichever mode the sweep ran in. The terse mode is the one
    the kernel sweep uses, and it prints no `... FAILED` line at all, so a
    reader that only knew the pretty mode saw an empty list next to a summary
    that said a case had failed.
    """
    names = set()
    for line in output.splitlines():
        text = line.strip()
        if text.endswith("... FAILED"):
            names.add(text[: -len("... FAILED")].removeprefix("test ").strip())
        elif text.endswith("--- FAILED"):
            names.add(text[: -len("--- FAILED")].strip())

    # The closing block lists every failed name under a `failures:` header, one
    # indented name per line. Only the LAST block is read, so the per-case
    # `---- <name> stdout ----` sections that precede it are not mistaken for
    # names.
    blocks = output.split("failures:")
    if len(blocks) > 1:
        for line in blocks[-1].splitlines():
            if not line.strip():
                continue
            if not line.startswith("    ") or line.startswith("     "):
                break
            names.add(line.strip())
    return sorted(name for name in names if name)


class TestRunnerIntegrity(unittest.TestCase):
    def setUp(self):
        self.runner_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "run_all_contracts.py"))

    def test_a_failed_sweep_is_reported_with_the_name_of_the_case_that_failed(self):
        """Proves a failed case is named whichever libtest output mode ran.

        WHY: the kernel sweep runs libtest in the terse mode, which prints no
        `... FAILED` line -- it prints `<name> --- FAILED` and then lists the
        failed names under the closing `failures:` header. A reader that only
        knew the pretty mode therefore found an empty list next to a summary
        that said a case had failed: the failure was real and the evidence was
        missing, so there was nothing to act on.
        """
        terse = (
            "running 1080 tests\n"
            "..F..\n"
            "failures:\n"
            "\n"
            "---- drivers::input::tests::some_case stdout ----\n"
            "thread 'drivers::input::tests::some_case' panicked\n"
            "\n"
            "failures:\n"
            "    drivers::input::tests::some_case\n"
            "\n"
            "test result: FAILED. 1078 passed; 1 failed; 0 ignored; 0 measured; 69 filtered out; finished in 6.91s\n"
        )
        pretty = (
            "running 1080 tests\n"
            "test drivers::input::tests::some_case ... FAILED\n"
            "test result: FAILED. 1078 passed; 1 failed; 0 ignored; 0 measured; 69 filtered out; finished in 6.91s\n"
        )
        for output in (terse, pretty):
            self.assertEqual(
                _failing_case_names(output),
                ["drivers::input::tests::some_case"],
                "a failed case must be named in either libtest output mode",
            )
        self.assertEqual(
            _failing_case_names(
                "test result: ok. 1079 passed; 0 failed; 1 ignored; 0 measured; 69 filtered out; finished in 5.74s\n"
            ),
            [],
            "a green sweep must name nothing",
        )

    def test_runner_fails_on_zero_discovery(self):
        """Proves runner fails with nonzero exit code when 0 test files are discovered."""
        with tempfile.TemporaryDirectory() as empty_dir:
            r = subprocess.run([sys.executable, self.runner_path], cwd=empty_dir, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must exit nonzero when zero test files are discovered")
            self.assertIn("Zero contract test files discovered", r.stderr)

    def test_runner_fails_on_gate_shrinkage(self):
        """Proves runner fails when discovered tests fall below minimum expected test floor."""
        with tempfile.TemporaryDirectory() as partial_tree:
            tests_dir = os.path.join(partial_tree, "tests")
            os.makedirs(tests_dir, exist_ok=True)
            # Create only 2 test files, well below the MIN_EXPECTED_CONTRACT_SUITES (50) floor
            for i in range(2):
                with open(os.path.join(tests_dir, f"test_sample_{i}.py"), "w", encoding="utf-8") as f:
                    f.write("def test_ok(): pass\n")
            r = subprocess.run([sys.executable, self.runner_path], cwd=partial_tree, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail when test gate shrinks")
            self.assertIn("Test gate has shrunk or discovery is incomplete", r.stderr)

    def test_runner_fails_on_async_only_failing_test(self):
        """Proves async test containing assert False is classified as framework test and fails closed."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_async_", suffix=".py", dir="tests", delete=False) as f:
            f.write("async def test_async_assertion():\n    assert False, 'Deliberate async failure'\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail on async test failure")
            self.assertIn("1 test files failed!", r.stdout)
            self.assertNotIn("ALL", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_fails_on_empty_noop_script(self):
        """Proves runner fails a script contract that has zero assertions or verifiable checks."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_noop_", suffix=".py", dir="tests", delete=False) as f:
            f.write("# No-op script with no assertions\nx = 123\nprint('noop')\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail a script without verifiable assertions")
            self.assertIn("0 assertions or verifiable test execution defined", r.stdout)
            self.assertIn("1 test files failed!", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_fails_on_script_timeout(self):
        """Proves runner terminates and marks as failed a script that exceeds timeout."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_timeout_", suffix=".py", dir="tests", delete=False) as f:
            f.write("import time\ntime.sleep(5)\nassert True\n")
            temp_path = f.name
        try:
            env = os.environ.copy()
            env["INTEROS_SCRIPT_TIMEOUT"] = "1"
            r = subprocess.run([sys.executable, self.runner_path, temp_path], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail on timeout")
            self.assertIn("timed out after 1s", r.stdout)
            self.assertIn("1 test files failed!", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_exact_skip_policy_does_not_substring_match(self):
        """Proves skip policy matches exact file paths and does not silently skip similarly-named tests."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("run_all_contracts", self.runner_path)
        runner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner_mod)

        probe_path = "tests/test_storage_recovery_probe.py"
        self.assertNotIn(probe_path, runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES)
        for p in runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES:
            self.assertTrue(p.startswith("tests/"), f"Skip entry {p} must be explicit path")
            self.assertTrue(p.endswith(".py"), f"Skip entry {p} must end with .py")

    def test_runner_discovers_nested_qemu_tests(self):
        """Proves runner recursively discovers nested tests (including tests/qemu/) and accounts for them."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("run_all_contracts", self.runner_path)
        runner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner_mod)

        self.assertIn("tests/qemu/test_boot_image_immutable.py", runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES)
        self.assertIn("tests/qemu/test_qemu_boot.py", runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES)
        self.assertIn("tests/qemu/test_vault_persistence.py", runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES)

    def test_runner_labels_subset_run_as_incomplete(self):
        """Proves runner explicitly labels subset execution and never returns completion success."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("def test_one(): pass\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("[PARTIAL SUBSET RUN:", r.stdout)
            self.assertIn("[PARTIAL SUBSET RUN INCOMPLETE]", r.stdout)
            self.assertNotIn("ALL LOCAL CONTRACT TEST CASES PASSED", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_fails_on_framework_test_failure(self):
        """Proves runner exits nonzero and records failure when a framework test fails."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("def test_failing_case():\n    assert False, 'Deliberate regression failure'\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must exit nonzero when a test fails")
            self.assertIn("1 test files failed!", r.stdout)
            self.assertIn("FAIL:", r.stdout)
            self.assertNotIn("ALL", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_fails_on_script_test_failure(self):
        """Proves runner exits nonzero when a script contract raises AssertionError."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("assert 1 == 2, 'Deliberate script contract failure'\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must exit nonzero when script fails")
            self.assertIn("1 test files failed!", r.stdout)
            self.assertIn("FAIL:", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_rejects_unexecuted_tests_as_pass(self):
        """Proves runner fails when a framework test file has 0 executed tests."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("import unittest\n# No test methods\nclass Dummy(unittest.TestCase):\n    pass\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail when 0 tests were executed in a framework test")
            self.assertIn("0 test cases executed", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_rejects_skipped_required_cases(self):
        """Proves a skipped case in an active suite cannot be reported as a pass."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("import pytest\n\ndef test_skipped_required_case():\n    pytest.skip('required evidence unavailable')\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("required case(s) skipped", r.stdout)
            self.assertIn("FAIL:", r.stdout)
            self.assertNotIn("ALL LOCAL CONTRACT TEST CASES PASSED", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_fails_on_import_or_syntax_error(self):
        """Proves runner exits nonzero on import error or syntax error."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("import nonexistent_module_for_contract_runner_test_abc\ndef test_ok(): pass\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "Runner must fail on import error")
            self.assertIn("1 test files failed!", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_runner_reports_actual_executed_count(self):
        """Proves runner reports exact count of executed tests, not regex-counted source lines."""
        with tempfile.NamedTemporaryFile("w", prefix="test_tmp_", suffix=".py", dir="tests", delete=False) as f:
            f.write("def test_one(): pass\ndef test_two(): pass\ndef test_three(): pass\n")
            temp_path = f.name
        try:
            r = subprocess.run([sys.executable, self.runner_path, temp_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("Ran 3 cases", r.stdout)
            self.assertIn("[PARTIAL SUBSET RUN INCOMPLETE]", r.stdout)
            self.assertIn("3 framework test cases", r.stdout)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)


    def test_kernel_net_cases_are_independent_of_execution_order(self):
        """Proves the kernel net:: cases neither need a predecessor nor poison a neighbour.

        WHY two different runs are needed: the net cases mutate process-global
        kernel state (the system tick clock, the delegation registry, the
        ARP/socket/TCP tables, the loopback ring and the drop counters), and
        libtest runs cases on parallel threads. Running each net case alone in
        its own process proves only the first half -- that a case does not depend
        on something an earlier case left behind. It cannot see the second half,
        and the second half is the one that actually shipped broken once: a case
        that zeroes the global clock or clears the delegation registry at entry
        passes its own isolated run and still deletes authority a capability,
        revocation, vfs or syscall case is mid-flight on, because those cases take
        no part of the lock the net cases take. An isolation-only check is green on
        exactly that design. So the property is measured two ways, and both have to
        hold:

          1. every net case passes alone, in its own process, single-threaded;
          2. the case that holds foreign global state across a reset survives it,
             which is the poisoning half measured deterministically;
          3. the rest of the suite passes repeatedly under the parallel scheduling
             that lets the cases interleave.

        Half two is the one that matters, and it exists because of a measurement
        rather than taste: with the reset deliberately re-broken to clear the
        delegation registry and rewind the tick clock and the lease id counter, a
        full default-thread suite run passed 3/3 times and the parallel sweeps here
        passed 3/3. The race is real but only fires in the run that loses it, so a
        check that leans on repeated parallel runs can be green on the broken design
        -- which is the exact failure mode this check was written to catch. So the
        poisoning half is pinned by `net::tests::
        net_state_reset_leaves_foreign_process_globals_alone`, a case that registers
        a lease, moves the clock, calls the reset and requires all three to be
        untouched. Each of its three arms was verified to fail on the matching
        sabotage, so half three stays as a broad net rather than the evidence.

        Half three still excludes `task::`, for a reason that is separate and
        stated here rather than hidden: those cases assert on the process-global
        SCHEDULER state, which every other case in this binary also writes
        through the kernel task APIs, so their result depends on how many
        neighbours mutate the task table at the same instant. They are a real
        isolation defect, but not this one, and they are named by a filter -- a
        failing net, capability, vfs or syscall case still fails this check.

        WHY `sync::` is no longer in that exclusion: the reason it was there is
        that PREEMPT_COUNT was one process-global AtomicU32, so
        `preemption_disabled()` answered "does any thread hold any kernel lock"
        instead of "does the current kernel stack defer preemption". The host
        `--lib` binary now keeps the depth thread-local (kernel/src/sync.rs:
        the global atomic is still the only thing the guest compiles, because
        one CPU means one kernel stack), and
        `sync::tests::preempt_state_is_scoped_to_the_lock_holder_not_the_process`
        pins that a neighbour holding a lock cannot poison the predicate for a
        thread holding none -- verified to fail deterministically on the old
        global design. Measured with the fix in place, the sweep below passed
        473/0 (13 task:: cases filtered) five consecutive times in 2.18-2.44s
        of in-process runtime (3.41-3.84s wall for the full cargo command).

        WHY the remaining exclusion is about interleaving only, and not about
        order: `task::` is inside the scope of
        `test_kernel_suite_passes_under_shuffled_case_order`, which runs the
        whole `--lib` suite single-threaded under five shuffled seeds and passes
        there. So what makes it fail here is concurrent threads mutating kernel
        state, not which case ran first, and this sweep must not be read as
        evidence that their ordering was ever untested.
        """
        manifest = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "kernel", "Cargo.toml")
        )

        listed = subprocess.run(
            ["cargo", "test", "--manifest-path", manifest, "net::", "--", "--list"],
            capture_output=True, text=True, timeout=280,
        )
        self.assertEqual(listed.returncode, 0, f"net:: discovery failed: {listed.stderr}")
        net_cases = sorted(
            line.split(": test")[0].strip()
            for line in listed.stdout.splitlines()
            if line.startswith("net::") and line.endswith(": test")
        )
        # Fail closed on vacuous discovery: an empty list must never read as a pass.
        self.assertGreaterEqual(len(net_cases), 20, f"net:: discovery found too few cases: {net_cases}")

        did_not_pass_alone = []
        for case in net_cases:
            single = subprocess.run(
                ["cargo", "test", "--manifest-path", manifest, "--no-fail-fast", "--",
                 "--exact", case, "--test-threads=1"],
                capture_output=True, text=True, timeout=120,
            )
            ran_alone = "1 passed" in single.stdout and "0 failed" in single.stdout
            if single.returncode != 0 or not ran_alone:
                did_not_pass_alone.append(case)

        self.assertEqual(
            did_not_pass_alone, [],
            "these net:: cases pass as a group but fail when run alone, so the suite "
            f"is still order-dependent: {did_not_pass_alone}",
        )

        # Half two: the interleaving half, deterministically. A reset that wipes a
        # global another subsystem owns cannot be found by running the suite in a
        # lucky order, so it is measured by a case that holds the state across it.
        canary = "net::tests::net_state_reset_leaves_foreign_process_globals_alone"
        probe = subprocess.run(
            ["cargo", "test", "--manifest-path", manifest, "--no-fail-fast", "--",
             "--exact", canary, "--test-threads=1"],
            capture_output=True, text=True, timeout=280,
        )
        self.assertEqual(
            probe.returncode, 0,
            f"{canary} pins that the net reset cannot delete a lease, rewind the tick clock or "
            f"rewind the lease id counter that cases outside net:: rely on; it failed:\n{probe.stdout}",
        )

        # Half three: the broad net. Three ordered sweeps at the default thread
        # count, because an ordering bug is probabilistic and one green run proves
        # nothing -- and, measured above, three green runs prove less than that.
        unstable_runs = []
        for attempt in range(1, 4):
            sweep = subprocess.run(
                ["cargo", "test", "--manifest-path", manifest, "--no-fail-fast", "--",
                 "--format", "terse", "--test-threads=8", "--skip", "task::"],
                capture_output=True, text=True, timeout=280,
            )
            # WHY both streams are read: a failure that names no case is a
            # failure nobody can act on, and the harness is what has to carry
            # the evidence that the next run can be compared against.
            failed = _failing_case_names(sweep.stdout + sweep.stderr)
            totals = [line for line in (sweep.stdout + sweep.stderr).splitlines() if "passed;" in line]
            if sweep.returncode != 0 or failed:
                unstable_runs.append((attempt, failed, totals))

        self.assertEqual(
            unstable_runs, [],
            "the kernel suite is not order-insensitive under parallel scheduling; "
            f"these sweeps failed: {unstable_runs}",
        )

    def test_kernel_suite_passes_under_shuffled_case_order(self):
        """Proves the kernel host suite does not depend on the order its cases run in.

        WHY this is separate from the net check above: that check pins what a family
        leaves in the global state and then sweeps a fixed filter in one scheduling
        mode. Declaration order is the order that happened to be green the day it was
        written, so it cannot see a case that reads a process-global an unrelated case
        happened to leave behind. libtest's `--shuffle` is the only way that class of
        bug surfaces at all, which is why it gets its own gate.

        WHY these seeds: 7, 8, 16, 17 and 18 are the orders that actually caught
        something during a 64-seed sweep, not arbitrary numbers. 7 and 8 failed the
        foreground-promotion case, whose assertion depends on where the boot-service id
        band happened to fall for its own `spawn`; 16, 17 and 18 failed the pinned UI
        pipeline case for the same reason (`configure_task_ui_pipeline` also pins ids
        2, 3 and 10 by position) and failed a lease case whose hand-picked `TaskId(51)`
        had already been handed out by an earlier `spawn`, because `TaskId::new()` is a
        single monotone counter for the whole binary. A random seed would be a weaker
        regression net than the five that were observed to break.

        WHY single-threaded: the variable under test is order. Mixing in parallel
        interleaving would make any failure ambiguous between the two causes, and the
        interleaving half is already measured by the parallel sweeps above.

        WHY the flag order is load-bearing: this pinned nightly rejects `--shuffle`
        unless `-Z unstable-options` is passed before it, so a tidier-looking argument
        list makes the whole check report a build error instead of a result.

        WHY the passed-count floor: a run where the filter matched nothing exits 0 and
        prints "0 failed", which would otherwise read as a pass. 400 is well under the
        real count so ordinary test churn cannot trip it, and a silent discovery
        collapse always does.
        """
        manifest = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "kernel", "Cargo.toml")
        )

        bad_runs = []
        for seed in (7, 8, 16, 17, 18):
            run = subprocess.run(
                ["cargo", "test", "--manifest-path", manifest, "--lib", "--",
                 "-Z", "unstable-options", "--test-threads=1", "--shuffle",
                 f"--shuffle-seed={seed}"],
                capture_output=True, text=True, timeout=600,
            )
            result_line = next(
                (line for line in reversed(run.stdout.splitlines())
                 if line.startswith("test result:")),
                "",
            )
            parts = result_line.split()
            passed = int(parts[3]) if len(parts) > 6 and parts[4] == "passed;" else None
            failed = int(parts[5]) if len(parts) > 6 and parts[6] == "failed;" else None
            if run.returncode != 0 or failed != 0 or not passed or passed < 400:
                bad_runs.append((seed, run.returncode, passed, failed))

        self.assertEqual(
            bad_runs, [],
            "the kernel host suite fails under these shuffled case orders, so at least "
            f"one case depends on state a neighbour leaves behind: {bad_runs}",
        )


if __name__ == "__main__":
    unittest.main()
