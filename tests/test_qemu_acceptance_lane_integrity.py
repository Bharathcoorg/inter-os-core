# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""WHAT THIS FILE IS FOR: it proves the QEMU acceptance lane itself is
trustworthy -- the fail-closed gate that runs the 32 mandatory live-QEMU
journeys (the 29-entry battery skip list plus the three named gate additions
in GATE_ADDITION_SCRIPTS below).

WHY host-side pytest with FAKE suites: the lane's guarantees are about
verdicts, budgets, tree kill, and arithmetic, and every one of those can be
measured without a single QEMU process. This file drives tests/run_qemu_acceptance.py
the same way tests/test_runner_integrity.py drives tests/run_all_contracts.py:
against deliberately broken inputs -- a suite that fails, a suite that hangs
while orphaning a grandchild that holds a file open and inherits stdio, a
suite that LOUD-SKIPs with exit 0, prerequisites that name producers nobody
ran. The runner is pointed at a FIXTURE catalogue (INTEROS_ACCEPTANCE_CATALOG)
whose scripts are fake suites in a temp dir; the same loader, validator,
preflight, verdict, kill, and accounting code runs, so what is measured here is
the production path, not a copy of it.

WHAT IS NOT TESTED HERE: that any real journey passes. That is the lane's job
on a QEMU host; this file's job is that the lane never lies about it.
"""

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RUNNER = os.path.join(REPO_ROOT, "tests", "run_qemu_acceptance.py")
MANIFEST_PATH = os.path.join(REPO_ROOT, "tests", "qemu_acceptance", "manifest.py")
SKIP_LIST_RUNNER = os.path.join(REPO_ROOT, "tests", "run_all_contracts.py")

# WHY this set exists: the lane catalogue is a SUPERSET of the battery's skip
# list. The two H-01 occlusion journeys are verify_*.py scripts the battery's
# tests/**/test_*.py discovery never collects, so they can never appear on the
# skip list -- the lane is the only gate that can run them. The trust-reboot
# journey is already run by the battery (with its own 5400 s budget override,
# run_all_contracts.py SCRIPT_TIMEOUT_OVERRIDES), and the lane gates it too,
# under the lane's fail-closed verdicts, artifact attribution and OS-enforced
# tree kill. The additions are pinned BY NAME: test_f still requires the
# catalogue to cover the ENTIRE skip list (nothing silently dropped) and to
# contain nothing beyond exactly these three (nothing silently added). See
# tests/qemu_acceptance/manifest.py's module docstring.
GATE_ADDITION_SCRIPTS = frozenset({
    "tests/verify_compositor_occlusion_aarch64.py",
    "tests/verify_compositor_occlusion_riscv64.py",
    "tests/qemu/test_model_trust_reboot.py",
})

IS_WINDOWS = os.name == "nt"

# WHY these bounds: the fixture budgets are seconds, the kill grace is 2 s, so
# a healthy lane run finishes in well under a minute. The bounds are generous
# enough for a loaded host and tight enough that a stalled lane (the exact
# defect this package fixes) fails the test instead of hanging the battery.
LANE_WALL_BOUND_S = 150
GRANDCHILD_DEATH_BOUND_S = 30


# ---------------------------------------------------------------------------
# Independent process liveness. WHY independent of qemu_acceptance.procutil:
# the test that asserts "the grandchild is dead" must not use the machinery it
# is testing -- a procutil bug that reports a dead PID as alive (or the
# reverse) would otherwise validate itself.
# ---------------------------------------------------------------------------

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_ulong)]
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    def _pid_alive(pid):
        handle = _kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED
        if not handle:
            return ctypes.get_last_error() != 87  # not ERROR_INVALID_PARAMETER
        try:
            code = ctypes.c_ulong(0)
            if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            _kernel32.CloseHandle(handle)
else:
    def _pid_alive(pid):
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return True


def _pid_dead_within(pid, bound_s):
    """Poll until `pid` is gone; return the wall seconds it took (or None)."""
    deadline = time.monotonic() + bound_s
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return time.monotonic() - (deadline - bound_s)
        time.sleep(0.1)
    return None


# ---------------------------------------------------------------------------
# Fixture catalogue + fake suites.
# ---------------------------------------------------------------------------

# WHY the grandchild shape: it is the documented defect, shrunk. It keeps a
# FILE open in the lane's tree (so an L1 pipe-based runner would stall on a
# handle nobody released) and it inherits the suite's stdio (so a pipe-based
# capture would hold the write end open past the suite's death). It never
# exits. The lane must kill it with the tree and name nothing alive afterwards.
_HANGER_GC_SOURCE = (
    "import sys, time\n"
    "hold_path = sys.argv[1]\n"
    "with open(hold_path, 'wb') as handle:\n"
    "    handle.write(b'held-open')\n"
    "    handle.flush()\n"
    "print('GC-READY', flush=True)\n"
    "time.sleep(3600)\n"
)


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _fake_scripts(root):
    """The fake suite scripts, with this fixture's paths baked in."""
    scripts = os.path.join(root, "suites")
    evidence = os.path.join(root, "evidence")
    hold = os.path.join(root, "hold")
    os.makedirs(scripts, exist_ok=True)
    os.makedirs(evidence, exist_ok=True)
    os.makedirs(hold, exist_ok=True)

    paths = {
        "fake_pass": os.path.join(scripts, "fake_pass.py"),
        "fake_fail": os.path.join(scripts, "fake_fail.py"),
        "fake_hanger": os.path.join(scripts, "fake_hanger.py"),
        "fake_skipper": os.path.join(scripts, "fake_skipper.py"),
        "fake_trivial": os.path.join(scripts, "fake_trivial.py"),
    }

    _write(paths["fake_pass"], (
        "import os\n"
        "print('FAKE-PASS-MARKER', flush=True)\n"
        "os.makedirs(%r, exist_ok=True)\n"
        "with open(os.path.join(%r, 'fake-pass.dat'), 'w') as handle:\n"
        "    handle.write('evidence')\n" % (evidence, evidence)
    ))
    _write(paths["fake_fail"], (
        "import sys\n"
        "print('FAKE-FAIL-MARKER', flush=True)\n"
        "sys.exit(1)\n"
    ))
    _write(paths["fake_skipper"], (
        "import sys\n"
        "print('  [LOUD SKIP] prerequisite unavailable; this is a SKIP, not "
        "a pass.', flush=True)\n"
        "sys.exit(0)\n"
    ))
    _write(paths["fake_hanger"], (
        "import subprocess, sys, time\n"
        "print('FAKE-HANGER-START', flush=True)\n"
        "gc = subprocess.Popen([sys.executable, '-u', '-c', %r, %r])\n"
        "print('GC-PID', gc.pid, flush=True)\n"
        "time.sleep(3600)\n" % (_HANGER_GC_SOURCE,
                                os.path.join(hold, "fake-hanger-hold.txt"))
    ))
    _write(paths["fake_trivial"], "print('FAKE-TRIVIAL', flush=True)\n")
    return paths


def _fixture_entry(entry_id, script, *, timeout_s, requires=None,
                   expected=None, why):
    return {
        "id": entry_id,
        "script": script,
        "invocation": ["{python}", "-u", script],
        "class": "mandatory",
        "tier": "smoke",
        "timeout_s": timeout_s,
        "requires": requires or [],
        "expected_artifacts": expected or [],
        "artifact_dir": "evidence",
        "env": {},
        "deferred": False,
        "why": why,
    }


def _build_fixture(root, entries_spec):
    """Write the fake scripts + fixture catalogue; return the catalogue path."""
    paths = _fake_scripts(root)
    by_id = {
        "fake-pass": _fixture_entry(
            "fake-pass", paths["fake_pass"], timeout_s=10,
            expected=["evidence/fake-pass.dat"],
            why="Fixture: exits 0 and writes its expected artifact."),
        "fake-fail": _fixture_entry(
            "fake-fail", paths["fake_fail"], timeout_s=10,
            why="Fixture: exits 1; the lane must report FAIL, never PASS."),
        "fake-hanger": _fixture_entry(
            "fake-hanger", paths["fake_hanger"], timeout_s=6,
            why="Fixture: hangs and orphans a grandchild; the lane must "
                "TIMEOUT, kill the tree, and name nothing alive."),
        "fake-skipper": _fixture_entry(
            "fake-skipper", paths["fake_skipper"], timeout_s=10,
            expected=["evidence/fake-skipper.dat"],
            why="Fixture: the LOUD-SKIP exit-0 trap; an exit 0 without the "
                "catalogued evidence must read FAIL, never PASS."),
        "fake-missing-image": _fixture_entry(
            "fake-missing-image", paths["fake_trivial"], timeout_s=10,
            requires=[{"kind": "image", "path": "missing-image.img",
                       "producer": "python tools/interos.py build demo"}],
            why="Fixture: a required image that does not exist; preflight "
                "must BLOCK by name before any launch."),
        "fake-missing-qemu": _fixture_entry(
            "fake-missing-qemu", paths["fake_trivial"], timeout_s=10,
            requires=[{"kind": "qemu",
                       "binary": "qemu-system-nonexistent-xyz",
                       "producer": "install QEMU (pin with QEMU_PATH)"}],
            why="Fixture: a QEMU binary that does not exist on this host; "
                "preflight must BLOCK by name with the producer."),
    }
    entries = [by_id[entry_id] for entry_id in entries_spec]
    catalog_path = os.path.join(root, "fixture_catalog.py")
    lines = [
        "# Fixture catalogue for the lane integrity tests; generated, not committed.",
        "ENTRIES = [",
    ]
    for entry in entries:
        lines.append("    %r," % (entry,))
    lines.append("]")
    _write(catalog_path, "\n".join(lines) + "\n")
    return catalog_path


class LaneIntegrityTestCase(unittest.TestCase):
    """Drives the runner against fake suites in a temp dir."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="lane_integrity_")
        self.addCleanup(self._tmp.cleanup)
        self.root = os.path.realpath(self._tmp.name)
        self._run_count = 0

    # -- helpers ------------------------------------------------------------

    def _catalog(self, entries_spec):
        return _build_fixture(self.root, entries_spec)

    def _env(self, extra=None):
        env = os.environ.copy()
        env["INTEROS_ACCEPTANCE_KILL_GRACE_S"] = "2"
        if extra:
            env.update(extra)
        return env

    def _run(self, catalog, args=(), env_extra=None, wall_bound=LANE_WALL_BOUND_S):
        """Run the lane as a subprocess; return (CompletedProcess, report|None).

        WHY subprocess and not in-process: the lane installs signal handlers
        and manages process trees; measuring it in the pytest process would
        conflate two process lifetimes. A wall bound turns a stalled lane into
        a test failure instead of a hung battery.
        """
        self._run_count += 1
        json_path = os.path.join(self.root, "report_%d.json" % self._run_count)
        env = self._env(env_extra)
        env["INTEROS_ACCEPTANCE_CATALOG"] = catalog
        cmd = [sys.executable, RUNNER, "--json", json_path] + list(args)
        started = time.monotonic()
        proc = subprocess.run(cmd, cwd=self.root, env=env,
                              capture_output=True, text=True,
                              timeout=wall_bound)
        proc.lane_wall_s = time.monotonic() - started
        report = None
        if os.path.exists(json_path):
            with open(json_path, "r", encoding="utf-8") as handle:
                report = json.load(handle)
        return proc, report

    @staticmethod
    def _integrity(stdout):
        """Parse the ONE machine-checkable line into {field: int}."""
        for line in stdout.splitlines():
            if line.startswith("ACCEPTANCE INTEGRITY:"):
                fields = {}
                for token in line.split(":", 1)[1].split():
                    if "=" in token:
                        key, value = token.split("=", 1)
                        fields[key] = int(value)
                return fields
        raise AssertionError("the lane printed no ACCEPTANCE INTEGRITY line:\n"
                             + stdout)

    def _record(self, report, entry_id):
        for record in report["results"]:
            if record["id"] == entry_id:
                return record
        raise AssertionError("no result record for %r in %r"
                             % (entry_id, report["results"]))

    # -- (a) deliberate failure --------------------------------------------

    def test_a_deliberate_failure_is_fail_with_artifacts_retained(self):
        """A fake suite exiting 1 => FAIL verdict, lane exit 1, evidence kept."""
        catalog = self._catalog(["fake-fail"])
        proc, report = self._run(catalog, ["--only", "fake-fail"])
        self.assertEqual(proc.returncode, 1,
                         "a failed mandatory journey must exit 1:\n%s" % proc.stdout)
        self.assertIn("[FAIL", proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["mandatory"], 1)
        self.assertEqual(integrity["failed"], 1)
        self.assertEqual(integrity["passed"], 0)
        self.assertEqual(integrity["unrun_mandatory"], 0)
        self.assertEqual(integrity["accounted"], integrity["mandatory"])
        record = self._record(report, "fake-fail")
        self.assertEqual(record["verdict"], "FAIL")
        self.assertEqual(record["exit_code"], 1)
        # WHY the artifact assertion is the point: the lane's evidence is the
        # captured suite output; a verdict with no retained stdout is a verdict
        # nobody can audit.
        capture = record["capture_dir"]
        stdout_log = os.path.join(capture, "stdout.log")
        self.assertTrue(os.path.isfile(stdout_log),
                        "stdout.log must be retained for a failed journey")
        with open(stdout_log, "r", encoding="utf-8") as handle:
            self.assertIn("FAKE-FAIL-MARKER", handle.read())
        with open(os.path.join(capture, "exit_code.txt"), "r",
                  encoding="utf-8") as handle:
            exit_text = handle.read()
        self.assertIn("exit_code=1", exit_text)
        self.assertIn("outcome=exited", exit_text)
        with open(os.path.join(capture, "command.txt"), "r",
                  encoding="utf-8") as handle:
            command = json.load(handle)
        for field in ("argv", "cwd", "env", "host"):
            self.assertIn(field, command)
        self.assertIn("fake_fail.py", " ".join(command["argv"]))

    # -- (b) timeout + orphaned grandchild ----------------------------------

    def test_b_timeout_kills_the_orphaned_grandchild(self):
        """A hanging suite is TIMEOUT, its orphaned grandchild dies, and the
        lane's stdio-to-files + job-object guarantees are recorded.

        WHY this test must fail if L1 or L2 is removed: L1 (stdio-to-files) is
        pinned by the recorded stdio_mode audit field -- a pipe-based capture
        would report anything but "file"; L2 (OS tree kill) is pinned both by
        the recorded job_object/pgid mechanism field and, behaviorally, by the
        grandchild-death assertion: without the job object (Windows) or the
        process group (POSIX), a grandchild spawned seconds before the cut-off
        outlives the suite and survives the lane, and this test fails on the
        dead-PID poll. A regression that removes either layer cannot pass here.
        """
        catalog = self._catalog(["fake-hanger"])
        proc, report = self._run(catalog, ["--only", "fake-hanger"])
        self.assertEqual(proc.returncode, 2,
                         "a timed-out mandatory journey must exit 2:\n%s"
                         % proc.stdout)
        self.assertIn("[TIMEOUT", proc.stdout)
        self.assertLess(proc.lane_wall_s, 120,
                        "the lane must return on kill regardless of who holds "
                        "the capture files; it took %.1fs" % proc.lane_wall_s)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["timeout"], 1)
        self.assertEqual(integrity["passed"], 0)
        self.assertEqual(integrity["accounted"], integrity["mandatory"])
        record = self._record(report, "fake-hanger")
        self.assertEqual(record["verdict"], "TIMEOUT")
        self.assertEqual(record["outcome"], "timeout")
        # L1 mechanism audit: stdio went to files, never pipes.
        self.assertEqual(record["stdio_mode"], "file",
                         "the lane must redirect suite stdio to files (L1); "
                         "pipes are the stall defect")
        # L2 mechanism audit: the OS held the tree.
        if IS_WINDOWS:
            self.assertTrue(record["job_object"],
                            "Windows launches must be job-object wrapped (L2)")
        else:
            self.assertIsNotNone(record["pgid"],
                                 "POSIX launches must own a process group (L2)")
        # The grandchild really ran and really held a file open...
        hold_path = os.path.join(self.root, "hold", "fake-hanger-hold.txt")
        self.assertTrue(os.path.isfile(hold_path),
                        "the grandchild never held its file open; the fixture "
                        "did not exercise the orphan path")
        capture = record["capture_dir"]
        with open(os.path.join(capture, "stdout.log"), "r",
                  encoding="utf-8") as handle:
            hanger_out = handle.read()
        self.assertIn("FAKE-HANGER-START", hanger_out)
        gc_pid = None
        for line in hanger_out.splitlines():
            if line.startswith("GC-PID "):
                gc_pid = int(line.split()[1])
        self.assertIsNotNone(gc_pid, "the fixture never reported its "
                                     "grandchild PID; cannot test the kill")
        # ...and the lane killed it with the tree, inside the grace window.
        death = _pid_dead_within(gc_pid, GRANDCHILD_DEATH_BOUND_S)
        self.assertIsNotNone(
            death,
            "the orphaned grandchild (pid=%d) SURVIVED the lane's tree kill; "
            "L2 is not holding the tree" % gc_pid)
        # L3: the verdict names nothing alive.
        self.assertEqual(record["survivors"], [],
                         "the lane must name no survivor after a clean kill")

    # -- (c) missing executable => BLOCKED by name --------------------------

    def test_c_missing_executable_blocks_by_name_with_producer(self):
        """A require that names a binary nobody installed is BLOCKED, exit 2,
        and the message names the binary AND the producer command."""
        catalog = self._catalog(["fake-missing-qemu"])
        proc, report = self._run(catalog, ["--only", "fake-missing-qemu"])
        self.assertEqual(proc.returncode, 2,
                         "a blocked mandatory journey must exit 2:\n%s"
                         % proc.stdout)
        self.assertIn("[BLOCKED", proc.stdout)
        self.assertIn("qemu-system-nonexistent-xyz", proc.stdout)
        self.assertIn("install QEMU", proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["blocked"], 1)
        self.assertEqual(integrity["unrun_mandatory"], 0)
        self.assertEqual(integrity["accounted"], integrity["mandatory"])
        record = self._record(report, "fake-missing-qemu")
        self.assertEqual(record["verdict"], "BLOCKED")
        self.assertFalse(record["launched"],
                         "a blocked prerequisite must block BEFORE launch")

    # -- (d) missing required artifact => BLOCKED pre-launch -----------------

    def test_d_missing_required_image_blocks_before_launch(self):
        """A required image that does not exist blocks pre-launch and names
        the producer; nothing is captured because nothing was launched."""
        catalog = self._catalog(["fake-missing-image"])
        proc, report = self._run(catalog, ["--only", "fake-missing-image"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("[BLOCKED", proc.stdout)
        self.assertIn("missing-image.img", proc.stdout)
        self.assertIn("python tools/interos.py build demo", proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["blocked"], 1)
        record = self._record(report, "fake-missing-image")
        self.assertFalse(record["launched"])
        self.assertNotIn("capture_dir", record,
                         "a pre-launch BLOCKED must not fabricate a capture "
                         "directory")

    # -- (e) the LOUD-SKIP exit-0 trap ---------------------------------------

    def test_e_loud_skip_exit_zero_without_artifacts_never_passes(self):
        """The trap the battery documents: a suite that prints LOUD SKIP and
        exits 0 with no evidence is FAIL (missing artifact), never PASS."""
        catalog = self._catalog(["fake-skipper"])
        proc, report = self._run(catalog, ["--only", "fake-skipper"])
        self.assertEqual(proc.returncode, 1,
                         "an exit-0 suite without its catalogued evidence "
                         "must exit 1 (FAIL), not 0:\n%s" % proc.stdout)
        self.assertIn("[FAIL", proc.stdout)
        self.assertNotIn("[PASS", proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["passed"], 0)
        self.assertEqual(integrity["failed"], 1)
        self.assertEqual(integrity["accounted"], integrity["mandatory"])
        record = self._record(report, "fake-skipper")
        self.assertEqual(record["verdict"], "FAIL")
        self.assertEqual(record["exit_code"], 0)
        self.assertIn("missing", record["reason"])
        # The suite's own LOUD SKIP line is retained as evidence of what it
        # said -- the verdict names the skip, it does not erase it.
        with open(os.path.join(record["capture_dir"], "stdout.log"), "r",
                  encoding="utf-8") as handle:
            self.assertIn("LOUD SKIP", handle.read())

    # -- (f) manifest <-> skip-list sync --------------------------------------

    def test_f_manifest_covers_the_skip_list_and_every_entry_is_complete(self):
        """The whole battery skip list plus the three named gate additions
        (37 entries: 32 mandatory / 5 environment / 1 deferred, 0 physical)
        are catalogued and classified; every mandatory entry carries timeout,
        requires, expected artifacts, an artifact dir, and a why; every
        script exists. WHY superset and not set-equality: the two H-01
        occlusion journeys can never appear on the skip list (verify_*.py is
        outside the battery's test_*.py discovery), and the trust-reboot
        journey is deliberately gated by the lane as well as the battery --
        see GATE_ADDITION_SCRIPTS. The auditability guarantee is unchanged:
        the catalogue must still cover the ENTIRE skip list and may contain
        nothing beyond exactly the named additions."""
        spec = importlib.util.spec_from_file_location(
            "run_all_contracts_sync", SKIP_LIST_RUNNER)
        runner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner_mod)
        skip_list = set(runner_mod.RUNTIME_DEPENDENT_SKIPPED_FILES)

        mspec = importlib.util.spec_from_file_location(
            "qemu_acceptance_manifest_sync", MANIFEST_PATH)
        manifest = importlib.util.module_from_spec(mspec)
        mspec.loader.exec_module(manifest)

        entries = manifest.ENTRIES
        self.assertEqual(
            len(entries), 34 + len(GATE_ADDITION_SCRIPTS),
            "the catalogue must hold the 34 skip-list entries plus exactly "
            "the named gate additions")
        scripts = {e["script"] for e in entries}
        self.assertEqual(
            scripts - skip_list, GATE_ADDITION_SCRIPTS,
            "catalogue-only entries must be exactly the named gate additions; "
            "unexpected=%r"
            % sorted(scripts - skip_list - GATE_ADDITION_SCRIPTS))
        self.assertEqual(
            skip_list - scripts, frozenset(),
            "skip-list entries missing from the catalogue: %r"
            % sorted(skip_list - scripts))
        manifest.validate()

        mandatory = [e for e in entries if e["class"] == "mandatory"]
        environment = [e for e in entries if e["class"] == "environment"]
        self.assertEqual(len(mandatory), 32)
        self.assertEqual(len(environment), 5)
        deferred = [e["id"] for e in entries if e["deferred"]]
        self.assertEqual(deferred, ["e2b-guest-generation"])

        # The five environment classifications, pinned by name: each is
        # outside the gate for a stated reason, and the reasons differ.
        env_by_script = {e["script"]: e for e in environment}
        self.assertIn("tests/qemu/test_e2b_guest_generation.py", env_by_script)
        self.assertIn("tests/test_build_workflow.py", env_by_script)
        self.assertIn("tests/test_qemu_hmp_pointer_acceptance.py",
                      env_by_script)
        self.assertIn("tests/test_qemu_embedding_acceptance.py", env_by_script)
        self.assertIn("tests/test_qemu_launcher_retrieval_acceptance.py",
                      env_by_script)
        self.assertIn("hours", env_by_script[
            "tests/qemu/test_e2b_guest_generation.py"]["why"].lower())
        self.assertIn("Windows", env_by_script[
            "tests/test_build_workflow.py"]["why"])

        # 0 physical-only: every require is something the lane can verify or
        # name a producer for; nothing claims physical hardware.
        known_kinds = {"qemu", "image", "python-module", "apk", "model"}
        for entry in entries:
            for require in entry["requires"]:
                self.assertIn(require["kind"], known_kinds)
                self.assertTrue(require.get("producer"),
                                "require in %r names no producer" % entry["id"])

        # Every mandatory entry carries the fields a gate verdict needs.
        for entry in mandatory:
            self.assertGreater(entry["timeout_s"], 0)
            self.assertIsInstance(entry["requires"], list)
            self.assertTrue(len(entry["requires"]) > 0,
                            "mandatory entry %r requires nothing at all"
                            % entry["id"])
            self.assertIsInstance(entry["expected_artifacts"], list)
            self.assertTrue(entry["artifact_dir"])
            self.assertTrue(entry["why"])
            self.assertIn(entry["tier"], ("smoke", "core", "full"))

        # Every catalogued script exists on disk in this checkout.
        for entry in entries:
            path = os.path.join(REPO_ROOT,
                                entry["script"].replace("/", os.sep))
            self.assertTrue(os.path.isfile(path),
                            "catalogued script missing: %s" % entry["script"])

        # The tier census closes: smoke + core + full == the 32 mandatory.
        tiers = {}
        for entry in mandatory:
            tiers[entry["tier"]] = tiers.get(entry["tier"], 0) + 1
        self.assertEqual(sum(tiers.values()), 32)
        self.assertEqual(set(tiers), {"smoke", "core", "full"})

    # -- (g) arithmetic closes; subset is incomplete --------------------------

    def test_g_arithmetic_closes_and_unrun_mandatory_forces_nonzero(self):
        """A subset run never completes: unrun_mandatory > 0 forces exit 2,
        and the integrity arithmetic closes in both subset and full runs."""
        catalog = self._catalog(["fake-pass", "fake-fail", "fake-skipper"])

        # Subset: only one of three mandatory journeys runs.
        proc, report = self._run(catalog, ["--only", "fake-pass"])
        self.assertEqual(proc.returncode, 2,
                         "a subset that excludes mandatory journeys is "
                         "INCOMPLETE and must exit 2:\n%s" % proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["mandatory"], 3)
        self.assertEqual(integrity["passed"], 1)
        self.assertEqual(integrity["unrun_mandatory"], 2)
        self.assertEqual(integrity["accounted"], integrity["mandatory"],
                         "the integrity arithmetic must close: %r" % integrity)

        # Full run of the same catalogue: everything runs, arithmetic still
        # closes, and the two failing fixtures drive exit 1.
        proc_full, report_full = self._run(catalog)
        integrity_full = self._integrity(proc_full.stdout)
        self.assertEqual(integrity_full["mandatory"], 3)
        self.assertEqual(integrity_full["unrun_mandatory"], 0)
        self.assertEqual(integrity_full["accounted"], integrity_full["mandatory"])
        self.assertEqual(integrity_full["passed"], 1)
        self.assertEqual(integrity_full["failed"], 2)
        self.assertEqual(proc_full.returncode, 1)

        # An all-pass catalogue is the ONLY route to exit 0.
        catalog_pass = self._catalog(["fake-pass"])
        proc_pass, report_pass = self._run(catalog_pass)
        self.assertEqual(proc_pass.returncode, 0,
                         "an all-pass mandatory set must exit 0:\n%s"
                         % proc_pass.stdout)
        integrity_pass = self._integrity(proc_pass.stdout)
        self.assertEqual(integrity_pass["passed"], 1)
        self.assertEqual(integrity_pass["unrun_mandatory"], 0)
        self.assertEqual(integrity_pass["accounted"],
                         integrity_pass["mandatory"])
        self.assertEqual(integrity_pass["artifacts_captured"], 1)

    # -- (h) total-run timeout: INTERRUPTED + NOT-RUN, no orphan --------------

    def test_h_total_timeout_interrupts_the_rest_and_leaves_no_orphan(self):
        """When the total-run budget expires mid-journey, the in-flight suite
        is INTERRUPTED (tree killed), the rest are NOT-RUN, exit is nonzero,
        and the orphaned grandchild is dead."""
        catalog = self._catalog(["fake-hanger", "fake-pass"])
        proc, report = self._run(
            catalog,
            env_extra={"INTEROS_ACCEPTANCE_TOTAL_TIMEOUT": "4"})
        self.assertEqual(proc.returncode, 2,
                         "a total-run timeout must exit 2:\n%s" % proc.stdout)
        self.assertIn("[INTERRUPTED", proc.stdout)
        self.assertIn("[NOT-RUN", proc.stdout)
        integrity = self._integrity(proc.stdout)
        self.assertEqual(integrity["mandatory"], 2)
        self.assertEqual(integrity["interrupted"], 1)
        self.assertEqual(integrity["unrun_mandatory"], 1)
        self.assertEqual(integrity["accounted"], integrity["mandatory"])
        record = self._record(report, "fake-hanger")
        self.assertEqual(record["verdict"], "INTERRUPTED")
        not_run_ids = [item["id"] for item in report["not_run"]]
        self.assertIn("fake-pass", not_run_ids)

        # The orphaned grandchild died with the interrupted tree.
        hold_path = os.path.join(self.root, "hold", "fake-hanger-hold.txt")
        self.assertTrue(os.path.isfile(hold_path),
                        "the grandchild never held its file open")
        with open(os.path.join(record["capture_dir"], "stdout.log"), "r",
                  encoding="utf-8") as handle:
            hanger_out = handle.read()
        gc_pid = None
        for line in hanger_out.splitlines():
            if line.startswith("GC-PID "):
                gc_pid = int(line.split()[1])
        self.assertIsNotNone(gc_pid)
        death = _pid_dead_within(gc_pid, GRANDCHILD_DEATH_BOUND_S)
        self.assertIsNotNone(death,
                             "the grandchild of the INTERRUPTED suite "
                             "(pid=%d) survived; interruption does not kill "
                             "the tree" % gc_pid)

    # -- (i) signal interruption ----------------------------------------------

    def test_i_signal_interruption_writes_the_verdict_and_kills_the_tree(self):
        """SIGINT/SIGBREAK to the lane mid-journey: INTERRUPTED verdict,
        nonzero exit, grandchild dead, nothing orphaned.

        WHY the lane is started in its own process group (POSIX session /
        Windows process group): the interrupt must reach the lane alone, never
        the pytest process running it.
        """
        catalog = self._catalog(["fake-hanger"])
        json_path = os.path.join(self.root, "report_signal.json")
        env = self._env({"INTEROS_ACCEPTANCE_CATALOG": catalog})
        popen_kwargs = {}
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = 0x00000200  # CREATE_NEW_PROCESS_GROUP
            interrupt = signal.CTRL_BREAK_EVENT
        else:
            popen_kwargs["start_new_session"] = True
            interrupt = signal.SIGINT
        lane = subprocess.Popen(
            [sys.executable, RUNNER, "--json", json_path, "--only",
             "fake-hanger"],
            cwd=self.root, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, **popen_kwargs)
        try:
            # Wait until the suite is actually running (the hanger printed its
            # start line into the capture file) so the signal lands mid-journey.
            capture_dir = os.path.join(self.root, "target", "verify",
                                       "qemu_acceptance", "fake-hanger")
            stdout_log = os.path.join(capture_dir, "stdout.log")
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if os.path.isfile(stdout_log):
                    with open(stdout_log, "r", encoding="utf-8",
                              errors="replace") as handle:
                        if "FAKE-HANGER-START" in handle.read():
                            break
                time.sleep(0.2)
            else:
                self.fail("the fake hanger never started within 60s")
            gc_pid = None
            with open(stdout_log, "r", encoding="utf-8",
                      errors="replace") as handle:
                for line in handle.read().splitlines():
                    if line.startswith("GC-PID "):
                        gc_pid = int(line.split()[1])
            self.assertIsNotNone(gc_pid,
                                 "the hanger never reported its grandchild")
            lane.send_signal(interrupt)
            stdout, stderr = lane.communicate(timeout=90)
        finally:
            if lane.poll() is None:
                lane.kill()
                lane.communicate(timeout=30)
        self.assertEqual(lane.returncode, 2,
                         "an interrupted lane must exit 2; stdout:\n%s\n"
                         "stderr:\n%s" % (stdout, stderr))
        self.assertIn("[INTERRUPTED", stdout)
        integrity = self._integrity(stdout)
        self.assertEqual(integrity["interrupted"], 1)
        self.assertEqual(integrity["passed"], 0)
        death = _pid_dead_within(gc_pid, GRANDCHILD_DEATH_BOUND_S)
        self.assertIsNotNone(death,
                             "the grandchild (pid=%d) survived the lane's "
                             "signal interruption" % gc_pid)
        if os.path.exists(json_path):
            with open(json_path, "r", encoding="utf-8") as handle:
                report = json.load(handle)
            self.assertEqual(report["exit_code"], 2)
            record = self._record(report, "fake-hanger")
            self.assertEqual(record["verdict"], "INTERRUPTED")


if __name__ == "__main__":
    unittest.main()