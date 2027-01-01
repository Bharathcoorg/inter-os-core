#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""InterOS Core — the mandatory QEMU acceptance lane.

WHAT THIS RUNNER IS: the only place the 32 mandatory live-QEMU journeys are
run as a gate. It executes the catalogued suites SERIALLY (one guest at a
time), under per-suite budgets above every suite's worst case, with
OS-enforced tree kill (qemu_acceptance/procutil.py) so a cut-off suite can
never orphan a VM or stall the lane on an inherited pipe -- the defect
documented at tests/run_all_contracts.py:40-49, commit 803e50d4.

FAIL CLOSED, IN WRITING:
  * A journey passes only on exit 0 AND every expected artifact present and
    non-empty AND (for suites whose prerequisite-skip exits 0) the prerequisite
    verified in preflight. A suite exiting 0 without its artifacts is FAIL
    (missing artifact), never PASS.
  * A missing prerequisite is BLOCKED (exit 2) naming the producer command;
    the lane never synthesizes an image, an APK, a model, or a module.
  * A skipped, timed-out, interrupted, or unrun mandatory journey NEVER counts
    as passed: the machine-checkable INTEGRITY line closes its arithmetic
    (passed+failed+blocked+timeout+interrupted+unrun_mandatory == mandatory)
    and a non-closing line, or any nonzero unrun/blocked/timeout/interrupted
    count, exits nonzero.
  * Exit codes: 0 = every mandatory PASS; 1 = any mandatory FAILED;
    2 = any BLOCKED/TIMEOUT/INTERRUPTED/NOT-RUN, an incomplete tier subset, or
    an arithmetic/mechanism failure. WHY fail dominates blocked when both
    occur: a real failure is the gate's actionable signal, and the integrity
    line carries every count, so a mixed state is fully visible under exit 1
    rather than hidden under exit 2.

ENVIRONMENT KNOBS (all optional):
  INTEROS_ACCEPTANCE_TOTAL_TIMEOUT   total-run wall-clock budget, seconds
                                     (default 43200 = 12 h). On expiry the
                                     in-flight journey is INTERRUPTED and the
                                     rest are NOT-RUN; exit is 2.
  INTEROS_ACCEPTANCE_KILL_GRACE_S    SIGTERM-to-SIGKILL grace per kill
                                     (default 10). WHY a knob: the integrity
                                     lane drives this runner with fake suites
                                     under second-scale budgets and shrinks
                                     the grace to keep the battery fast; the
                                     production default is the spec's 10 s.
  INTEROS_ACCEPTANCE_CATALOG         path to a fixture catalogue module
                                     defining ENTRIES. WHY this exists: the
                                     integrity lane substitutes a catalogue
                                     whose scripts are fake suites in a temp
                                     dir, and the SAME loader/validator runs,
                                     so the fixture exercises the production
                                     path. Production never sets it.
"""

import argparse
import importlib.util
import json
import os
import platform
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = Path(TESTS_DIR).parent
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

try:
    from qemu_acceptance import manifest as manifest_mod  # noqa: E402
    from qemu_acceptance import procutil  # noqa: E402
except ModuleNotFoundError:
    # WHY this is fatal rather than degraded: the runner without its catalogue
    # or its tree-kill machinery is exactly the shape that orphans VMs. A lane
    # that cannot load its own guarantees must not start.
    print("[FATAL] the qemu_acceptance package (manifest/procutil) could not "
          "be imported from %s" % TESTS_DIR, file=sys.stderr)
    sys.exit(2)

try:
    import model_artifacts  # noqa: E402 - the resolver sits beside this runner
except ModuleNotFoundError:
    # WHY not fatal (run_all_contracts.py:14-22 doctrine): a runner that
    # cannot see the resolver reports every model artifact unavailable, which
    # is the truth about a runner that cannot see them. Model-requiring
    # journeys then report BLOCKED by name instead of launching blind.
    model_artifacts = None

IS_WINDOWS = os.name == "nt"

# Exit-code convention, shared with tests/verify_x86_boot.py:265-269.
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_BLOCKED = 2

DEFAULT_TOTAL_TIMEOUT_S = 43200.0  # 12 h, per the lane spec
DEFAULT_KILL_GRACE_S = 10.0

# WHY a scan cap on image markers: the marker check reads the image to look
# for compiled-in debug-control-plane REPLY markers (never bare verb literals:
# LTO folds those into code, so a verb scan is vacuous -- see
# tools/check_release_image_debug_markers.py:16-19). Boot images are single-
# digit MiB; a file past the cap is not an image this lane can verify a marker
# in, and guessing would be worse than failing closed.
MARKER_SCAN_CAP_BYTES = 256 * 1024 * 1024


# --------------------------------------------------------------------------
# QEMU resolution.
# --------------------------------------------------------------------------

def find_qemu(binary=None):
    """Resolve one QEMU binary under the contract the suites themselves use.

    WHY this is reimplemented here and not imported: the suites' find_qemu
    lives in tests/test_interactive_lifecycle.py, and importing that module
    starts Device Studio's VNC scanout worker at import time (the side effect
    documented at tests/test_interactive_lifecycle.py:33-39). A gate that is
    about to report QEMU unavailable must not start Studio side effects. The
    contract mirrored here is the same one: QEMU_PATH is an authoritative pin
    (run exactly the pinned build), checked first for both naming conventions,
    then PATH, then the standard install locations.
    """
    if binary is None:
        binary = "qemu-system-x86_64.exe" if IS_WINDOWS else "qemu-system-x86_64"
    alt = binary[:-4] if binary.endswith(".exe") else binary + ".exe"
    qemu_path = os.environ.get("QEMU_PATH")
    if qemu_path:
        for name in (binary, alt):
            candidate = os.path.join(qemu_path, name)
            if os.path.exists(candidate):
                return candidate
    for name in (binary, alt):
        found = shutil.which(name)
        if found:
            return found
    candidates = [
        os.path.expanduser(os.path.join("~", "qemu", binary)),
    ]
    if IS_WINDOWS:
        candidates += [
            r"C:\Program Files\qemu\%s" % binary,
            r"C:\qemu\%s" % binary,
        ]
    else:
        candidates += [
            "/usr/bin/%s" % binary,
            "/usr/local/bin/%s" % binary,
            "/opt/homebrew/bin/%s" % binary,
        ]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return None


# --------------------------------------------------------------------------
# Catalogue loading.
# --------------------------------------------------------------------------

class LaneError(RuntimeError):
    """A lane-level defect (bad catalogue, bad knob) that blocks everything."""


def load_catalog():
    """(entries, catalog_base, source) after schema validation.

    WHY catalog_base exists: every path in a catalogue entry (scripts, images,
    expected artifacts, the capture root) resolves against it -- the repo root
    for the production catalogue, the fixture file's directory for an integrity
    fixture. Absolute entry paths pass through untouched. One base, one
    resolution rule, no ambiguity about which tree a run measures.
    """
    fixture = os.environ.get("INTEROS_ACCEPTANCE_CATALOG")
    if fixture:
        fixture_path = Path(fixture).resolve()
        if not fixture_path.is_file():
            raise LaneError(
                "INTEROS_ACCEPTANCE_CATALOG points at %s, which is not a file"
                % fixture)
        spec = importlib.util.spec_from_file_location(
            "qemu_acceptance_fixture_catalog", str(fixture_path))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        entries = getattr(module, "ENTRIES", None)
        if not isinstance(entries, list) or not entries:
            raise LaneError(
                "fixture catalogue %s defines no non-empty ENTRIES list" % fixture)
        manifest_mod.validate(entries)
        return entries, fixture_path.parent, str(fixture_path)
    manifest_mod.validate()
    return list(manifest_mod.ENTRIES), Path(manifest_mod.REPO_ROOT), "package manifest"


def resolve_path(catalog_base, path):
    """One resolution rule for every catalogue path (see load_catalog)."""
    if os.path.isabs(path):
        return path
    return os.path.join(str(catalog_base), path)


def select_entries(entries, tier, only, skip):
    """The mandatory entries a run selects, in catalogue order.

    WHY mandatory-only and cumulative tiers: the gate IS the mandatory
    journeys; environment entries are reported, never launched, so a run's
    exit code never depends on a depot file, a Windows workflow, or a Studio
    import. A tier names the depth of verification and includes every shallower
    tier; a subset is never completion evidence and the runner says so with
    exit 2 (the battery's PARTIAL SUBSET RUN doctrine).
    """
    by_id = {e["id"]: e for e in entries}
    if only:
        unknown = [i for i in only if i not in by_id]
        if unknown:
            raise LaneError("--only names unknown id(s): %s" % ", ".join(unknown))
    if skip:
        unknown = [i for i in skip if i not in by_id]
        if unknown:
            raise LaneError("--skip names unknown id(s): %s" % ", ".join(unknown))
    if tier not in manifest_mod.TIER_ORDER:
        raise LaneError("unknown tier %r" % tier)
    allowed = set(manifest_mod.TIER_ORDER[:manifest_mod.TIER_ORDER.index(tier) + 1])
    only_set = set(only) if only else None
    skip_set = set(skip) if skip else set()
    selected = []
    for entry in entries:
        if entry["class"] != manifest_mod.CLASS_MANDATORY:
            continue
        if entry["tier"] not in allowed:
            continue
        if only_set is not None and entry["id"] not in only_set:
            continue
        if entry["id"] in skip_set:
            continue
        selected.append(entry)
    return selected


# --------------------------------------------------------------------------
# Preflight.
# --------------------------------------------------------------------------

def check_image_marker(path, marker):
    """(ok, note) for a required byte inside an image."""
    size = os.path.getsize(path)
    if size > MARKER_SCAN_CAP_BYTES:
        return False, ("image %s is %d bytes, past the %d-byte marker-scan "
                       "cap; the marker cannot be verified"
                       % (path, size, MARKER_SCAN_CAP_BYTES))
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return False, "image %s could not be read for the marker scan: %s" % (path, exc)
    if marker.encode("utf-8") in data:
        return True, "marker %r present" % marker
    return False, ("image %s does not carry the required marker %r"
                   % (path, marker))


def preflight_entry(entry, catalog_base):
    """(problems, info) for one entry's requires; a problem names its producer.

    WHY preflight is per-entry and before launch: the lane's doctrine is
    verify-and-name, never synthesize. A missing QEMU, image, APK, model, or
    module is a BLOCKED verdict that names the command which would produce it,
    reported BEFORE any guest is launched -- not a skip discovered halfway
    through a journey, and never a fabricated pass.
    """
    problems = []
    info = {}
    for require in entry["requires"]:
        kind = require["kind"]
        producer = require.get("producer", "<unnamed>")
        if kind == "qemu":
            binary = require["binary"]
            resolved = find_qemu(binary)
            if resolved is None:
                problems.append(
                    "QEMU executable unavailable: %s was not found on PATH, "
                    "under QEMU_PATH, or in the standard install locations. "
                    "Producer: %s" % (binary, producer))
            else:
                info["qemu:" + binary] = resolved
        elif kind == "image":
            path = resolve_path(catalog_base, require["path"])
            if not os.path.exists(path):
                problems.append("Required image missing: %s. Producer: %s"
                                % (require["path"], producer))
            elif os.path.getsize(path) == 0:
                problems.append("Required image is empty (0 bytes): %s. "
                                "Producer: %s" % (require["path"], producer))
            else:
                info["image:" + require["path"]] = path
                marker = require.get("marker")
                if marker:
                    ok, note = check_image_marker(path, marker)
                    if not ok:
                        problems.append("%s. Producer: %s" % (note, producer))
                    else:
                        info["marker:" + os.path.basename(path)] = note
        elif kind == "python-module":
            name = require["name"]
            try:
                spec = importlib.util.find_spec(name)
            except (ImportError, ValueError):
                spec = None
            if spec is None:
                problems.append(
                    "Python module '%s' is unavailable on this interpreter "
                    "(%s). Producer: %s" % (name, sys.executable, producer))
            else:
                info["module:" + name] = "present"
        elif kind == "apk":
            path = resolve_path(catalog_base, require["path"])
            if not os.path.exists(path):
                problems.append("APK fixture missing: %s. Producer: %s"
                                % (require["path"], producer))
            elif os.path.getsize(path) == 0:
                problems.append("APK fixture is empty (0 bytes): %s. "
                                "Producer: %s" % (require["path"], producer))
            else:
                info["apk:" + require["path"]] = path
        elif kind == "model":
            name = require["name"]
            if model_artifacts is None:
                problems.append(
                    "Model artifact %s could not be looked up: this runner "
                    "cannot import the artifact resolver "
                    "(tests/model_artifacts.py), so it claims no artifact at "
                    "all. Producer: %s" % (name, producer))
            else:
                try:
                    resolved = model_artifacts.resolve(name)
                    info["model:" + name] = str(resolved)
                except model_artifacts.ArtifactMissing:
                    problems.append(
                        "Model artifact absent: %s is not on this host. The "
                        "lane does not synthesize a substitute; the "
                        "prerequisite-skip of a suite that exits 0 without it "
                        "would never count as a pass. Producer: %s"
                        % (name, producer))
        else:  # pragma: no cover - validate() rejects unknown kinds first
            problems.append("unknown require kind %r" % kind)
    return problems, info


# --------------------------------------------------------------------------
# Verdicts.
# --------------------------------------------------------------------------

def decide_exited(entry, exit_code, catalog_base, prereqs_verified):
    """(verdict, reason) for a suite that exited on its own.

    WHY exit 2 is BLOCKED and not FAIL: across this tree, exit 2 is the
    established "prerequisite unavailable" convention (tests/verify_x86_boot.py,
    tests/qemu/test_real_apk_acceptance.py, tests/test_ring3_fault_containment.py,
    tests/test_qemu_audio.py). Mapping it to BLOCKED keeps that convention;
    the suite's captured stdout carries the detail either way.
    """
    if exit_code == 2:
        return "BLOCKED", ("suite exited 2 (its prerequisite-unavailable "
                           "convention); see the captured stdout.log")
    if exit_code != 0:
        signal_note = " (killed by signal)" if exit_code < 0 else ""
        return "FAIL", "suite exited %d%s" % (exit_code, signal_note)
    missing = []
    present = 0
    for rel in entry["expected_artifacts"]:
        path = resolve_path(catalog_base, rel)
        if not os.path.exists(path):
            missing.append(rel + " (absent)")
        elif os.path.getsize(path) == 0:
            missing.append(rel + " (empty)")
        else:
            present += 1
    if missing:
        # WHY a missing artifact is FAIL and never PASS: an exit code is a
        # claim; the artifacts are the evidence. A suite that exits 0 without
        # the evidence it is catalogued to produce has not proven anything,
        # and counting it would be the fabrication doctrine inverted.
        return "FAIL", ("suite exited 0 but expected artifact(s) missing or "
                        "empty: %s" % ", ".join(missing))
    if not prereqs_verified:
        return "FAIL", ("suite exited 0 but its prerequisite was not verified "
                        "in preflight; a prerequisite-skip may never count as "
                        "a pass")
    return "PASS", ("exit 0; %d/%d expected artifacts present and non-empty"
                    % (present, len(entry["expected_artifacts"])))


def write_command_txt(capture_dir, entry, cmd, catalog_base, launch, timeout_s, tier):
    """The run's own record: argv, cwd, env, host, and how the tree was held.

    WHY stdio_mode/job_object/pgid are recorded here: L1 (stdio-to-files) and
    L2 (OS tree kill) are the guarantees the lane makes, and a guarantee that
    cannot be read back from the run's artifacts is a guarantee nobody can
    audit. The integrity lane asserts on these fields directly.
    """
    record = {
        "test_id": entry["id"],
        "script": entry["script"],
        "argv": cmd,
        "cwd": str(catalog_base),
        "env": dict(launch.env) if launch.env else {},
        "host": {
            "node": platform.node(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "platform": sys.platform,
        },
        "pid": launch.pid,
        "pgid": launch.pgid,
        "job_object": bool(launch.job_object),
        "stdio_mode": launch.stdio_mode,
        "stdout_log": launch.stdout_path,
        "stderr_log": launch.stderr_path,
        "timeout_s": timeout_s,
        "tier": tier,
        "launched_at": datetime.now(timezone.utc).isoformat(),
    }
    path = os.path.join(capture_dir, "command.txt")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, default=str)
        handle.write("\n")
    return path


def write_exit_code_txt(capture_dir, outcome, exit_code):
    path = os.path.join(capture_dir, "exit_code.txt")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("outcome=%s\n" % outcome)
        handle.write("exit_code=%s\n" % (exit_code if exit_code is not None else "killed"))
    return path


def capture_complete(capture_dir):
    """Whether all four capture files exist (the artifacts_captured census)."""
    names = ("stdout.log", "stderr.log", "exit_code.txt", "command.txt")
    return all(os.path.isfile(os.path.join(capture_dir, name)) for name in names)


# --------------------------------------------------------------------------
# The lane.
# --------------------------------------------------------------------------

def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="InterOS Core mandatory QEMU acceptance lane (fail-closed).")
    parser.add_argument("--tier", choices=list(manifest_mod.TIER_ORDER),
                        default=manifest_mod.TIER_FULL,
                        help="verification depth; cumulative (full = everything)")
    parser.add_argument("--only", default=None,
                        help="comma-separated catalogue ids to run (subset)")
    parser.add_argument("--skip", default=None,
                        help="comma-separated catalogue ids to skip (subset)")
    parser.add_argument("--dry-run", action="store_true",
                        help="load and validate the catalogue, print the "
                             "classification, launch nothing")
    parser.add_argument("--json", default=None, metavar="PATH",
                        help="write the machine-readable report to PATH")
    return parser


def split_ids(value):
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def print_catalog(entries, catalog_base, source, tier):
    print("Catalogue: %s (base %s)" % (source, catalog_base))
    print("Classification: %d entries = %d mandatory (the gate) + %d environment "
          "(reported, never launched), %d deferred"
          % (len(entries),
             sum(1 for e in entries if e["class"] == manifest_mod.CLASS_MANDATORY),
             sum(1 for e in entries if e["class"] == manifest_mod.CLASS_ENVIRONMENT),
             sum(1 for e in entries if e["deferred"])))
    for entry in entries:
        requires = ", ".join(
            ("%s:%s" % (r["kind"], r.get("binary") or r.get("path")
                        or r.get("name") or r.get("module") or "?"))
            for r in entry["requires"]) or "none"
        print("  [%s|%s|%ss] %s" % (entry["class"], entry["tier"],
                                    entry["timeout_s"], entry["id"]))
        print("      <- %s" % entry["script"])
        print("      requires: %s" % requires)
        if entry["expected_artifacts"]:
            print("      evidence: %s" % ", ".join(entry["expected_artifacts"]))
        if entry["deferred"]:
            print("      DEFERRED: %s" % entry["why"].split(". ")[0])
    selected = select_entries(entries, tier, None, None)
    print("Tier '%s' selects %d mandatory journeys: %s"
          % (tier, len(selected), ", ".join(e["id"] for e in selected)))


def _env_float(name, default):
    """One knob, parsed fail-closed: a malformed budget is a lane defect."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        raise LaneError("%s must be a number of seconds, got %r" % (name, raw))


def run_lane(args):
    entries, catalog_base, source = load_catalog()
    total_budget = _env_float("INTEROS_ACCEPTANCE_TOTAL_TIMEOUT",
                              DEFAULT_TOTAL_TIMEOUT_S)
    if total_budget <= 0:
        raise LaneError("INTEROS_ACCEPTANCE_TOTAL_TIMEOUT must be positive")
    grace_s = _env_float("INTEROS_ACCEPTANCE_KILL_GRACE_S", DEFAULT_KILL_GRACE_S)
    if grace_s < 0:
        raise LaneError("INTEROS_ACCEPTANCE_KILL_GRACE_S must not be negative")

    if args.dry_run:
        print_catalog(entries, catalog_base, source, args.tier)
        print("\nDRY RUN: catalogue loaded and validated; no journey was "
              "launched and nothing was verified.")
        return EXIT_PASS, {"dry_run": True, "entries": entries,
                           "catalog_base": str(catalog_base), "source": source}

    selected = select_entries(entries, args.tier, split_ids(args.only),
                              split_ids(args.skip))
    selected_ids = [e["id"] for e in selected]
    mandatory_total = sum(1 for e in entries
                          if e["class"] == manifest_mod.CLASS_MANDATORY)
    environment_total = sum(1 for e in entries
                            if e["class"] == manifest_mod.CLASS_ENVIRONMENT)
    deferred_total = sum(1 for e in entries if e["deferred"])
    optional_total = sum(1 for e in entries
                         if e["class"] != manifest_mod.CLASS_MANDATORY)
    environment_ids = [e["id"] for e in entries
                       if e["class"] == manifest_mod.CLASS_ENVIRONMENT]

    capture_root = os.path.join(str(catalog_base), "target", "verify",
                                "qemu_acceptance")
    print("QEMU acceptance lane: tier=%s selected=%d/%d mandatory "
          "total_budget=%.0fs kill_grace=%.1fs"
          % (args.tier, len(selected), mandatory_total, total_budget, grace_s))
    print("Catalogue: %s | capture root: %s" % (source, capture_root))
    if environment_ids:
        print("Environment entries (reported, never launched): %s"
              % ", ".join(environment_ids))

    interrupted = {"flag": False, "signum": None}

    def _on_signal(signum, _frame):
        # WHY flag-only: see procutil.install_signal_handlers. The wait loop
        # notices within 100 ms, kills the tree through the normal path, writes
        # the INTERRUPTED verdict, and the finally-block is the guarantee.
        interrupted["flag"] = True
        interrupted["signum"] = signum

    procutil.install_signal_handlers(_on_signal)

    results = []
    not_run = []
    shutdown_survivors = []
    t0 = time.monotonic()
    total_deadline = t0 + total_budget
    exit_code = EXIT_BLOCKED

    try:
        for index, entry in enumerate(selected):
            if interrupted["flag"]:
                not_run.extend(
                    (e["id"], "interrupted (signal %s)" % interrupted["signum"])
                    for e in selected[index:])
                break
            if time.monotonic() >= total_deadline:
                not_run.extend((e["id"], "total-run-timeout")
                               for e in selected[index:])
                break

            entry_id = entry["id"]
            capture_dir = os.path.join(capture_root, entry_id)
            timeout_s = float(entry["timeout_s"])

            problems, info = preflight_entry(entry, catalog_base)
            if problems:
                for problem in problems:
                    print("[BLOCKED ] %s | %s" % (entry_id, problem))
                results.append({
                    "id": entry_id, "script": entry["script"], "verdict": "BLOCKED",
                    "launched": False, "preflight_problems": problems,
                    "preflight_info": info, "reason": "; ".join(problems),
                })
                continue

            # WHY the script path is resolved here and not left relative: the
            # invocation template carries the catalogue's path spelling, and
            # every catalogue path resolves against catalog_base (absolute
            # paths pass through). Launching on a relative path would make the
            # journey depend on the lane's own cwd -- the suite's ROOT is
            # derived from __file__, but its argv should not be a second
            # source of truth about where the tree is.
            cmd = [sys.executable] + [
                resolve_path(catalog_base, part) if part.endswith(".py")
                else part.replace("{python}", sys.executable)
                for part in entry["invocation"][1:]
            ]
            env = dict(os.environ)
            env.update(entry.get("env", {}))

            print("[RUN     ] %s <- %s | tier=%s budget=%.0fs"
                  % (entry_id, entry["script"], entry["tier"], timeout_s))
            try:
                launch = procutil.launch_suite(
                    entry_id, cmd, str(catalog_base), env, capture_dir)
            except procutil.LaunchError as exc:
                # WHY BLOCKED: the lane could not guarantee its tree-kill
                # contract, so it refuses to run this journey rather than run
                # it and risk the orphan defect.
                print("[BLOCKED ] %s | launch mechanism unavailable: %s"
                      % (entry_id, exc))
                results.append({
                    "id": entry_id, "script": entry["script"], "verdict": "BLOCKED",
                    "launched": False, "reason": str(exc),
                })
                continue
            except OSError as exc:
                print("[BLOCKED ] %s | launch failed: %s" % (entry_id, exc))
                results.append({
                    "id": entry_id, "script": entry["script"], "verdict": "BLOCKED",
                    "launched": False, "reason": "launch failed: %s" % exc,
                })
                continue

            write_command_txt(capture_dir, entry, cmd, catalog_base, launch,
                              timeout_s, entry["tier"])
            outcome, elapsed = procutil.wait_outcome(
                launch, timeout_s, total_deadline, interrupted)

            survivors = []
            observed_exit = None
            if outcome == "exited":
                observed_exit = launch.proc.poll()
                # L3 sweep even on exit 0: an orphaned QEMU grandchild after a
                # "passed" suite is a fact the verdict must name.
                survivors = procutil.finish(launch)
                verdict, reason = decide_exited(
                    entry, observed_exit, catalog_base,
                    prereqs_verified=not problems)
            else:
                survivors = procutil.terminate_tree(launch, grace_s)
                if outcome == "timeout":
                    verdict = "TIMEOUT"
                    reason = ("journey exceeded its %.0fs budget; tree killed, "
                              "artifacts intact" % timeout_s)
                elif outcome == "total-expired":
                    verdict = "INTERRUPTED"
                    reason = "total-run budget (%.0fs) expired mid-journey" % total_budget
                else:
                    verdict = "INTERRUPTED"
                    reason = "lane interrupted (signal %s)" % interrupted["signum"]
            write_exit_code_txt(capture_dir, outcome, observed_exit)

            # WHY named here: an orphan found after a suite ended -- or a
            # stubborn survivor after a kill -- is a fact about this host the
            # verdict must carry, per the L3 sweep contract.
            survivor_names = ["pid=%s name=%s (%s)" % (s.pid, s.name, s.status)
                              for s in survivors]
            record = {
                "id": entry_id, "script": entry["script"], "verdict": verdict,
                "launched": True, "outcome": outcome,
                "exit_code": observed_exit, "reason": reason,
                "timeout_s": timeout_s, "duration_s": round(elapsed, 2),
                "preflight_problems": problems, "preflight_info": info,
                "capture_dir": capture_dir,
                "survivors": survivor_names,
                "stdio_mode": launch.stdio_mode,
                "job_object": bool(launch.job_object),
                "pgid": launch.pgid,
            }
            results.append(record)
            line = "[%s] %s | exit=%s | %s | duration=%.1fs | capture=%s" % (
                verdict.ljust(7), entry_id,
                observed_exit if observed_exit is not None else "killed",
                reason, elapsed, capture_dir)
            if survivor_names:
                line += " | survivors: %s" % "; ".join(survivor_names)
            print(line)
            if verdict == "INTERRUPTED":
                # An interruption stops the lane: the remaining journeys are
                # NOT-RUN, counted, and never passed over in silence.
                not_run.extend((e["id"], "interrupted (signal %s)"
                                % interrupted["signum"])
                               for e in selected[index + 1:])
                break

        # Mandatory journeys the selection excluded are unrun by definition:
        # a subset is never completion evidence, and NOT-RUN is counted, not
        # dropped (the battery's PARTIAL SUBSET RUN doctrine).
        unrun_from_selection = mandatory_total - len(selected)
        if unrun_from_selection > 0:
            selected_set = set(selected_ids)
            for entry in entries:
                if (entry["class"] == manifest_mod.CLASS_MANDATORY
                        and entry["id"] not in selected_set):
                    not_run.append((entry["id"], "not in tier/only/skip selection"))
    finally:
        # WHY the finally-block: the lane can end by exception, by signal, or
        # by an early verdict; whatever is alive at that moment must die with
        # its tree, or the VM outlives the lane and inherits nobody's pipes.
        try:
            shutdown_survivors = procutil.shutdown_all(grace_s)
        except Exception as exc:  # pragma: no cover - last-resort guard
            shutdown_survivors = []
            print("[WARN] shutdown_all raised: %s" % exc, file=sys.stderr)
        if shutdown_survivors:
            print("[WARN] processes survived lane shutdown: %s"
                  % "; ".join("pid=%s name=%s (%s)" % (s.pid, s.name, s.status)
                              for s in shutdown_survivors), file=sys.stderr)

        # WHY printed here and not only in the JSON: a journey that was never
        # run is the loudest fact a gate can have, and it must be visible on
        # the same stream as the verdict, not only in a report file.
        for not_run_id, not_run_reason in not_run:
            print("[NOT-RUN ] %s | %s" % (not_run_id, not_run_reason))

        verdict_counts = {"PASS": 0, "FAIL": 0, "BLOCKED": 0, "TIMEOUT": 0,
                          "INTERRUPTED": 0}
        for record in results:
            verdict = record["verdict"]
            if verdict in verdict_counts:
                verdict_counts[verdict] += 1
        unrun_mandatory = mandatory_total - sum(verdict_counts.values())
        accounted = sum(verdict_counts.values()) + unrun_mandatory
        artifacts_captured = sum(
            1 for record in results
            if record.get("launched")
            and capture_complete(record.get("capture_dir", "")))

        integrity = {
            "mandatory": mandatory_total,
            "passed": verdict_counts["PASS"],
            "failed": verdict_counts["FAIL"],
            "blocked": verdict_counts["BLOCKED"],
            "timeout": verdict_counts["TIMEOUT"],
            "interrupted": verdict_counts["INTERRUPTED"],
            "optional": optional_total,
            "environment": environment_total,
            "deferred": deferred_total,
            "unrun_mandatory": unrun_mandatory,
            "accounted": accounted,
            "artifacts_captured": artifacts_captured,
        }
        print("\nACCEPTANCE INTEGRITY: mandatory=%(mandatory)d "
              "passed=%(passed)d failed=%(failed)d blocked=%(blocked)d "
              "timeout=%(timeout)d interrupted=%(interrupted)d "
              "optional=%(optional)d environment=%(environment)d "
              "deferred=%(deferred)d unrun_mandatory=%(unrun_mandatory)d "
              "accounted=%(accounted)d artifacts_captured=%(artifacts_captured)d"
              % integrity)

        if mandatory_total == 0:
            print("\nERROR: the catalogue contains no mandatory journeys; an "
                  "empty gate is not a passing gate.", file=sys.stderr)
            exit_code = EXIT_BLOCKED
        elif accounted != mandatory_total:
            # WHY fatal: the arithmetic not closing means the runner lost track
            # of a journey -- the exact shape of the silent-shrinkage defect
            # this lane exists to prevent.
            print("\nERROR: integrity arithmetic does not close: accounted=%d "
                  "but mandatory=%d" % (accounted, mandatory_total),
                  file=sys.stderr)
            exit_code = EXIT_BLOCKED
        elif verdict_counts["FAIL"] > 0:
            print("\nLane exit 1: %d mandatory journey(s) FAILED (see the "
                  "[FAIL] lines and the captured artifacts)."
                  % verdict_counts["FAIL"])
            exit_code = EXIT_FAIL
        elif (verdict_counts["BLOCKED"] + verdict_counts["TIMEOUT"]
                + verdict_counts["INTERRUPTED"] + unrun_mandatory) > 0:
            print("\nLane exit 2: blocked=%d timeout=%d interrupted=%d "
                  "unrun_mandatory=%d -- the gate did not complete; a subset "
                  "or an interrupted run is never completion evidence."
                  % (verdict_counts["BLOCKED"], verdict_counts["TIMEOUT"],
                     verdict_counts["INTERRUPTED"], unrun_mandatory))
            exit_code = EXIT_BLOCKED
        elif verdict_counts["PASS"] == mandatory_total:
            print("\nLane exit 0: all %d mandatory journeys passed with their "
                  "evidence present." % mandatory_total)
            exit_code = EXIT_PASS
        else:
            exit_code = EXIT_BLOCKED

        if args.json:
            report = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "catalog_source": source,
                "catalog_base": str(catalog_base),
                "tier": args.tier,
                "only": split_ids(args.only),
                "skip": split_ids(args.skip),
                "selected": selected_ids,
                "total_budget_s": total_budget,
                "kill_grace_s": grace_s,
                "host": {"node": platform.node(), "system": platform.system(),
                         "release": platform.release(),
                         "python": sys.version.split()[0]},
                "results": results,
                "not_run": [{"id": i, "reason": r} for i, r in not_run],
                "shutdown_survivors": [
                    {"pid": s.pid, "name": s.name, "status": s.status}
                    for s in shutdown_survivors],
                "integrity": integrity,
                "exit_code": exit_code,
            }
            try:
                os.makedirs(os.path.dirname(os.path.abspath(args.json)),
                            exist_ok=True)
                with open(args.json, "w", encoding="utf-8") as handle:
                    json.dump(report, handle, indent=2, default=str)
                    handle.write("\n")
            except OSError as exc:
                print("[WARN] the JSON report could not be written to %s: %s"
                      % (args.json, exc), file=sys.stderr)
    return exit_code, {"results": results, "not_run": not_run,
                       "integrity": None}


def main():
    args = build_arg_parser().parse_args()
    try:
        exit_code, _ = run_lane(args)
    except LaneError as exc:
        print("[FATAL] %s" % exc, file=sys.stderr)
        exit_code = EXIT_BLOCKED
    except Exception as exc:
        # WHY exit 2 and not Python's default 1: an unexpected defect in the
        # lane itself is "the gate did not complete", the same family as
        # BLOCKED/TIMEOUT -- never the "a journey FAILED" meaning of 1. The
        # finally-block inside run_lane has already printed whatever partial
        # integrity line the run reached before dying.
        import traceback
        print("[FATAL] unexpected lane defect: %r" % exc, file=sys.stderr)
        traceback.print_exc()
        exit_code = EXIT_BLOCKED
    sys.exit(exit_code)


if __name__ == "__main__":
    main()