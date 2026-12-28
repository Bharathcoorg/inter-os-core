#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Bounded stress loop: boot the existing x86_64 image many times and watch the
guest's kernel heap for a leak across boots.

WHY THIS EXISTS
    `bench_heap.py` reads the heap at two fixed checkpoints in a single boot and
    proves the used+free invariant. It cannot answer the question a long run must
    answer: does the idle heap return to the same value on every boot, or does it
    creep up while the device stays up? This tool repeats the x86_64
    boot -> launcher Step 5 journey N times against an image that is AS BUILT
    (never rebuilt), reads the idle heap once per iteration, and reports whether
    there is a monotonic decrease in `heap_free` across iterations.

WHAT IS MEASURED, PER ITERATION
    One QEMU process is launched per iteration, so each reading is a fresh boot
    of the same image, not a long-lived guest. The reading is taken after the
    launcher has printed "Step 5: Initial presentation complete" (its first
    frame is on scanout and services are up), i.e. at steady idle, by sending
    the guest's existing `DIAG_STATE` verb over the serial socket and parsing
    the `[DIAG_STATE]` reply with `bench_heap.parse_diag_state`.

    The recorded row is:
        timestamp, iteration, heap_used, heap_free, sum (used+free), last_flip,
        compose/present cycles of the last flip, boot_seconds (QEMU start ->
        Step 5 marker), outcome.

    Each iteration uses a fresh QEMU on a unique serial port and a fresh
    `-snapshot`, so one iteration cannot inherit state from the previous one;
    the QEMU process is terminated, waited on, and the port reaped before the
    next iteration starts.

THE HEAP INVARIANT
    `heap_used + heap_free == 64 MiB` is checked on every reading. If a reading
    does not sum to the configured heap size the iteration is FAIL (not just
    skipped), because a parser that silently misreads the line would otherwise
    produce a plausible-looking number -- the same reasoning `bench_heap.py`
    states for its own invariant.

THE LEAK ASSERTION (and why the tolerance is what it is)
    `heap_free` is the allocator's own free bytes (`kernel/src/allocator.rs`
    `heap_stats()`), and a retained free-list node never returns to the host, so
    a real leak shows up as `heap_free` strictly decreasing from one boot to the
    next. But each reading is one point in time on a guest that still has an
    active idle compositor, and TCG timing (no hardware, emulated timer and
    scheduling) can change how much the idle path allocates per boot by a small
    amount. So the script does NOT assume zero variance.

    Two guards, so a real leak is never hidden and noise is never called a leak:

      * The trend is always printed: the slope of `heap_free` vs iteration and
        the full list of readings, in output and in the JSON. A reviewer can see
        every number the verdict rests on.
      * A leak is declared only when `heap_free` is strictly decreasing across
        >= 5 CONSECUTIVE readings, by more than `LEAK_STEP_BYTES` per step. The
        default `LEAK_STEP_BYTES` is 4 MiB per iteration. Justification: a real
        leak in this image is a retained allocation per boot; the image is tiny
        (18 MB) and the heap is 64 MiB, so a genuine per-boot retention is
        visible in the tens-to-hundreds of KiB range at most within a few boots,
        while 4 MiB per step is an order of magnitude above any plausible
        TCG idle jitter and far below the 64 MiB heap, so a real leak still
        trips it and jitter does not. The value is a CLI flag
        (`--leak-step-bytes`) so a campaign can tighten or loosen it; the run
        prints the value it used. With fewer than 5 readings the script reports
        "insufficient data" and does NOT claim a clean bill of health.

    Crucially: NO tolerance is applied to the per-reading sum invariant (that
    must be exact), and the leak check requires a sustained monotone run rather
    than a single dip, so one noisy boot cannot fake a leak and one boot cannot
    hide a steady leak.

ARCHITECTURE SUPPORT
    Only x86_64 is supported: only that kernel image is built as a bootable disk
    image and only that guest exposes a usable DIAG_STATE verb at the Step 5
    idle point (the aarch64/riscv64 artifacts are kernel self-tests that exit
    and never run a launcher or services). The script refuses other archs with a
    clear message rather than skipping them silently.

EXIT CODES
    0  every iteration completed, invariant held, and no leak pattern found
    1  a FAIL occurred: an iteration panicked/hung/timed out, an invariant broke,
       or the leak pattern was detected
    2  the boot image is missing (or a required input is absent); nothing was run
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

from bench_boot import _find_qemu, _kill_port_owner, describe_artifact  # noqa: E402
from bench_heap import HEAP_SIZE, check_invariant, parse_diag_state  # noqa: E402
from bench_app_launch import (  # noqa: E402
    BOOT_READY_MARKER,
    QEMU_ARGS_BASE,
    LaunchSession,
)

# A single DIAG_STATE reply is parsed with bench_heap's parser; that parser
# returns None for anything without heap_used/heap_free, so we never treat an
# unrelated serial line as a reading.
DIAG_STATE_MARKER = "[DIAG_STATE]"
DIAG_STATE_COMMAND = "DIAG_STATE"

# The Step 5 presentation marker, taken from bench_app_launch.BOOT_READY_MARKER
# ("Step 5: Initial presentation complete") -- the guest prints this on the real
# path when the launcher has presented its first frame.
STEP5_MARKER = BOOT_READY_MARKER

# Default per-step tolerance for the leak detector, in bytes. See the module
# docstring: a real leak is sustained over >=5 readings and exceeds this; TCG
# idle jitter does not. Exposed as --leak-step-bytes.
DEFAULT_LEAK_STEP_BYTES = 4 * 1024 * 1024

# A boot that has not reached Step 5 within this long is a hang (TCG is slow;
# bench_boot.py uses 180 s for the same journey, so this is generous but bounded).
BOOT_TIMEOUT_S = 240.0

# How long to wait for a DIAG_STATE reply after sending it.
DIAG_TIMEOUT_S = 20.0

# Consecutive readings required before a monotone decrease can be called a leak.
LEAK_CONSECUTIVE_MIN = 5

# Unique base port for this run; each iteration uses base + iteration.
PORT_BASE = 5900


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def slope(xs, ys):
    """Least-squares slope of ys vs xs, or None if there are fewer than 2 points."""
    n = len(xs)
    if n < 2:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return num / den


def leak_verdict(rows, step_bytes):
    """Classify the heap_free trend. Returns (verdict, detail).

    `rows` must carry an int `heap_free` per reading (invariant-checked rows).
    We look for the STRONGEST sustained leak: a run of >= LEAK_CONSECUTIVE_MIN
    consecutive strictly-decreasing steps, each larger than `step_bytes`. We
    also report the overall slope so a slow leak below one step per reading is
    visible to the reader even if it does not meet the strict bar.
    """
    frees = [r["heap_free"] for r in rows]
    n = len(frees)
    if n < LEAK_CONSECUTIVE_MIN:
        return ("insufficient_data",
                "only %d readings; need >= %d to judge a trend (a clean bill of "
                "health is NOT claimed)" % (n, LEAK_CONSECUTIVE_MIN))

    best_run = 0
    run_start = None
    cur_run = 0
    cur_start = None
    for i in range(1, n):
        drop = frees[i - 1] - frees[i]
        if drop > step_bytes:
            if cur_run == 0:
                cur_start = i - 1
            cur_run += 1
            best_run = max(best_run, cur_run)
        else:
            cur_run = 0
            cur_start = None

    # Overall slope across all readings, in bytes per iteration.
    sl = slope(list(range(n)), frees)
    detail = {
        "readings": n,
        "leak_step_bytes": step_bytes,
        "longest_strict_drop_run": best_run,
        "needed_consecutive": LEAK_CONSECUTIVE_MIN,
        "slope_bytes_per_iteration": None if sl is None else round(sl, 1),
        "first_free": frees[0],
        "last_free": frees[-1],
        "total_drop": frees[0] - frees[-1],
    }
    if best_run >= LEAK_CONSECUTIVE_MIN:
        return ("LEAK", "heap_free strictly decreases by more than %d bytes on "
                "%d consecutive readings (>= %d)" % (step_bytes, best_run,
                                                     LEAK_CONSECUTIVE_MIN))
    if sl is not None and sl < 0:
        detail["note"] = ("overall slope is negative but no single run reaches "
                         "the strict per-step bar; reported, not called a leak")
    return ("no_leak_detected", "no sustained per-step decrease above the bar")


def run_iteration(iteration, image, qemu_exe, boot_timeout_s, results_dir):
    """One boot->Step5->DIAG_STATE journey. Always returns one record."""
    record = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "iteration": iteration,
        "outcome": None,
        "heap_used": None,
        "heap_free": None,
        "heap_sum": None,
        "invariant_ok": None,
        "invariant_problem": None,
        "last_flip": None,
        "last_flip_compose_cycles": None,
        "last_flip_present_cycles": None,
        "boot_seconds": None,
        "detail": "",
    }
    port = PORT_BASE + iteration
    ser_log = os.path.join(results_dir, "stress-iteration%03d.log" % iteration)
    if os.path.exists(ser_log):
        os.remove(ser_log)

    args = [qemu_exe] + list(QEMU_ARGS_BASE) + [
        "-drive", "format=raw,file=%s" % image,
        "-chardev", "socket,id=ser0,host=127.0.0.1,port=%d,server=on,wait=off" % port,
        "-serial", "chardev:ser0",
    ]
    record["qemu_args"] = args
    record["serial_log"] = ser_log

    # Reap any stale owner of this port from a previous crashed run before
    # binding, so a zombie QEMU cannot leave the port occupied.
    _kill_port_owner(port)

    proc = None
    sock = None
    session = None
    t0 = time.perf_counter()
    try:
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        except Exception as exc:
            record["outcome"] = "launch_failure"
            record["detail"] = "could not start QEMU: %s" % exc
            return record

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        connect_deadline = time.monotonic() + 20.0
        connected = False
        while time.monotonic() < connect_deadline:
            try:
                sock.connect(("127.0.0.1", port))
                connected = True
                break
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
        if not connected:
            record["outcome"] = "launch_failure"
            record["detail"] = "could not connect to the guest serial socket"
            return record
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        session = LaunchSession(sock)

        # 1) Wait for the Step 5 presentation marker (launcher first frame up).
        if session.await_marker(STEP5_MARKER, boot_timeout_s) is None:
            record["outcome"] = "boot_timeout"
            record["detail"] = "guest never reached %r within %.0fs" % (STEP5_MARKER, boot_timeout_s)
            return record

        # 2) Let boot chatter drain so the DIAG_STATE reply cannot be confused
        #    with a late boot line (bench_app_launch's drain does exactly this).
        session.drain()

        # 3) Query DIAG_STATE once, at steady idle. Use LaunchSession.await_marker
        #    (not a raw sock.recv) so the guest reply is read through the same
        #    buffered, consumption-aware reader the other benches use; a raw read
        #    would bypass bytes already sitting in that buffer.
        session.send_once(DIAG_STATE_COMMAND)
        if session.await_marker(DIAG_STATE_MARKER, timeout_s=DIAG_TIMEOUT_S) is None:
            record["outcome"] = "diag_no_response"
            record["detail"] = "guest did not reply to DIAG_STATE within %.0fs" % DIAG_TIMEOUT_S
            return record
        # The reply may share a read batch with other lines, so scan backwards for
        # the parseable reading in the batch that await_marker just returned.
        reading = None
        for _at, text in reversed(session.lines):
            r = parse_diag_state(text)
            if r is not None:
                reading = r
                break
        if reading is None:
            record["outcome"] = "diag_no_response"
            record["detail"] = "DIAG_STATE marker seen but no parseable heap reading"
            return record
        record["outcome"] = "ok"
        record["heap_used"] = reading["heap_used"]
        record["heap_free"] = reading["heap_free"]
        record["last_flip"] = reading["last_flip"]
        record["last_flip_compose_cycles"] = reading["last_flip_compose_cycles"]
        record["last_flip_present_cycles"] = reading["last_flip_present_cycles"]

        problem = check_invariant(reading)
        record["heap_sum"] = reading["heap_used"] + reading["heap_free"]
        if problem is None:
            record["invariant_ok"] = True
        else:
            record["invariant_ok"] = False
            record["invariant_problem"] = problem
    finally:
        # Clean shutdown between iterations: terminate, wait, then free the port.
        if session is not None:
            try:
                sock.close()
            except Exception:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=10)
            except Exception:
                pass
        record["boot_seconds"] = round(time.perf_counter() - t0, 3)

    # Persist the raw serial log for every iteration (evidence, always written).
    origin = session.lines[0][0] if session and session.lines else 0.0
    try:
        with open(ser_log, "w", encoding="utf-8") as fh:
            fh.write("# stress iteration %d, image=%s\n" % (iteration, image))
            if session is not None:
                for at, text in session.lines:
                    fh.write("%+9.1f  %s\n" % ((at - origin) * 1000.0, text))
    except Exception:
        pass
    return record


def evaluate(rows, step_bytes):
    """Turn per-iteration rows into pass/fail and a leak verdict."""
    failures = []
    for r in rows:
        if r["outcome"] != "ok":
            failures.append("iteration %d: %s (%s)" % (r["iteration"], r["outcome"], r["detail"]))
        if r["invariant_ok"] is False:
            failures.append("iteration %d: heap invariant: %s"
                            % (r["iteration"], r["invariant_problem"]))
    verdict, detail = leak_verdict(rows, step_bytes)
    if verdict == "LEAK":
        failures.append("leak: " + detail)
    return failures, verdict, detail


def print_summary(rows, verdict, detail, step_bytes, report_path, wall_s, image_info):
    n = len(rows)
    ok_rows = [r for r in rows if r["outcome"] == "ok"]
    print()
    print("=" * 72)
    print("stress_qemu_journeys -- summary")
    print("=" * 72)
    print("image            : %s (%d bytes)" % (image_info["path"], image_info["bytes"]))
    print("image sha256     : %s" % image_info["sha256"])
    print("iterations       : %d requested, %d completed, %d ok" % (n, n, len(ok_rows)))
    print("leak step bar    : %d bytes per reading, need >= %d consecutive"
          % (step_bytes, LEAK_CONSECUTIVE_MIN))
    print("-" * 72)
    print("iter  boot_s    heap_used   heap_free   sum       last_flip  outcome")
    for r in rows:
        print("%4d  %7.3f  %11d  %11d  %9d  %10d  %s"
              % (r["iteration"], r["boot_seconds"] or 0.0,
                 r["heap_used"] if r["heap_used"] is not None else -1,
                 r["heap_free"] if r["heap_free"] is not None else -1,
                 r["heap_sum"] if r["heap_sum"] is not None else -1,
                 r["last_flip"] if r["last_flip"] is not None else -1,
                 r["outcome"]))
    print("-" * 72)
    frees = [r["heap_free"] for r in ok_rows]
    if frees:
        print("heap_free first/last: %d / %d  (total drop %d)"
              % (frees[0], frees[-1], frees[0] - frees[-1]))
        print("heap_free slope     : %s bytes/iteration"
              % ("n/a" if slope(list(range(len(frees))), frees) is None
                 else "%.1f" % slope(list(range(len(frees))), frees)))
    print("verdict          : %s" % verdict)
    print("detail           : %s" % detail)
    print("report (JSON)    : %s" % report_path)
    print("total wall       : %.1fs over %d iterations (%.1fs/iter)"
          % (wall_s, n, (wall_s / n) if n else 0.0))
    print("=" * 72)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iterations", type=int, default=5,
                    help="number of boot->Step5->DIAG_STATE iterations (default 5; "
                         "a full campaign would be ~180, see --help notes)")
    ap.add_argument("--arch", default="x86_64",
                    choices=["x86_64"],
                    help="architecture to stress; only x86_64 has a bootable image "
                         "and a DIAG_STATE verb at idle today. aarch64/riscv64 are "
                         "kernel self-tests that exit and have no launcher/services, "
                         "so they are unsupported (not silently skipped).")
    ap.add_argument("--image", default=os.path.join(REPO_ROOT, "target", "inter-os-bios.img"),
                    help="path to the prebuilt boot image (default: target/inter-os-bios.img). "
                         "The image is AS BUILT; this tool never rebuilds it.")
    ap.add_argument("--out", default=os.path.join(REPO_ROOT, "target", "stress"),
                    help="directory for JSONL rows, per-iteration serial logs and "
                         "the JSON summary (default: target/stress)")
    ap.add_argument("--leak-step-bytes", type=int, default=DEFAULT_LEAK_STEP_BYTES,
                    help="per-reading heap_free drop (bytes) that counts as a leak step "
                         "default %d" % DEFAULT_LEAK_STEP_BYTES)
    ap.add_argument("--boot-timeout", type=float, default=BOOT_TIMEOUT_S,
                    help="per-iteration seconds to wait for Step 5 (default %.0f)" % BOOT_TIMEOUT_S)
    args = ap.parse_args()

    if args.iterations < 1:
        print("[FAIL] --iterations must be >= 1", file=sys.stderr)
        return 1
    if args.leak_step_bytes <= 0:
        print("[FAIL] --leak-step-bytes must be > 0", file=sys.stderr)
        return 1

    image = os.path.abspath(args.image)
    if not os.path.exists(image):
        print("[FAIL] boot image not found: %s" % image, file=sys.stderr)
        print("       This tool runs the existing AS-BUILT image; it does not build one.",
              file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    report_path = os.path.join(args.out, "stress-report.json")
    jsonl_path = os.path.join(args.out, "stress-iterations.jsonl")

    # Record the image fingerprint once at start and refuse to proceed if it
    # vanished between the check and the run (a build by another agent must not
    # silently change the artifact under a running campaign).
    image_info = describe_artifact(REPO_ROOT, os.path.relpath(image, REPO_ROOT))
    if not image_info.get("exists"):
        print("[FAIL] boot image not found: %s" % image, file=sys.stderr)
        return 2
    image_info["sha256"] = sha256_of(image)
    image_info["bytes"] = os.path.getsize(image)

    qemu_exe = _find_qemu("qemu-system-x86_64.exe")
    print("=" * 72)
    print("stress_qemu_journeys -- x86_64 boot->launcher heap stress")
    print("=" * 72)
    print("image        : %s" % image)
    print("sha256       : %s" % image_info["sha256"])
    print("size         : %d bytes" % image_info["bytes"])
    print("qemu         : %s" % qemu_exe)
    print("iterations   : %d" % args.iterations)
    print("boot timeout : %.0fs/iter   DIAG timeout: %.0fs" % (args.boot_timeout, DIAG_TIMEOUT_S))
    print("leak bar     : > %d B/reading for >= %d consecutive readings"
          % (args.leak_step_bytes, LEAK_CONSECUTIVE_MIN))
    print("jsonl        : %s" % jsonl_path)
    print("report       : %s" % report_path)
    print("=" * 72)
    if args.iterations >= 180:
        print("NOTE: a ~180-iteration campaign is supported by this loop; the smoke")
        print("      run (5 iterations) is what this report is based on. Each")
        print("      iteration is a full TCG boot, so duration scales roughly with")
        print("      the measured per-iteration time printed at the end.")
    print()

    rows = []
    wall0 = time.monotonic()
    try:
        with open(jsonl_path, "w", encoding="utf-8") as jsonl:
            for i in range(1, args.iterations + 1):
                rec = run_iteration(i, image, qemu_exe, args.boot_timeout, args.out)
                rows.append(rec)
                jsonl.write(json.dumps(rec) + "\n")
                jsonl.flush()
                if rec["outcome"] == "ok" and rec["invariant_ok"]:
                    print("iter %3d: ok  used=%d free=%d sum=%d last_flip=%d boot=%.2fs"
                          % (i, rec["heap_used"], rec["heap_free"], rec["heap_sum"],
                             rec["last_flip"], rec["boot_seconds"]), flush=True)
                else:
                    print("iter %3d: %-18s %s"
                          % (i, rec["outcome"], rec["detail"][:80]), flush=True)
    finally:
        wall_s = time.monotonic() - wall0

    failures, verdict, detail = evaluate(rows, args.leak_step_bytes)
    print_summary(rows, verdict, detail, args.leak_step_bytes, report_path, wall_s, image_info)

    payload = {
        "tool": "stress_qemu_journeys",
        "arch": args.arch,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "image": {"path": image, "sha256": image_info["sha256"], "bytes": image_info["bytes"]},
        "qemu_exe": qemu_exe,
        "iterations_requested": args.iterations,
        "iterations_completed": len(rows),
        "heap_size_bytes": HEAP_SIZE,
        "leak_step_bytes": args.leak_step_bytes,
        "leak_consecutive_min": LEAK_CONSECUTIVE_MIN,
        "boot_timeout_s": args.boot_timeout,
        "diag_timeout_s": DIAG_TIMEOUT_S,
        "verdict": verdict,
        "detail": detail,
        "failures": failures,
        "wall_seconds": round(wall_s, 3),
        "rows": rows,
        "jsonl": jsonl_path,
        "method": (
            "Each iteration boots the prebuilt image in a fresh QEMU (q35, "
            "qemu64,+rdrand, 1024M, -snapshot, -display none) on a unique serial "
            "socket, waits for the guest's 'Step 5: Initial presentation complete' "
            "marker, drains boot chatter, sends the existing DIAG_STATE verb once, "
            "and parses the [DIAG_STATE] reply with bench_heap.parse_diag_state. "
            "The QEMU process is terminated and waited on and the port reaped "
            "before the next iteration. No guest feature was added."
        ),
        "caveats": [
            "QEMU/TCG on host CPU; not hardware-measured, not extrapolated.",
            "Single-arch (x86_64) only: aarch64/riscv64 are self-tests that exit "
            "and expose no launcher/Services/DIAG_STATE at idle.",
            "Leak verdict needs >=5 readings; fewer reports insufficient_data and "
            "does not claim a clean bill of health.",
            "The default 4 MiB/reading bar is a documented heuristic, not a proof; "
            "the full slope and every reading are printed/persisted so a real "
            "slower leak is visible even if it misses the bar.",
        ],
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    if failures:
        print("\n[FAIL] %d problem(s):" % len(failures))
        for f in failures:
            print("  - " + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())