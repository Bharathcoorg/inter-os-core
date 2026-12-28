#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""QEMU/TCG performance measurements for InterOS Core, using existing artifacts only.

This tool does NOT build anything. It boots the pre-existing boot artifacts under
QEMU (TCG, host CPU) and measures wall-clock intervals from QEMU process launch
to guest-observable readiness markers, plus guest-reported heap and flip-counter
readings where the guest exposes them via its existing serial console verbs.

Every figure is labelled QEMU/TCG + host CPU + image SHA-256. Nothing here is
extrapolated to hardware, and no guest feature is added for the measurement.

Milestones measured per trial (QEMU process start -> marker):

  * first_kernel_line  : first non-empty line on the guest serial console
  * pid1/userspace-ready  : arch-specific userspace-init marker
  * launcher_online    : "[LAUNCHER USERSPACE] Live launcher online." (where applicable)
  * launcher_first_frame: "[LAUNCHER] Step 5: Initial presentation complete." (where applicable)

Idle memory and frame pacing are read from the guest's own [DIAG_STATE] reply
(the existing DIAG_STATE serial command, used by tools/bench_heap.py and
tools/bench_tap_latency.py). If the guest does not answer, the value is N/A
with evidence, never invented.

Interactive latency (TAP injection -> post-input frame-presented marker) is
measured on x86_64 only, reusing the tools/bench_tap_latency.py endpoint
definition (TAP -> calculator "Post-input frame presented."), and is N/A
elsewhere.

Raw per-trial records are written to target/bench/measure_qemu_perf/ and the
machine-readable summary goes to target/perf-report.json.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# NOTE: test_interactive_lifecycle is NOT imported at module top. Importing it
# pulls in emulator.server, which builds and starts Device Studio's VNC scanout
# worker -- a side effect a pure measurement tool must not have. find_qemu is
# implemented locally below, and SerialReader is unused (serial is captured to
# a file, exactly like tools/bench_boot.py).

# ---------------------------------------------------------------------------
# Per-arch measurement configuration. Only artifacts that actually exist on
# disk are measured; missing artifacts are recorded as such, never fabricated.
# Each marker maps a milestone name to the exact substring the guest prints.
# ---------------------------------------------------------------------------

ARCHES = {
    "x86_64": {
        "qemu_bin": "qemu-system-x86_64.exe" if os.name == "nt" else "qemu-system-x86_64",
        "artifact": os.path.join("target", "inter-os-bios.img"),
        "artifact_kind": "bootable BIOS raw disk image",
        "drive_arg": "-drive",
        "extra_args": ["-machine", "q35", "-cpu", "qemu64,+rdrand"],
        "memory_m": "1024M",
        "timeout_s": 180.0,
        "bootable": True,
        # Guest-exposed milestones, in expected boot order.
        "markers": [
            ("pid1", "[OK] PID1 userspace service manager spawned"),
            ("launcher_online", "[LAUNCHER USERSPACE] Live launcher online."),
            ("launcher_first_frame", "[LAUNCHER] Step 5: Initial presentation complete."),
        ],
        "diag_state": True,   # guest answers DIAG_STATE (heap + flip counters)
        "tap": True,          # guest runs the calculator app (TAP bench endpoint)
    },
    "aarch64": {
        "qemu_bin": "qemu-system-aarch64.exe" if os.name == "nt" else "qemu-system-aarch64",
        "artifact": os.path.join("target", "kernel-aarch64.img"),
        "artifact_kind": "flat arm64 Image (QEMU direct kernel load)",
        "drive_arg": "-kernel",
        "extra_args": ["-machine", "virt", "-cpu", "cortex-a57"],
        "memory_m": "1024M",
        "timeout_s": 180.0,
        "bootable": False,
        "markers": [
            ("kernel_ready", "[READY] AArch64 Sovereign Smartphone Microkernel"),
            ("launcher_online", "[LAUNCHER USERSPACE] Live launcher online."),
            ("launcher_first_frame", "[LAUNCHER] Step 5: Initial presentation complete."),
        ],
        "diag_state": False,  # microkernel self-test; no DIAG_STATE verb observed
        "tap": False,
    },
    "riscv64": {
        "qemu_bin": "qemu-system-riscv64.exe" if os.name == "nt" else "qemu-system-riscv64",
        "artifact": os.path.join(
            "kernel-riscv64", "target", "riscv64gc-unknown-none-elf", "debug", "kernel-riscv64"
        ),
        "artifact_kind": "RISC-V kernel ELF (QEMU direct kernel load)",
        "drive_arg": "-kernel",
        "extra_args": ["-machine", "virt", "-cpu", "rv64", "-smp", "1", "-bios", "default"],
        "memory_m": "1024M",
        "timeout_s": 180.0,
        "bootable": False,
        "markers": [
            ("pid1", "[PID1] Inter OS userspace init started in Ring 3."),
            ("first_exit", "[SYSCALL:EXIT] Task exited with code 0"),
        ],
        "diag_state": False,  # no DIAG_STATE verb observed
        "tap": False,
    },
}

RESULTS_DIR = os.path.join(REPO_ROOT, "target", "bench", "measure_qemu_perf")
REPORT_PATH = os.path.join(REPO_ROOT, "target", "perf-report.json")

POLL_INTERVAL = 0.02  # serial-file poll granularity (adds <= ~20 ms detection latency)


def _find_qemu(binary):
    """Locate a QEMU system emulator without pulling in emulator.server.

    Search order: QEMU_PATH env pin, PATH (shutil.which), then the standard
    install locations (~/qemu, C:/Program Files/qemu, /usr/bin,
    /usr/local/bin). Mirrors tests/test_interactive_lifecycle.find_qemu but
    stays side-effect free.
    """
    names = [binary]
    if sys.platform == "win32" and not binary.endswith(".exe"):
        names.insert(0, binary + ".exe")
    elif sys.platform != "win32" and binary.endswith(".exe"):
        names.insert(0, binary[:-4])

    if "QEMU_PATH" in os.environ:
        for name in names:
            candidate = os.path.join(os.environ["QEMU_PATH"], name)
            if os.path.exists(candidate):
                return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    candidates = [
        os.path.expanduser(f"~/qemu/{binary}"),
        rf"C:\Program Files\qemu\{binary}",
        rf"C:\qemu\{binary}",
        "/usr/bin/%s" % binary,
        "/usr/local/bin/%s" % binary,
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return names[0]


# ---------------------------------------------------------------------------
# Artifact provenance
# ---------------------------------------------------------------------------

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def describe_artifact(root, rel):
    path = os.path.join(root, rel)
    if not os.path.exists(path):
        return {"path": path, "exists": False}
    with open(path, "rb") as fh:
        head = fh.read(512)
    info = {"path": path, "exists": True, "bytes": os.path.getsize(path),
            "sha256": sha256_of(path),
            "mtime": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(os.path.getmtime(path)))}
    if head[:4] == b"\x7fELF":
        info["format"] = "ELF"
    elif len(head) >= 512 and head[510:512] == b"\x55\xaa":
        info["format"] = "MBR raw disk image (0x55AA boot signature)"
    else:
        info["format"] = "raw container"
    return info


# ---------------------------------------------------------------------------
# QEMU discovery + version
# ---------------------------------------------------------------------------

def qemu_version(qemu_exe):
    try:
        out = subprocess.run([qemu_exe, "--version"], capture_output=True, text=True, timeout=15)
        line = (out.stdout or out.stderr or "").splitlines()[0] if (out.stdout or out.stderr) else ""
        return line.strip() or "unknown"
    except Exception as exc:
        return "unavailable (%s)" % exc


# ---------------------------------------------------------------------------
# One timed boot trial
# ---------------------------------------------------------------------------

def run_trial(arch, cfg, trial_index, root, results_dir):
    """Boot once, capture serial to a file, timestamp each milestone."""
    import threading

    artifact = os.path.join(root, cfg["artifact"])
    qemu_exe = _find_qemu(cfg["qemu_bin"])

    record = {
        "arch": arch,
        "trial": trial_index,
        "artifact": artifact,
        "qemu_exe": qemu_exe,
        "outcome": None,
        "t0_wall": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
        "t_first_kernel_ms": None,
        "first_kernel_line": None,
        "milestones": {name: None for name, _ in cfg["markers"]},
        "milestone_lines": {name: None for name, _ in cfg["markers"]},
        "elapsed_ms": None,
        "serial_bytes": 0,
        "detail": "",
    }

    if not os.path.exists(artifact):
        record["outcome"] = "missing_artifact"
        record["detail"] = "boot artifact not found: %s" % artifact
        return record

    ser_port = 5900 + trial_index
    ser_log = os.path.join(results_dir, "perf-%s-trial%02d.serial" % (arch, trial_index))
    if os.path.exists(ser_log):
        os.remove(ser_log)

    if cfg["drive_arg"] == "-drive":
        drive_value = "format=raw,file=%s" % artifact
    else:
        drive_value = artifact
    args = [qemu_exe] + list(cfg["extra_args"]) + [
        "-m", cfg["memory_m"],
        cfg["drive_arg"], drive_value,
        "-snapshot", "-display", "none", "-no-reboot",
        "-serial", "file:%s" % ser_log,
    ]
    record["qemu_args"] = args

    proc = None
    t0 = time.perf_counter()
    seen = ""
    ready_markers = {name: False for name, _ in cfg["markers"]}
    try:
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            record["outcome"] = "launch_failure"
            record["detail"] = "could not start QEMU: %s" % exc
            return record

        # Host RSS sampler (host emulator memory only, never guest RAM).
        stop_flag = threading.Event()
        rss = {}
        try:
            import psutil
            sampler = threading.Thread(target=_sample_rss, args=(proc.pid, stop_flag, rss), daemon=True)
            sampler.start()
        except Exception:
            sampler = None

        deadline = time.monotonic() + cfg["timeout_s"]
        all_done = False
        while time.monotonic() < deadline and not all_done:
            if proc.poll() is not None:
                time.sleep(0.2)
                try:
                    with open(ser_log, "r", encoding="utf-8", errors="replace") as fh:
                        seen = fh.read()
                except OSError:
                    seen = ""
                break
            try:
                with open(ser_log, "r", encoding="utf-8", errors="replace") as fh:
                    seen = fh.read()
            except OSError:
                seen = ""
            lines = [l for l in seen.splitlines() if l.strip()]
            if lines and record["first_kernel_line"] is None:
                record["first_kernel_line"] = lines[0]
                record["t_first_kernel_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
            for name, marker in cfg["markers"]:
                if not ready_markers[name] and any(marker in l for l in lines):
                    ready_markers[name] = True
                    record["milestones"][name] = round((time.perf_counter() - t0) * 1000.0, 1)
                    record["milestone_lines"][name] = next(l for l in lines if marker in l)
            all_done = all(ready_markers.values())
            time.sleep(POLL_INTERVAL)

        t1 = time.perf_counter()
        record["elapsed_ms"] = round((t1 - t0) * 1000.0, 1)
        record["serial_bytes"] = len(seen)

        if sampler is not None:
            stop_flag.set()
            sampler.join(timeout=5)
        record.update(rss)

        if all_done:
            record["outcome"] = "ok"
        elif proc.poll() is not None:
            record["outcome"] = "guest_exited_early"
            record["detail"] = "guest exited before all markers; last serial lines: %s" % \
                [l for l in seen.splitlines() if l.strip()][-5:]
        else:
            record["outcome"] = "timeout"
            record["detail"] = "readiness markers not seen within %.0fs; last serial lines: %s" % (
                cfg["timeout_s"], [l for l in seen.splitlines() if l.strip()][-5:])
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=10)
            except Exception:
                pass
    return record


def _sample_rss(pid, stop_flag, out):
    """Host QEMU process peak RSS. Host emulator memory, NOT guest RAM."""
    try:
        import psutil
        p = psutil.Process(pid)
    except Exception:
        return
    peak = 0
    while not stop_flag.is_set():
        try:
            rss = p.memory_info().rss
            if rss > peak:
                peak = rss
        except Exception:
            break
        time.sleep(0.05)
    out["host_peak_rss_bytes"] = peak


# ---------------------------------------------------------------------------
# Guest-reported heap + flip counters via the DIAG_STATE serial verb
# ---------------------------------------------------------------------------

DIAG_STATE_COMMAND = "DIAG_STATE"
DIAG_STATE_MARKER = "[DIAG_STATE]"
HEAP_SIZE = 64 * 1024 * 1024  # kernel/src/allocator.rs: HEAP_SIZE


def parse_diag_state(line):
    if DIAG_STATE_MARKER not in line:
        return None
    fields = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, _, value = token.partition("=")
        fields[key] = value
    try:
        return {
            "heap_used": int(fields["heap_used"]),
            "heap_free": int(fields["heap_free"]),
            "tasks_total": int(fields.get("tasks_total", -1)),
            "last_flip": int(fields.get("last_flip", -1)),
            "last_flip_compose_cycles": int(fields.get("last_flip_compose_cycles", -1)),
            "last_flip_present_cycles": int(fields.get("last_flip_present_cycles", -1)),
        }
    except (KeyError, ValueError):
        return None


def query_diag_state(arch, cfg, root, boot_timeout_s=180.0):
    """Boot a fresh guest with a serial socket, send DIAG_STATE, return readings.

    Returns None (with a reason) if the guest does not expose/answer DIAG_STATE.
    """
    artifact = os.path.join(root, cfg["artifact"])
    qemu_exe = _find_qemu(cfg["qemu_bin"])
    port = 6100
    result = {"available": False, "readings": [], "reason": "", "artifact": artifact}

    if not os.path.exists(artifact):
        result["reason"] = "artifact missing: %s" % artifact
        return result

    ser_log = os.path.join(RESULTS_DIR, "diag-%s.serial" % arch)
    args = [qemu_exe] + list(cfg["extra_args"]) + [
        "-m", cfg["memory_m"],
        cfg["drive_arg"], artifact if cfg["drive_arg"] != "-drive" else ("format=raw,file=%s" % artifact),
        "-snapshot", "-display", "none", "-no-reboot",
        "-chardev", "socket,id=ser0,host=127.0.0.1,port=%d,server=on,wait=off" % port,
        "-serial", "chardev:ser0",
    ]
    proc = None
    sock = None
    try:
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            result["reason"] = "could not start QEMU: %s" % exc
            return result

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        connect_deadline = time.monotonic() + 15.0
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
            result["reason"] = "could not connect to guest serial socket"
            return result
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        buf = b""
        transcript = []

        def pump(seconds):
            nonlocal buf
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                try:
                    data = sock.recv(8192)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    text = raw.decode("utf-8", errors="replace").strip()
                    if text:
                        transcript.append(text)

        def wait_for(marker, timeout):
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                if any(marker in t for t in transcript):
                    return True
                pump(0.05)
            return any(marker in t for t in transcript)

        # Wait for the arch's final readiness marker so the reading is taken at a
        # settled idle (launcher has presented its first frame) rather than mid-boot.
        # This yields meaningful heap AND flip-counter values from the same reading.
        boot_marker = cfg["markers"][-1][1] if cfg["markers"] else "[READY]"
        if not wait_for(boot_marker, boot_timeout_s):
            result["reason"] = "guest never reached %r before socket closed" % boot_marker
            return result
        pump(0.5)

        sock.sendall((DIAG_STATE_COMMAND + "\n").encode("utf-8"))
        end = time.monotonic() + 10.0
        reading = None
        while time.monotonic() < end:
            pump(0.1)
            for text in transcript:
                r = parse_diag_state(text)
                if r:
                    reading = r
                    break
            if reading:
                break

        result["readings"] = transcript
        if reading is None:
            result["reason"] = "guest did not reply to DIAG_STATE (verb not exposed by this build)"
            return result

        total = reading["heap_used"] + reading["heap_free"]
        result["available"] = True
        result["reading"] = reading
        result["reading_consistent"] = (total == HEAP_SIZE)
        result["heap_size_bytes"] = HEAP_SIZE
        result["reason"] = "ok"
        return result
    except Exception as exc:
        result["reason"] = "diag query error: %s" % exc
        return result
    finally:
        if sock is not None:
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


# ---------------------------------------------------------------------------
# Summaries
# ---------------------------------------------------------------------------

def summarize(samples):
    vals = [float(s) for s in samples if s is not None]
    if not vals:
        return {"count": 0, "min_ms": None, "median_ms": None, "max_ms": None, "mean_ms": None}
    return {
        "count": len(vals),
        "min_ms": round(min(vals), 1),
        "median_ms": round(statistics.median(vals), 1),
        "max_ms": round(max(vals), 1),
        "mean_ms": round(statistics.fmean(vals), 1),
    }


def arch_summary(records):
    ok = [r for r in records if r["outcome"] == "ok"]
    out = {
        "trials": records,
        "successful": len(ok),
        "failed": len(records) - len(ok),
        "failure_reasons": sorted({r.get("detail", "unspecified")[:120] for r in records
                                   if r["outcome"] != "ok"}),
        "medians": {},
    }
    for milestone in (records[0]["milestones"].keys() if records else []):
        samples = [r["milestones"][milestone] for r in ok if r["milestones"].get(milestone) is not None]
        out["medians"][milestone] = summarize(samples)
    first_kernel = [r["t_first_kernel_ms"] for r in ok if r["t_first_kernel_ms"] is not None]
    out["medians"]["first_kernel_line"] = summarize(first_kernel)
    return out


def fmt_ms(v):
    return "N/A" if v is None else "%.1f ms" % v


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arch", choices=sorted(ARCHES), default=None,
                    help="measure only this arch (default: all present artifacts)")
    ap.add_argument("--trials", type=int, default=3,
                    help="boot trials per arch (median of >=3)")
    ap.add_argument("--root", default=REPO_ROOT)
    ap.add_argument("--out", default=RESULTS_DIR)
    ap.add_argument("--report", default=REPORT_PATH)
    ap.add_argument("--no-diag", action="store_true", help="skip DIAG_STATE heap/flip queries")
    ap.add_argument("--no-tap", action="store_true", help="skip interactive TAP latency")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    os.makedirs(args.out, exist_ok=True)

    host_info = {
        "os": platform.system(),
        "os_release": platform.release(),
        "processor": platform.processor() or "unknown",
        "machine": platform.machine(),
        "python": platform.python_version(),
        "note": "QEMU/TCG on host CPU; figures are not comparable across architectures "
                "because the readiness endpoints prove different amounts of device.",
    }

    # Probe QEMU version per arch.
    qemu_versions = {}
    qemu_bins = {}
    for arch, cfg in ARCHES.items():
        if args.arch and arch != args.arch:
            continue
        exe = _find_qemu(cfg["qemu_bin"])
        qemu_bins[arch] = exe
        qemu_versions[arch] = qemu_version(exe)
    host_info["qemu_version"] = qemu_versions
    host_info["qemu_bin"] = qemu_bins

    report = {
        "schema": "interos-qemu-perf-v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
        "host": host_info,
        "artifacts": {},
        "arches": {},
        "methodology": (
            "Clock starts at QEMU process launch (time.perf_counter, monotonic) and stops at first "
            "observation of each guest-printed milestone substring in the serial console. Serial is "
            "captured to a file and polled every %.2fs, so each timestamp carries up to ~%.0fs of "
            "detection latency. Timing includes QEMU startup and firmware. No kernel changes were "
            "made; idle memory and frame pacing come from the guest's existing DIAG_STATE serial "
            "verb, and interactive latency from the existing TAP -> post-flip-marker endpoint. "
            "Every number is QEMU/TCG on the host CPU, labelled with image SHA-256 and size."
        ) % (POLL_INTERVAL, POLL_INTERVAL * 1000),
    }

    target_arches = [args.arch] if args.arch else list(ARCHES.keys())

    for arch in target_arches:
        cfg = ARCHES[arch]
        art = describe_artifact(root, cfg["artifact"])
        report["artifacts"][arch] = {
            "path": art["path"],
            "exists": art.get("exists", False),
            "kind": cfg["artifact_kind"],
            "size_bytes": art.get("bytes"),
            "sha256": art.get("sha256"),
            "format": art.get("format"),
            "mtime": art.get("mtime"),
        }
        print("=" * 72)
        print("measure_qemu_perf -- %s" % arch)
        print("=" * 72)
        print("artifact : %s (%s)" % (art["path"], cfg["artifact_kind"]))
        if art.get("exists"):
            print("size     : %d bytes" % art["bytes"])
            print("sha256   : %s" % art["sha256"])
            print("format   : %s" % art.get("format"))
        else:
            print("size     : missing")
            print("sha256   : missing")
        print("qemu     : %s -> %s" % (cfg["qemu_bin"], qemu_bins.get(arch)))
        print("qemu ver : %s" % qemu_versions.get(arch))
        print("trials   : %d" % args.trials)
        print()

        if not art.get("exists"):
            report["arches"][arch] = {
                "qemu_mode": "TCG",
                "qemu_bin": qemu_bins.get(arch),
                "qemu_version": qemu_versions.get(arch),
                "timeout_s": cfg["timeout_s"],
                "memory_m": cfg["memory_m"],
                "markers": [name for name, _ in cfg["markers"]],
                "trials": [],
                "successful": 0,
                "failed": 0,
                "failure_reasons": ["artifact missing: %s" % art["path"]],
                "medians": {},
                "idle_memory": {"available": False, "reason": "artifact missing"},
                "frame_pacing": {"available": False, "reason": "artifact missing"},
                "interactive_latency": {"available": False, "reason": "artifact missing"},
            }
            continue

        raw = []
        for i in range(1, args.trials + 1):
            rec = run_trial(arch, cfg, i, root, args.out)
            raw.append(rec)
            print("trial %2d: %-16s boot=%.1fs first_kernel=%s pid1=%s launcher_online=%s launcher_frame=%s%s"
                  % (i, rec["outcome"],
                     (rec["elapsed_ms"] or 0) / 1000.0,
                     fmt_ms(rec["t_first_kernel_ms"]),
                     fmt_ms(rec["milestones"].get("pid1") or rec["milestones"].get("kernel_ready")),
                     fmt_ms(rec["milestones"].get("launcher_online")),
                     fmt_ms(rec["milestones"].get("launcher_first_frame")),
                     ("  " + rec["detail"][:70]) if rec["detail"] else ""), flush=True)

        summary = arch_summary(raw)
        m = summary["medians"]
        print("-" * 72)
        print("attempts    : %d   successful: %d   failed: %d" % (len(raw), summary["successful"],
                                                           summary["failed"]))
        print("first_kernel_line   : %s (n=%d)" % (fmt_ms(m["first_kernel_line"]["median_ms"]),
                                              m["first_kernel_line"]["count"]))
        for name in cfg["markers"]:
            key = name[0]
            st = m.get(key, {"count": 0, "median_ms": None})
            print("%-20s: %s (n=%d)" % (key, fmt_ms(st["median_ms"]), st["count"]))
        if summary["failure_reasons"]:
            print("failures      : %s" % "; ".join(summary["failure_reasons"]))

        arch_entry = {
            "qemu_mode": "TCG",
            "qemu_bin": qemu_bins.get(arch),
            "qemu_version": qemu_versions.get(arch),
            "timeout_s": cfg["timeout_s"],
            "memory_m": cfg["memory_m"],
            "markers": [name for name, _ in cfg["markers"]],
            "trials": raw,
            "successful": summary["successful"],
            "failed": summary["failed"],
            "failure_reasons": summary["failure_reasons"],
            "medians": summary["medians"],
        }

        # Idle memory + frame pacing via DIAG_STATE.
        if cfg["diag_state"] and not args.no_diag:
            diag = query_diag_state(arch, cfg, root, boot_timeout_s=cfg["timeout_s"])
            arch_entry["idle_memory"] = diag
            arch_entry["frame_pacing"] = diag  # same reading carries flip counters
            if diag["available"]:
                r = diag["reading"]
                print("idle memory : used=%d free=%d total=%d consistent=%s" % (
                    r["heap_used"], r["heap_free"], r["heap_used"] + r["heap_free"],
                    diag["reading_consistent"]))
                print("frame pacing: last_flip=%d compose_cycles=%d present_cycles=%d" % (
                    r["last_flip"], r["last_flip_compose_cycles"], r["last_flip_present_cycles"]))
            else:
                print("idle memory : N/A (%s)" % diag["reason"])
                print("frame pacing: N/A (%s)" % diag["reason"])
        else:
            arch_entry["idle_memory"] = {"available": False,
                                         "reason": "DIAG_STATE verb not exposed by this guest build"}
            arch_entry["frame_pacing"] = {"available": False,
                                          "reason": "DIAG_STATE verb not exposed by this guest build"}
            print("idle memory : N/A (DIAG_STATE not exposed by this guest build)")
            print("frame pacing: N/A (DIAG_STATE not exposed by this guest build)")

        # Interactive TAP latency (x86_64 calculator endpoint).
        if cfg["tap"] and not args.no_tap:
            tap = measure_tap(arch, root, args.out)
            arch_entry["interactive_latency"] = tap
            if tap["available"]:
                print("TAP latency : median=%s (n=%d)" % (
                    fmt_ms(tap["summary"]["tap_to_post_surface_flip_ms"]["median_ms"]),
                    tap["summary"]["tap_to_post_surface_flip_ms"]["count"]))
            else:
                print("TAP latency : N/A (%s)" % tap.get("reason", "unavailable"))
        else:
            arch_entry["interactive_latency"] = {"available": False,
                                                 "reason": "TAP bench not configured for this arch"}
            print("TAP latency : N/A (not configured for this arch)")

        report["arches"][arch] = arch_entry

    # Persist machine-readable report.
    with open(args.report, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print()
    print("=" * 72)
    print("machine-readable report: %s" % args.report)
    print("raw serial logs        : %s" % args.out)
    print("=" * 72)
    return 0


def measure_tap(arch, root, results_dir):
    """TAP injection -> post-input frame-presented marker (calculator endpoint).

    Reuses the tools/bench_tap_latency.py endpoint definition: host writes
    `TAP x y` to the guest serial socket, end is the calculator's own
    `[CALCULATOR] Post-input frame presented.` marker logged after surface_flip
    returned for the redraw the tap caused. Not input-to-photon latency (no
    vsync awaited, -display none).
    """
    sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))
    try:
        from bench_tap_latency import (run_trial as tap_run_trial,
                                       METRIC_NAME, ENDPOINT, ENDPOINT_NOTE,
                                       KEYPAD_X, KEYPAD_Y, APP_LAUNCH_ID,
                                       APP_READY_MARKER, BOOT_READY_MARKER)  # noqa: E402
    except Exception as exc:
        return {"available": False, "reason": "could not import bench_tap_latency: %s" % exc}

    artifact = os.path.join(root, "target", "inter-os-bios.img")
    if not os.path.exists(artifact):
        return {"available": False, "reason": "boot artifact missing: %s" % artifact}

    try:
        from bench_app_launch import QEMU_ARGS_BASE, image_predates_sources, newest_source_mtime  # noqa: E402
    except Exception:
        QEMU_ARGS_BASE = None

    records = []
    trials = 3
    timeout_s = 30.0
    boot_timeout_s = 180.0
    tap_dir = os.path.join(results_dir, "tap")
    os.makedirs(tap_dir, exist_ok=True)
    for i in range(1, trials + 1):
        rec = tap_run_trial(i, root, tap_dir, timeout_s, boot_timeout_s)
        records.append(rec)

    valid = [r for r in records if r.get("outcome") == "ok" and r.get("retries", 0) == 0]
    samples = [r["tap_to_post_surface_flip_ms"] for r in valid
               if r.get("tap_to_post_surface_flip_ms") is not None]
    return {
        "available": len(valid) > 0,
        "arch": arch,
        "metric": METRIC_NAME,
        "endpoint": ENDPOINT,
        "endpoint_caveat": ENDPOINT_NOTE,
        "tap": [KEYPAD_X, KEYPAD_Y],
        "clock": "time.perf_counter (monotonic)",
        "trials": records,
        "summary": {"tap_to_post_surface_flip_ms": summarize(samples),
                    "valid_samples": len(valid),
                    "attempts": len(records),
                    "failure_reasons": sorted({r.get("detail", "unspecified")[:120] for r in records
                                               if r.get("outcome") != "ok"})},
        "reason": None if valid else "no valid TAP trials",
    }


if __name__ == "__main__":
    sys.exit(main())
