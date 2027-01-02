# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The catalogue of the 37 gated suites, classified for the lane.

WHAT THIS TABLE IS: every entry of `run_all_contracts.py`'s
RUNTIME_DEPENDENT_SKIPPED_FILES -- plus the three named gate additions below --
catalogued with the facts the acceptance lane needs to run it as a gate: how
to invoke it, what it requires (each require naming the command that PRODUCES
it), what evidence it must leave on disk, how long it may take, and WHY it is
classified the way it is.

WHY the catalogue is a SUPERSET of the skip list: the two H-01 occlusion
journeys are `verify_*.py` scripts the battery's `tests/**/test_*.py`
discovery never collects, so they can never appear on the skip list -- this
lane is the only gate that can run them. The trust-reboot journey is already
run by the battery (with its own 5400 s budget override,
run_all_contracts.py SCRIPT_TIMEOUT_OVERRIDES), but the lane is the mandatory
acceptance gate and re-runs it under the lane's fail-closed verdicts, artifact
attribution and OS-enforced tree kill. The three additions are pinned BY NAME
in tests/test_qemu_acceptance_lane_integrity.py, which still requires the
catalogue to cover the ENTIRE skip list and to contain nothing beyond exactly
those three.

WHY the classification is mandatory(32)/environment(5): the lane's gate is the
32 journeys that prove the platform on live QEMU. The other 5 are catalogued
too -- a catalogue that silently dropped them would make the skip-list sync
unauditable -- but they are gated on host extras the lane reports and does
not enforce: a two-gigabyte depot checkpoint, a Windows-only build workflow, an
import that starts Device Studio's VNC worker. "0 physical-only": nothing in
this table needs hardware that is not a QEMU guest or a host file.

WHY the timeouts are what they are: the contract battery's 90 s default script
budget is a guaranteed kill for every journey here (that is why they are on the
skip list at all), and a journey cut off mid-boot orphans its QEMU
(tests/run_all_contracts.py:40-49, commit 803e50d4). So: network journeys and
single-boot suites get 900 s, the https journey -- multi-leg, multi-boot, and
the one that documented the orphan defect -- gets 1800 s, multi-boot journeys
get 1800-3600 s, the heavy batteries keep the budgets the battery runner itself
pinned (interactive lifecycle 7200 s per SCRIPT_TIMEOUT_OVERRIDES), and the
total run defaults to 12 h via INTEROS_ACCEPTANCE_TOTAL_TIMEOUT.

WHY artifact dirs and expected artifacts are read off each suite's own header
and body rather than guessed: a PASS is attributed only from exit code AND
on-disk evidence, so an expected artifact that the suite does not actually
write would fail every legitimate pass, and one it writes but nobody pinned
would let a green exit stand in for missing evidence.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

CLASS_MANDATORY = "mandatory"
CLASS_ENVIRONMENT = "environment"

TIER_SMOKE = "smoke"
TIER_CORE = "core"
TIER_FULL = "full"

# WHY cumulative tiers: a tier names the SET of journeys that must run for that
# depth of verification -- "core" includes every "smoke" journey plus the core
# ones, and "full" is everything. A subset is never completion evidence (the
# runner exits 2 on an incomplete selection, exactly like the battery's
# PARTIAL SUBSET RUN verdict), so the cumulative reading is the honest one.
TIER_ORDER = (TIER_SMOKE, TIER_CORE, TIER_FULL)

# --------------------------------------------------------------------------
# Producer commands, named once so every require that leans on them says the
# same words. A BLOCKED verdict must name the command that would fix it.
# --------------------------------------------------------------------------

_QEMU_X86_PRODUCER = (
    "install QEMU providing qemu-system-x86_64, or pin the exact build the "
    "lane must run with QEMU_PATH=<dir> (QEMU_PATH is authoritative and is "
    "honoured before PATH, per the find_qemu contract the suites share)"
)
_QEMU_AARCH64_PRODUCER = (
    "install QEMU providing qemu-system-aarch64, or pin it with QEMU_PATH=<dir>"
)
_QEMU_RISCV64_PRODUCER = (
    "install QEMU providing qemu-system-riscv64, or pin it with QEMU_PATH=<dir>"
)
_IMG_DEMO_PRODUCER = "python tools/interos.py build demo"
_IMG_ACCEPTANCE_DEV_PRODUCER = "python tools/interos.py build acceptance-dev"
_IMG_AARCH64_FLAT_PRODUCER = "python tools/interos.py build --target aarch64"
_KERNEL_AARCH64_ELF_PRODUCER = "python tools/interos.py build --target aarch64"
_KERNEL_RISCV64_ELF_PRODUCER = "python tools/interos.py build --target riscv64"
_TINY_GEMMA_PRODUCER = "python tools/create_synthetic_gemma_tiny.py"
_PY_CRYPTO_PRODUCER = (
    "pip install cryptography (the suite mints its test CA with it; the lane "
    "refuses to launch a TLS journey on an interpreter without it)"
)
_APK_FOSSIFY_PRODUCER = (
    "obtain the real signed Fossify File Manager APK (9,982,225 bytes, the "
    "git-ignored fixture documented in docs/ANDROID_COMPATIBILITY.md "
    "section 5) and place it at that path; the lane never synthesizes a "
    "substitute APK"
)
_MODEL_DEPOT_PRODUCER = (
    "place the published artifact in the models/ depot (published artifacts "
    "are not committed; see docs/SYSTEM_SERVICES.md); the lane reports the "
    "absence and never synthesizes a substitute"
)

# WHY the acceptance-dev image is also named as an absolute path: the lane
# passes entry env verbatim to the suite (run_qemu_acceptance.py:606-607) --
# unlike require paths, env values are never resolved against the catalogue
# base -- and the suites that honour INTEROS_BOOT_IMAGE abspath it
# (tests/qemu/test_tls_trust_runtime.py:146-148, tests/test_crash_watchdog.py).
# Deriving it from REPO_ROOT keeps the value correct in every checkout. The
# same doctrine governs every PATH-valued env in this catalogue (the runner
# applies it to its argv script paths too): no machine-specific literal, no
# cwd dependence.
_DEV_IMAGE_PATH = str(REPO_ROOT / "target" / "verify" / "e2e_acceptance"
                      / "inter-os-bios-tls-dev.img")


def _qemu_x86():
    return {"kind": "qemu", "binary": "qemu-system-x86_64",
            "producer": _QEMU_X86_PRODUCER}


def _qemu_aarch64():
    return {"kind": "qemu", "binary": "qemu-system-aarch64",
            "producer": _QEMU_AARCH64_PRODUCER}


def _qemu_riscv64():
    return {"kind": "qemu", "binary": "qemu-system-riscv64",
            "producer": _QEMU_RISCV64_PRODUCER}


def _image(path, producer, marker=None):
    require = {"kind": "image", "path": path, "producer": producer}
    if marker is not None:
        # WHY a marker field: some suites gate on a byte inside the image (a
        # compiled-in control-plane verb), and an image that exists but lacks
        # the marker sends the suite down its own skip path. The lane checks
        # the marker in preflight so that path is unreachable from the gate.
        require["marker"] = marker
    return require


def _module(name):
    return {"kind": "python-module", "name": name, "producer": _PY_CRYPTO_PRODUCER}


def _apk_fossify():
    return {"kind": "apk", "path": "emulator/data/apps/fossify_file_manager.apk",
            "producer": _APK_FOSSIFY_PRODUCER}


def _model(name):
    return {"kind": "model", "name": name, "producer": _MODEL_DEPOT_PRODUCER}


def _entry(entry_id, script, cls, tier, timeout_s, requires, expected_artifacts,
           artifact_dir, why, env=None, deferred=False):
    """One catalogue entry, with the invocation the lane will run.

    WHY the invocation is stored as a template: the lane must run every suite
    under THIS interpreter (the one that loaded the manifest), unbuffered, so
    captured stdout reaches stdout.log in order even when the suite is killed
    mid-journey. `-u` is load-bearing for exactly that reason.
    """
    return {
        "id": entry_id,
        "script": script,
        "invocation": ["{python}", "-u", script],
        "class": cls,
        "tier": tier,
        "timeout_s": timeout_s,
        "requires": requires,
        "expected_artifacts": expected_artifacts,
        "artifact_dir": artifact_dir,
        "env": env or {},
        "deferred": deferred,
        "why": why,
    }


# WHY these five entry ids are the environment class, one line each:
#   e2b-guest-generation      hours-long by measurement; depot checkpoint
#   build-workflow            Windows-only PowerShell workflow, not a QEMU journey
#   hmp-pointer-acceptance    importing it starts Device Studio's VNC worker
#   qemu-embedding-acceptance depot-gated (embeddinggemma-300M-Q8_0.gguf)
#   qemu-launcher-retrieval   depot-gated (embeddinggemma-2-UD-Q4_K_XL.gguf)
ENTRIES = [
    # ------------------------------------------------------- network journeys
    _entry(
        "net-arp-udp",
        "tests/qemu/network/test_qemu_net_arp_udp.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["tests/qemu/network/evidence/trace_arp_udp.pcap"],
        "tests/qemu/network/evidence",
        "Single-boot E1000 socket journey: the pcap IS the wire evidence the "
        "assertions read, so a pass without it is a pass without evidence. The "
        "harness self-provisions the data disk (qemu_packet_harness.py:75-77), "
        "so the master disk is deliberately not a hard prerequisite.",
    ),
    _entry(
        "net-ipv6-ndp",
        "tests/qemu/network/test_qemu_net_ipv6_ndp.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["tests/qemu/network/evidence/trace_ipv6_ndp.pcap"],
        "tests/qemu/network/evidence",
        "Single-boot NDP/DAD journey; the pcap is the wire evidence, same "
        "attribution rule as net-arp-udp.",
    ),
    _entry(
        "net-robustness",
        "tests/qemu/network/test_qemu_net_robustness.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["tests/qemu/network/evidence/trace_robustness.pcap"],
        "tests/qemu/network/evidence",
        "Single-boot robustness burst (UDP bursts, malformed frames); the pcap "
        "is the wire evidence.",
    ),
    _entry(
        "net-tcp-dns",
        "tests/qemu/network/test_qemu_net_tcp_dns.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["tests/qemu/network/evidence/trace_tcp_dns.pcap"],
        "tests/qemu/network/evidence",
        "Single-boot TCP+DNS journey; the pcap is the wire evidence.",
    ),
    _entry(
        "net-https-journey",
        "tests/qemu/network/test_qemu_net_https_journey.py",
        CLASS_MANDATORY, TIER_FULL, 1800,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER)],
        ["target/verify/https_journey/server-records.json",
         "target/verify/https_journey/trace-boot1.pcap",
         "target/verify/https_journey/trace-boot2.pcap"],
        "target/verify/https_journey",
        "The multi-leg, multi-boot journey the orphan defect was documented "
        "on (run_all_contracts.py:40-49): no-anchor refusal, anchor+padlock+"
        "cookie, wrong-name refusal, reboot, post-reboot anchor RESTORED from "
        "journal kind 14 with the same navigation accepted and the cookie jar "
        "persisted, over two QEMU boots with host TLS fixtures and PPM pixel "
        "checks. 1800 s because minutes of emulated time do not fit a 90 s "
        "budget. The suite keeps its artifacts even on failure "
        "(test_qemu_net_https_journey.py:1982-1995); the prod image is only "
        "printed/hashed for reference (lines 1499-1501), never booted, so it "
        "is not a require.",
    ),
    # ------------------------------------------------------ x86 single boots
    _entry(
        "boot-image-immutable",
        "tests/qemu/test_boot_image_immutable.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/boot-immutability.log"],
        "target",
        "Single boot; the .rodata store-fault probe is the proof and the log "
        "is its record. The data disk is self-provisioned with qemu-img when "
        "absent (test_boot_image_immutable.py:58-60), which ships with QEMU.",
    ),
    _entry(
        "vault-persistence",
        "tests/qemu/test_vault_persistence.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/vault-persistence.log"],
        "target",
        "Single boot; the vault-region bytes across a reboot are the proof and "
        "the log is its record. Data disk self-provisioned with qemu-img.",
    ),
    _entry(
        "crash-watchdog",
        "tests/test_crash_watchdog.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER,
                marker="Controlled diagnostic fault")],
        [],
        "target",
        "Single boot on the debug-control-plane image: PANIC_POLICY SET and "
        "TRIGGER_KERNEL_PANIC are compiled OUT of production images, so the "
        "production image can never satisfy this journey -- `build demo` "
        "writes the production image and only the acceptance-dev producer "
        "writes the debug one (tools/interos.py:562-572), which is why the "
        "entry pins the dev image and points the suite's INTEROS_BOOT_IMAGE "
        "knob at it (test_crash_watchdog.py:128-131). The marker is the "
        "cfg-gated handler's REPLY string \"Controlled diagnostic fault\" "
        "(kernel/src/serial.rs:3549-3553; the suite scans for it at "
        "test_crash_watchdog.py:148-155), not the verb literal: LTO folds "
        "verb literals into code, so TRIGGER_KERNEL_PANIC is absent even "
        "from a debug build -- the repo documents this trap at "
        "tools/check_release_image_debug_markers.py:16-19 and "
        "tests/test_serial_debug_production_exclusion.py:90-97. The lane "
        "preflights the marker BYTES, so the suite's loud-skip path is "
        "unreachable from the gate and an exit-0 run always exercised "
        "watchdog recovery. No file artifact is pinned because the suite "
        "writes none; the captured stdout is its evidence.",
        env={"INTEROS_BOOT_IMAGE": _DEV_IMAGE_PATH},
    ),
    _entry(
        "persistence",
        "tests/test_persistence.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER, marker="FILE_WRITE")],
        [],
        "target",
        "Single boot; byte-for-byte VFS persistence is verified in-process and "
        "the test disk is scratch, so no file artifact can be pinned without "
        "pinning the scratch. Evidence is the captured stdout plus the exit "
        "code; the suite's own asserts are the gate. WHY the debug-control-plane "
        "image: the suite drives the guest through WRITE_FILE/READ_FILE, and "
        "those verbs are compiled out of a production image (the cfg gate in "
        "kernel/src/serial.rs) -- on a production image the suite's first write "
        "fails as a misleading FAIL, which is exactly what the 2027-01-01 lane "
        "debut recorded. The FILE_WRITE marker preflight makes that state "
        "BLOCKED instead (the marker is empirically present in the dev image and "
        "absent from production), and INTEROS_KERNEL_IMAGE points the suite's "
        "own knob at the dev image.",
        env={"INTEROS_KERNEL_IMAGE": _DEV_IMAGE_PATH},
    ),
    _entry(
        "serial-tcp",
        "tests/test_serial_tcp.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        [],
        "target",
        "Interactive serial-TCP walkthrough. The suite repacks the boot image "
        "from a newer kernel ELF when one exists (cargo run boot/Cargo.toml, "
        "test_serial_tcp.py:77-80): the lane verifies the image exists and "
        "names the producer but does not prevent the suite's own freshness "
        "contract -- blocking on a stale ELF would fail a suite that is "
        "designed to fix its own staleness. The [TEST COMPLETE] gate "
        "(line 252-258) is the suite's own fail-closed; evidence is captured "
        "stdout.",
    ),
    # ---------------------------------------------------- x86 multi-phase
    _entry(
        "tls-trust-runtime",
        "tests/qemu/test_tls_trust_runtime.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER,
                marker="[TLS_TRUST] READY bytes="),
         _module("cryptography")],
        ["target/verify/tls_suite/guest-serial.log",
         "target/verify/tls_suite/peer-records.json"],
        "target/verify/tls_suite",
        "Four dials plus anchor install over one boot on the "
        "debug-control-plane image: TLS_TRUST_BEGIN / CHUNK / COMMIT / REVOKE "
        "are compiled OUT of production images, so the entry pins the "
        "acceptance-dev image and points the suite's INTEROS_BOOT_IMAGE knob "
        "at it (test_tls_trust_runtime.py:146-148). The marker is the gated "
        "handler's REPLY string \"[TLS_TRUST] READY bytes=\" -- the same "
        "marker the suite's own preflight scans for (line 923) and that "
        "tests/test_serial_debug_production_exclusion.py pins present in "
        "feature-on builds and absent from production ones -- so the lane "
        "fail-closes in preflight instead of letting the suite's skip path "
        "answer for it. WHY the keep knob: the suite DELETES its work "
        "directory on a green run (test_tls_trust_runtime.py:1212-1222), so "
        "without TLS_SUITE_KEEP_ARTIFACTS=1 a PASS would leave no re-readable "
        "evidence and every legitimate pass would read as a missing-artifact "
        "FAIL. The lane sets the suite's own documented keep-knob so the "
        "pinned artifacts exist exactly when the run passed.",
        env={"TLS_SUITE_KEEP_ARTIFACTS": "1",
             "INTEROS_BOOT_IMAGE": _DEV_IMAGE_PATH},
    ),
    _entry(
        "cross-arch-persistence",
        "tests/test_cross_arch_persistence.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_aarch64(), _qemu_riscv64(),
         _image("target/kernel-aarch64.img", _IMG_AARCH64_FLAT_PRODUCER),
         _image("kernel-riscv64/target/riscv64gc-unknown-none-elf/debug/"
                "kernel-riscv64", _KERNEL_RISCV64_ELF_PRODUCER)],
        [],
        "target",
        "Multi-arch, multi-boot persistence across reboot on aarch64 + "
        "riscv64. The suite exits 1 when either QEMU binary is missing "
        "(test_cross_arch_persistence.py:96-103) -- fail-closed with no skip "
        "path -- and the lane still preflights both binaries plus both boot "
        "artifacts so the BLOCKED verdict names the producer before any boot.",
    ),
    # ---------------------------------------- H-01 occlusion journeys (cross-arch)
    # WHY beyond the skip list: verify_*.py scripts the battery's
    # tests/**/test_*.py discovery never collects, so they can never appear on
    # the skip list -- this lane is the only gate that can run them (see the
    # module docstring). The additions are pinned by name in
    # tests/test_qemu_acceptance_lane_integrity.py.
    _entry(
        "compositor-occlusion-aarch64",
        "tests/verify_compositor_occlusion_aarch64.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_aarch64(),
         _image("target/kernel-aarch64.img", _IMG_AARCH64_FLAT_PRODUCER),
         {"kind": "python-module", "name": "PIL",
          "producer": "pip install Pillow (the journey decodes QEMU PPM "
                      "screendumps with it; the lane refuses to launch a "
                      "pixel journey on an interpreter without it)"}],
        ["target/compositor_occlusion_aarch64/baseline_launcher.png",
         "target/compositor_occlusion_aarch64/app_calculator.png",
         "target/compositor_occlusion_aarch64/serial_tail.txt"],
        "target/compositor_occlusion_aarch64",
        "Single-boot H-01 occlusion journey: unlock -> Calculator via the "
        "Live Widgets dashboard -> band-subregion bleed assertions against "
        "the launcher baseline -> '7 + 5 =' keypress band-repaint checks -> "
        "no-panic. Its first real run exposed the missing frame-latch defect "
        "(the arch SurfaceWrite syscall path never latches has_frame, so the "
        "post-fix flip gated every drawn surface out and the scanout froze "
        "at the platform clear on both arches); the latch repair in "
        "kernel-aarch64/src/display.rs is pinned by "
        "tests/test_compositor_focus_occlusion_arch_contract.py. The "
        "baseline + app screendumps ARE the leak comparison, and the serial "
        "tail proves the journey reached its end, so all three are pinned. "
        "1800 s: measured worst case ~2-3 min on this host -- the lane's "
        "multi-phase single-boot bucket, ~10x margin for a loaded host; the "
        "journey's own internal timeouts bound it well under the budget. The "
        "journey attaches no data disk (the arch image boots bare metal), so "
        "none is a prerequisite.",
    ),
    _entry(
        "compositor-occlusion-riscv64",
        "tests/verify_compositor_occlusion_riscv64.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_riscv64(),
         _image("kernel-riscv64/target/riscv64gc-unknown-none-elf/debug/"
                "kernel-riscv64", _KERNEL_RISCV64_ELF_PRODUCER),
         {"kind": "python-module", "name": "PIL",
          "producer": "pip install Pillow (the journey decodes QEMU PPM "
                      "screendumps with it; the lane refuses to launch a "
                      "pixel journey on an interpreter without it)"}],
        ["target/compositor_occlusion_riscv64/baseline_launcher.png",
         "target/compositor_occlusion_riscv64/app_calculator.png",
         "target/compositor_occlusion_riscv64/serial_tail.txt"],
        "target/compositor_occlusion_riscv64",
        "The riscv64 twin of compositor-occlusion-aarch64, same assertions "
        "and same evidence chain. On this arch the Bochs VBE display is the "
        "ONLY scanout (the kernel has no virtio-gpu), so the bochs screendump "
        "is the platform's scanout observation point, not a convenience. Its "
        "first real run exposed the same missing frame-latch defect; the "
        "latch repair in kernel-riscv64/src/display.rs is pinned by "
        "tests/test_compositor_focus_occlusion_arch_contract.py. 1800 s: same "
        "measured worst case and same margin reasoning as its aarch64 twin. "
        "The journey boots the kernel ELF directly with -bios default and "
        "attaches no data disk, so none is a prerequisite.",
    ),
    _entry(
        "fossify-guest-apk",
        "tests/qemu/test_fossify_guest_apk.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _apk_fossify()],
        [],
        "target/verify",
        "Delegates to test_real_apk_acceptance.run_acceptance with --profile "
        "fossify and scope='entry'; single boot. RE-SCOPED GATE (owner "
        "decision, 2027-01-01): this journey is judged provision accepted -> "
        "APK staged -> publisher adopted -> registered with stable UID -> "
        "spawned -> child-runtime entry (the lifecycle STATE walk through "
        "ResourcesReady). The full-app ActivityResumed gate is NOT deleted -- "
        "it moved to the opt-in scope='full' -- because the 6.3 MB "
        "classes.dex parse does not complete within ~21 minutes of guest CPU "
        "time under TCG (recorded 2026-12-23, commit c2ad5672, 'THE TRUE "
        "FINDING': the lifecycle sits at DexParsing; raising the wait cannot "
        "fix it). The gate returns to full scope when a parse-once/cached or "
        "streaming parse makes the full journey feasible. The APK is the "
        "git-ignored real signed fixture (docs/ANDROID_COMPATIBILITY.md "
        "section 5); the suite exits 2 when it is absent (its own fail-closed) "
        "and the lane preflights the fixture, so a skip can never be read as "
        "a pass. Screendumps live in a per-run temp directory and are "
        "deliberately not pinned; evidence is captured stdout plus exit code.",
    ),
    _entry(
        "model-publication-reboot",
        "tests/qemu/test_model_publication_reboot.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _model("kokoro-82m.gguf")],
        ["target/verify/model-lifecycle/publication-reboot.log"],
        "target/verify/model-lifecycle",
        "Multi-boot: provisioning expectations, publication reboot, revocation "
        "reboot. The suite runs `python tools/interos.py build demo` itself "
        "first and provisions the disk via tools/model_provisioning.py. The "
        "depot model kokoro-82m.gguf is a hard prerequisite the suite itself "
        "refuses without (SystemExit at test_model_publication_reboot.py:63-"
        "66); the lane preflights it by name through the model resolver and "
        "never synthesizes it.",
    ),
    # WHY beyond the skip list: the battery already runs this journey with its
    # own 5400 s budget override (run_all_contracts.py SCRIPT_TIMEOUT_OVERRIDES);
    # the lane gates it too, under the lane's fail-closed verdicts and tree
    # kill (see the module docstring). The additions are pinned by name in
    # tests/test_qemu_acceptance_lane_integrity.py.
    _entry(
        "model-trust-reboot",
        "tests/qemu/test_model_trust_reboot.py",
        CLASS_MANDATORY, TIER_FULL, 5400,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _model("embeddinggemma-2-UD-Q4_K_XL.gguf")],
        ["target/verify/model-lifecycle/trust-reboot.log"],
        "target/verify/model-lifecycle",
        "Three-boot F-2 journey: the trust decision survives the reboot, and "
        "the revocation survives it too (MODEL LIST/LOAD/INSTALL across three "
        "TCG boots on the debug-control-plane image). The suite rebuilds the "
        "image itself when the provenance sidecar says it is stale "
        "(ensure_image) and provisions its own fresh data disk every run "
        "(trust-reboot-data.img), so the image is a hard prerequisite the "
        "lane preflights and the disk is not; the depot model "
        "embeddinggemma-2-UD-Q4_K_XL.gguf is the hard prerequisite the suite "
        "itself refuses without (SystemExit at "
        "test_model_trust_reboot.py:216-219) and the lane preflights by name "
        "through the model resolver, never synthesizing it. 5400 s is the "
        "battery's own per-suite override for this journey: the worst case is "
        "an image rebuild + 175 MB provisioning + three TCG boots, observed "
        "~25-45 min; a run past it is wedged, not slow. The transcript log "
        "(written on every path, failures included) is the evidence.",
    ),
    _entry(
        "real-apk-acceptance",
        "tests/qemu/test_real_apk_acceptance.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _apk_fossify()],
        [],
        "target/verify",
        "Single boot with serial staging/trust/commit/launch phases, each "
        "bounded by guest-clock waits. The lane invokes it argless; the "
        "parser's bare-run defaults (mirroring tests/qemu/test_fossify_guest_"
        "apk.py:17,22-24) select the fossify profile and this same fixture, "
        "so the argless run exercises the catalogued journey. Exit 2 on a "
        "missing APK fixture is the suite's own fail-closed "
        "(test_real_apk_acceptance.py:106-108) and the lane preflights the "
        "fixture first. Screendumps are per-run temp files "
        "(lines 250-379) and deliberately not pinned; evidence is captured "
        "stdout plus exit code.",
    ),
    _entry(
        "qemu-audio",
        "tests/test_qemu_audio.py",
        CLASS_MANDATORY, TIER_CORE, 900,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        [],
        "target",
        "WHY the WAV is NOT pinned: the suite itself accepts a backend that "
        "does not flush (test_qemu_audio.py:194-201 prints [INFO] and still "
        "passes), so pinning target/test_ac97_capture.wav would fail a "
        "legitimately green run on a host without an audio backend. The suite "
        "exits 2 when QEMU is missing and 1 when the image is missing "
        "(lines 55-69), fail-closed; evidence is captured stdout plus exit "
        "code. The data disk is self-provisioned when absent (lines 84-87).",
    ),
    _entry(
        "qemu-inference-acceptance",
        "tests/test_qemu_inference_acceptance.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(),
         _image("target/verify/models/gemma-tiny-f32.gguf", _TINY_GEMMA_PRODUCER)],
        ["target/verify/inference_acceptance_serial.log"],
        "target/verify",
        "Single boot but multi-phase (provision the model disk, boot, VFS "
        "import, Agent Manager typing, streaming generation, cancellation), so "
        "it gets the multi-phase budget rather than the bare-boot 900 s. The "
        "synthetic fixture is a legitimate deterministic test input "
        "(run_all_contracts.py:586-593 doctrine), not a fabricated weight; the "
        "suite provisions it itself via tools/model_provisioning.py. The "
        "serial log is the guest's own words.",
    ),
    _entry(
        "recents-bridge-preview",
        "tests/test_recents_bridge_preview.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/test_recents_bridge_calculator.ppm",
         "target/test_recents_bridge_recents.ppm",
         "target/test_recents_drawer_calculator.ppm",
         "target/test_recents_drawer_recents.ppm"],
        "target",
        "Two launch paths (bridge-launched and drawer-launched calculator), "
        "each boot-driven with screendump pixel correlation for Recents' live "
        "previews. The master data disk is copied/truncated to a scratch under "
        "%TEMP% and never written (test_recents_bridge_preview.py:325-337), so "
        "it is not a hard prerequisite. The four screendumps are the evidence. "
        "WHY no transcript pin: the suite writes "
        "target/test_recents_bridge_preview_transcript.txt ONLY on its failure "
        "path (the except block at :498-506) -- it is failure diagnostics, and "
        "pinning it failed every legitimate PASS: the 2027-01-01 lane debut "
        "scored a suite that exited 0 with 'PASSED' and real correlation "
        "numbers as FAIL for the absent transcript -- exactly the defect this "
        "file's docstring predicted for an artifact a suite does not write on "
        "the pass path.",
    ),
    _entry(
        "reboot-recovery",
        "tests/test_reboot_recovery.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER, marker="FILE_WRITE")],
        ["target/recovery_report.json"],
        "target",
        "Two boots with a clean ACPI shutdown between; the JSON report "
        "(test_reboot_recovery.py:356-359) is the evidence. The recovery disk "
        "is scratch (target/recovery_storage.img). WHY the debug-control-plane "
        "image: like persistence, the suite's Session-1 token write uses the "
        "WRITE_FILE verb, which is compiled out of a production image -- the "
        "2027-01-01 lane debut failed it on the production image exactly that "
        "way. The FILE_WRITE marker preflight fails that state closed (BLOCKED, "
        "never a misleading FAIL), and INTEROS_KERNEL_IMAGE points the suite's "
        "own knob at the dev image.",
        env={"INTEROS_KERNEL_IMAGE": _DEV_IMAGE_PATH},
    ),
    _entry(
        "ring3-fault-containment",
        "tests/test_ring3_fault_containment.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER)],
        ["target/verify/fault_containment/fault_containment_serial.log"],
        "target/verify/fault_containment",
        "Fault-containment phases with staged test APKs; the generator is "
        "self-built via cargo (tests/verify_acr_x86.py:131-147, needs a host "
        "Rust toolchain -- noted here, not preflighted, because the suite "
        "builds it itself and fails loudly when cargo is absent). Returns 2 "
        "when QEMU is missing (test_ring3_fault_containment.py:209-210), "
        "fail-closed. The serial log (line 488) is the evidence.",
    ),
    _entry(
        "storage-recovery",
        "tests/test_storage_recovery.py",
        CLASS_MANDATORY, TIER_CORE, 3600,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER)],
        [],
        "target",
        "Three crash/power-loss scenarios, each an abrupt kill plus reboot on "
        "the same disk (abrupt termination, interrupted transaction, journal "
        "ping-pong): three multi-boot cycles earn the top multi-boot budget. "
        "The recovery disk is scratch (target/test_recovery.img, line 215) and "
        "no file artifact is pinned; evidence is captured stdout -- the FSCK "
        "CLEAN lines are the guest's own words.",
    ),
    _entry(
        "verify-pin-and-persistence",
        "tests/test_verify_pin_and_persistence.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        [],
        "target",
        "Fresh-disk lock-screen + swipe-unlock + reboot contract (two boots). "
        "The data disk is scratch (target/test_pin_data.img, line 170) and the "
        "suite's asserts are the evidence; captured stdout plus exit code.",
    ),
    _entry(
        "verify-wallpaper-customization",
        "tests/test_verify_wallpaper_customization.py",
        CLASS_MANDATORY, TIER_CORE, 1800,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/verify/lock_wallpaper_stock.ppm",
         "target/verify/home_wallpaper_night.ppm",
         "target/verify/reboot_lock_stock.ppm",
         "target/verify/reboot_home_night.ppm"],
        "target/verify",
        "Wallpaper apply + reboot-persistence journey; the four screendumps "
        "(lines 642-780) are the evidence that Home uses Night while Lock "
        "keeps Stock, before and across a reboot.",
    ),
    # ------------------------------------------------------- x86 full tier
    _entry(
        "e2e-smartphone-acceptance",
        "tests/test_end_to_end_smartphone_acceptance.py",
        CLASS_MANDATORY, TIER_FULL, 3600,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _module("cryptography")],
        ["target/verify/e2e_acceptance/e2e_00_lockscreen.ppm",
         "target/verify/e2e_acceptance/e2e_01_notes_saved.ppm",
         "target/verify/e2e_acceptance/e2e_02_browser_scrolled.ppm",
         "target/verify/e2e_acceptance/e2e_03_notes_from_recents.ppm",
         "target/verify/e2e_acceptance/e2e_04_reboot_persisted.ppm"],
        "target/verify/e2e_acceptance",
        "Multi-boot (two sessions plus the reboot-persistence phase) over the "
        "acceptance-dev image with host TLS fixtures. The suite asserts the "
        "dev image exists and names its producer itself "
        "(test_end_to_end_smartphone_acceptance.py:808-812); the lane "
        "preflights it first so the journey never starts on a missing image. "
        "The five screendumps (lines 857, 1283, 1360, 1462, 1625) are the "
        "journey's evidence.",
    ),
    _entry(
        "interactive-lifecycle",
        "tests/test_interactive_lifecycle.py",
        CLASS_MANDATORY, TIER_FULL, 7200,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/test_launcher.ppm", "target/test_launcher_final.ppm"],
        "target",
        "The battery's own SCRIPT_TIMEOUT_OVERRIDES budget "
        "(run_all_contracts.py:115-128): 7200 s is the top of the observed "
        "25-45 min spread with a measured worst case of 1.5-2 h; a run past it "
        "is wedged, not slow. The launcher and launcher-final screendumps pin "
        "the journey's start and end. NOTE: importing this suite starts "
        "Device Studio's VNC worker at import time and the suite disables it "
        "(test_interactive_lifecycle.py:33-39); the lane runs it as a script, "
        "the same way the battery does.",
    ),
    _entry(
        "ota-qemu-update",
        "tests/test_ota_qemu_update.py",
        CLASS_MANDATORY, TIER_FULL, 3600,
        [_qemu_x86(),
         _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER)],
        ["target/ota_update/update.img", "target/ota_update/device_data.img"],
        "target/ota_update",
        "Five OTA scenarios (durable update, interrupted update, rollback, "
        "guest-reads-durable-media, untrusted-publisher refusal) over multiple "
        "boots; the scenario images are the evidence. Both the production and "
        "the acceptance-dev image are required: the scenarios move an update "
        "between them.",
    ),
    _entry(
        "lifecycle-stress",
        "tests/test_lifecycle_stress.py",
        CLASS_MANDATORY, TIER_FULL, 5400,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/stress_metrics.json"],
        "target",
        "Ten full smartphone lifecycle iterations with DIAG_STATE telemetry "
        "and leak classification; the JSON report "
        "(test_lifecycle_stress.py:1100-1130) is the machine-readable "
        "evidence. 5400 s covers the ten iterations plus the extended-cycle "
        "option's worst case.",
    ),
    _entry(
        "qemu-voice-refusal-acceptance",
        "tests/test_qemu_voice_refusal_acceptance.py",
        CLASS_MANDATORY, TIER_FULL, 1800,
        [_qemu_x86(), _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER)],
        ["target/verify/voice_refusal_acceptance_serial.log"],
        "target/verify",
        "Boot + SVC_LIST live-registry read + touch probe + PPM pixel read of "
        "the refusal chip: a single boot but a full touch journey, so the "
        "multi-phase budget. The serial log (line 492) is the guest's own "
        "words.",
    ),
    # ---------------------------------------------------- qemu-boot smoke
    _entry(
        "qemu-boot",
        "tests/qemu/test_qemu_boot.py",
        CLASS_MANDATORY, TIER_SMOKE, 900,
        [_qemu_aarch64(), _qemu_riscv64(),
         _image("kernel-aarch64/target/aarch64-unknown-none/debug/"
                "kernel-aarch64", _KERNEL_AARCH64_ELF_PRODUCER),
         _image("kernel-riscv64/target/riscv64gc-unknown-none-elf/debug/"
                "kernel-riscv64", _KERNEL_RISCV64_ELF_PRODUCER),
         _image("target/kernel-aarch64.img", _IMG_AARCH64_FLAT_PRODUCER)],
        [],
        "target",
        "20 s boot windows on aarch64 + riscv64. The suite fails closed when "
        "QEMU is present but nothing booted (test_qemu_boot.py:250-265), and "
        "the lane additionally preflights BOTH QEMU binaries and every boot "
        "artifact, so the suite's 'no QEMU at all => exit 0' skip path "
        "(line 256, 260-265) is unreachable from the gate: an exit 0 from the "
        "lane always means both machines were actually judged. Boot logs live "
        "in per-run temp directories and are deliberately not pinned.",
    ),
    # ------------------------------------------------- environment class
    _entry(
        "e2b-guest-generation",
        "tests/qemu/test_e2b_guest_generation.py",
        CLASS_ENVIRONMENT, TIER_FULL, 21600,
        [_qemu_x86(),
         _image("target/verify/e2e_acceptance/inter-os-bios-tls-dev.img",
                _IMG_ACCEPTANCE_DEV_PRODUCER),
         _model("gemma-4-e2b-it-qat-UD-Q2_K_XL.gguf")],
        [],
        "target/verify/e2b_guest",
        "HOURS-LONG by measurement: the suite's own header bounds the wait in "
        "hours because the two-gigabyte checkpoint is re-read for every token "
        "on a fresh disk (40 s boot + 215 s of tokens measured on a warm disk). "
        "It drives the guest through the Device Studio HTTP surface, which the "
        "suite starts and stops itself (start_studio/stop_studio). The depot "
        "checkpoint and the debug-control-plane image are hard prerequisites "
        "(MODEL INSTALL/LOAD are compiled out of production images). Deferred "
        "from the fast gate by DURATION, not by doubt: run it on a host that "
        "holds the depot, with hours to spare.",
        deferred=True,
    ),
    _entry(
        "build-workflow",
        "tests/test_build_workflow.py",
        CLASS_ENVIRONMENT, TIER_FULL, 1800,
        [],
        [],
        "target",
        "Windows-only: it drives the PowerShell build workflow, not a live "
        "QEMU journey. Catalogued so the 34-vs-skip-list sync is auditable and "
        "the classification is honest about WHY it is outside the gate; it is "
        "gated by the platform, not by a prerequisite the lane can verify.",
    ),
    _entry(
        "hmp-pointer-acceptance",
        "tests/test_qemu_hmp_pointer_acceptance.py",
        CLASS_ENVIRONMENT, TIER_FULL, 900,
        [],
        [],
        "target",
        "Importing this suite imports emulator.server at module scope, which "
        "starts Device Studio's VNC scanout worker at import time -- the side "
        "effect documented at tests/test_interactive_lifecycle.py:33-39. The "
        "lane must not inherit Studio side effects, and the suite is mostly "
        "source-level contracts over emulator/server.py and kernel sources "
        "anyway; it belongs to the Studio-integrated battery, not this gate.",
    ),
    _entry(
        "qemu-embedding-acceptance",
        "tests/test_qemu_embedding_acceptance.py",
        CLASS_ENVIRONMENT, TIER_CORE, 3600,
        [_qemu_x86(),
         _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER),
         _model("embeddinggemma-300M-Q8_0.gguf")],
        ["target/verify/embedding_journey_serial.log"],
        "target/verify",
        "Depot-gated: needs models/embeddinggemma-300M-Q8_0.gguf. The lane "
        "reports the depot's absence and never synthesizes a substitute "
        "(run_all_contracts.py:583-594 doctrine). The suite self-builds the "
        "demo image when missing (test_qemu_embedding_acceptance.py:324-327). "
        "The serial log (line 851) is the evidence when it does run.",
    ),
    _entry(
        "qemu-launcher-retrieval-acceptance",
        "tests/test_qemu_launcher_retrieval_acceptance.py",
        CLASS_ENVIRONMENT, TIER_CORE, 3600,
        [_qemu_x86(),
         _image("target/inter-os-bios.img", _IMG_DEMO_PRODUCER),
         _model("embeddinggemma-2-UD-Q4_K_XL.gguf")],
        ["target/verify/launcher_retrieval_journey_serial.log",
         "target/verify/interos_retrieval_document.txt"],
        "target/verify",
        "Depot-gated: needs models/embeddinggemma-2-UD-Q4_K_XL.gguf. The "
        "retrieval document (line 99) is an input the suite writes and the "
        "serial log (line 612) is the evidence; both are pinned because both "
        "must exist for the journey to have reached its end.",
    ),
]

# WHY these sets are derived and not hand-maintained: the classification lives
# in exactly one place (each entry's "class" field) and every consumer reads
# the same derivation, so a future entry cannot be mandatory in one place and
# environment in another.
MANDATORY_ENTRIES = tuple(e for e in ENTRIES if e["class"] == CLASS_MANDATORY)
ENVIRONMENT_ENTRIES = tuple(e for e in ENTRIES if e["class"] == CLASS_ENVIRONMENT)
DEFERRED_ENTRIES = tuple(e for e in ENTRIES if e["deferred"])

_KNOWN_CLASSES = (CLASS_MANDATORY, CLASS_ENVIRONMENT)
_KNOWN_TIERS = TIER_ORDER
_KNOWN_REQUIRES = ("qemu", "image", "python-module", "apk", "model")


class ManifestError(ValueError):
    """The catalogue violates its own schema. WHY an error, not a filter: a
    catalogue that fails validation cannot be trusted to classify anything, so
    the lane refuses to run rather than running on a part of the table."""


def validate(entries=None):
    """Schema-check the catalogue; raise ManifestError naming the first defect.

    WHAT is checked: unique non-empty slug ids; .py scripts; known class/tier;
    positive timeouts; requires that are dicts of a known kind, each naming a
    producer; expected_artifacts and requires as lists; a non-empty artifact
    dir; a non-empty why; deferred only on environment entries; no duplicate
    scripts. WHAT is deliberately NOT checked here: that the scripts exist and
    that the artefacts are on disk -- those are runtime facts the runner checks
    per selection, and the integrity test pins the catalogue-vs-skip-list sync.
    """
    entries = ENTRIES if entries is None else entries
    seen_ids = set()
    seen_scripts = set()
    for entry in entries:
        where = entry.get("id", "<missing id>")
        for field in ("id", "script", "invocation", "class", "tier", "timeout_s",
                      "requires", "expected_artifacts", "artifact_dir", "why"):
            if field not in entry:
                raise ManifestError("entry %r is missing field %r" % (where, field))
        if not entry["id"] or not isinstance(entry["id"], str):
            raise ManifestError("entry %r has an empty or non-string id" % where)
        if entry["id"] in seen_ids:
            raise ManifestError("duplicate entry id %r" % entry["id"])
        seen_ids.add(entry["id"])
        if not entry["script"].endswith(".py"):
            raise ManifestError("entry %r: script %r is not a .py path"
                                % (where, entry["script"]))
        if entry["script"] in seen_scripts:
            raise ManifestError("duplicate script %r (entries %r)"
                                % (entry["script"], where))
        seen_scripts.add(entry["script"])
        if entry["class"] not in _KNOWN_CLASSES:
            raise ManifestError("entry %r: unknown class %r"
                                % (where, entry["class"]))
        if entry["tier"] not in _KNOWN_TIERS:
            raise ManifestError("entry %r: unknown tier %r"
                                % (where, entry["tier"]))
        if not isinstance(entry["timeout_s"], (int, float)) or entry["timeout_s"] <= 0:
            raise ManifestError("entry %r: timeout_s must be positive" % where)
        if not isinstance(entry["requires"], list):
            raise ManifestError("entry %r: requires must be a list" % where)
        for require in entry["requires"]:
            if not isinstance(require, dict) or "kind" not in require:
                raise ManifestError("entry %r: malformed require %r" % (where, require))
            if require["kind"] not in _KNOWN_REQUIRES:
                raise ManifestError("entry %r: unknown require kind %r"
                                    % (where, require["kind"]))
            producer = require.get("producer")
            if not producer or not isinstance(producer, str):
                raise ManifestError(
                    "entry %r: require %r names no producer command; a "
                    "prerequisite the lane cannot name a producer for is a "
                    "BLOCKED verdict nobody can act on" % (where, require))
        if not isinstance(entry["expected_artifacts"], list):
            raise ManifestError("entry %r: expected_artifacts must be a list" % where)
        if not entry["artifact_dir"]:
            raise ManifestError("entry %r: artifact_dir must not be empty" % where)
        if not entry["why"] or not isinstance(entry["why"], str):
            raise ManifestError("entry %r: why must not be empty" % where)
        if entry["deferred"] and entry["class"] != CLASS_ENVIRONMENT:
            raise ManifestError("entry %r: deferred is only meaningful on "
                                "environment entries" % where)
    return True


def selected_ids(tier=TIER_FULL, only=None, skip=None):
    """The catalogue ids a run would select, in catalogue order.

    WHY mandatory-only: the gate IS the mandatory journeys. Environment
    entries are reported by the runner (counts, names, why) but never launched,
    so a run's exit code never depends on a depot file, a Windows workflow, or
    a Studio import. WHY cumulative: see TIER_ORDER.
    """
    validate()
    if tier not in _KNOWN_TIERS:
        raise ManifestError("unknown tier %r" % tier)
    allowed_tiers = set(_KNOWN_TIERS[:_KNOWN_TIERS.index(tier) + 1])
    only_set = None
    if only:
        unknown = [i for i in only if i not in {e["id"] for e in ENTRIES}]
        if unknown:
            raise ManifestError("--only names unknown id(s): %s" % ", ".join(unknown))
        only_set = set(only)
    skip_set = set(skip or ())
    unknown_skips = [i for i in skip_set if i not in {e["id"] for e in ENTRIES}]
    if unknown_skips:
        raise ManifestError("--skip names unknown id(s): %s" % ", ".join(unknown_skips))
    selected = []
    for entry in ENTRIES:
        if entry["class"] != CLASS_MANDATORY:
            continue
        if entry["tier"] not in allowed_tiers:
            continue
        if only_set is not None and entry["id"] not in only_set:
            continue
        if entry["id"] in skip_set:
            continue
        selected.append(entry["id"])
    return selected