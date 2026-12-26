#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core Developer CLI (interos)
=====================================
Unified CLI tool for building, packaging, verifying, testing, and hot-deploying
InterOS Core kernels and sovereign Rust Mobile Application Packages (.rapp).

Usage:
  python tools/interos.py doctor
  python tools/interos.py build [--target x86_64|aarch64|riscv64|all|<app_name>]
  python tools/interos.py test [--target unit|kernel|x86_64|aarch64|riscv64|qemu|lifecycle|contracts|security|stress|recovery|persistence|storage_recovery|watchdog|ota|inference|fault_containment|audio|smartphone|all]
  python tools/interos.py new <app_name> [--template basic|sensor]
  python tools/interos.py package <app_name> [--output dist/<app_name>.rapp]
  python tools/interos.py package-v5 <app_name> [--output dist/<app_name>.rapp]
  python tools/interos.py sign <package_or_file> [--key <key_path>]
  python tools/interos.py verify <package.rapp> [--pq-root <mldsa65_public_key>]
  python tools/interos.py install <package_path> [--port 4300]
  python tools/interos.py trust <package.rapp> [--publisher developer] [--port 4300]
  python tools/interos.py run <app_name> [--target x86_64-unknown-none] [--port 4300]
  python tools/interos.py stop <app_name> [--port 4300]
  python tools/interos.py restart <app_name> [--port 4300]
  python tools/interos.py logs [--port 4300] [--serial]
  python tools/interos.py devices
  python tools/interos.py snapshot [--name <name>] [--port 4300]
  python tools/interos.py inspect <package_or_target>
  python tools/interos.py list [--port 4300]
  python tools/interos.py uninstall <app_name> [--port 4300]
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import socket
import struct
import time
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))
APPS_DIR = WORKSPACE_ROOT / "apps"
DIST_DIR = WORKSPACE_ROOT / "dist"
PACKAGES_DIR = WORKSPACE_ROOT / "packages"
TARGET_DIR = WORKSPACE_ROOT / "target"
REPO_ROOT = WORKSPACE_ROOT

SDK_MANIFEST = WORKSPACE_ROOT / "sdk" / "rust" / "interos-std" / "Cargo.toml"


def sdk_version() -> str:
    """The version the platform's own SDK crate publishes.

    WHY it is read rather than written here: a scaffold that stamps a minimum
    SDK version the platform never published describes a requirement no device
    can satisfy, and a number copied into two places drifts the first time only
    one of them is updated.
    """
    for line in SDK_MANIFEST.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("version"):
            _, _, value = stripped.partition("=")
            return value.strip().strip('"')
    raise RuntimeError(f"no version field in {SDK_MANIFEST}")


RAPP_CAPABILITY_IDS = {
    "CAP_LOGGING": 1, "CAP_FRAMEBUFFER": 2, "CAP_TIMER": 3, "CAP_HARDWARE_IO": 4,
    "CAP_IPC_SEND": 5, "CAP_IPC_RECEIVE": 6, "CAP_PROCESS_SPAWN": 7, "CAP_PROCESS_KILL": 8,
    "CAP_FILESYSTEM_READ": 9, "CAP_FILESYSTEM_WRITE": 10, "CAP_STORAGE_RAW": 11,
    "CAP_NETWORK_SOCKET": 12, "CAP_NETWORK_SEND": 13, "CAP_NETWORK_RECEIVE": 14,
    "CAP_SHM_PRODUCER": 15, "CAP_SHM_CONSUMER": 16, "CAP_EVENT_POLL": 17, "CAP_SYSTEM_CONTROL": 18,
    # Domain-scoped SystemControl identifiers from the same ABI table.
    "CAP_SYSTEM_CONTROL_POWER": 19,
    "CAP_SYSTEM_CONTROL_TELEPHONY": 20,
    "CAP_SYSTEM_CONTROL_AUDIO": 21,
    "CAP_SYSTEM_CONTROL_CAMERA": 22,
    "CAP_SYSTEM_CONTROL_SENSOR": 23,
    "CAP_REALTIME_CLOCK": 24,
    # The content layer: the shared document index and the system-wide intent
    # registry. CAP_CONTENT_INDEX reads the index and the registry; it does not
    # open the documents the index describes. CAP_CONTENT_INTENT dispatches an
    # intent to the package that declared a handler for it; it is not
    # CAP_PROCESS_SPAWN, because it can only reach the one package the
    # registry names.
    "CAP_CONTENT_INDEX": 25,
    "CAP_CONTENT_INTENT": 26,
    # AC'97 PCM output. Separate from CAP_SYSTEM_CONTROL_AUDIO (21), which is
    # the mixer/feedback control object: a player needs exactly the authority
    # to open, feed and close the PCM stream, not system audio policy.
    "CAP_AUDIO_STREAM": 28,
    # Reading the pixels of another task's display surface. The task switcher
    # needs this and nothing else does, so it is named on its own rather than
    # folded into framebuffer authority.
    "CAP_SURFACE_CAPTURE": 27,
    # Anonymous memory mapping and userspace heap management.
    "CAP_MEMORY_HEAP": 29,
    # Spawning execution threads and managing thread-local storage.
    "CAP_PROCESS_THREADS": 30,

    # The extension ids 31, 32, 40, 41 and 42 name the kernel's own capability
    # types. They are the same types, rights and object scopes the enforcing
    # syscalls check -- a manifest that names one asks for authority the device
    # can already grant and already audits, rather than for a second, weaker
    # authority of its own.
    #
    # WHY the names below are the kernel's names: the canonical spelling of a
    # capability is the one the kernel prints and enforces, and a host alias
    # that renamed it would be a second spelling for the same authority.
    #
    # WHY this ladder has holes: the kernel's manifest parser accepts exactly
    # 1..=32 plus 40, 41 and 42. The kernel also knows ids 33..=39 and 43,
    # but no signed manifest may declare them: 33 agent.task and 34
    # voice.service are consent-gated per tool at runtime, 35 audio.capture
    # is the microphone itself, 36 webview.bridge binds native callbacks into
    # an untrusted script context (and 37 webview.service has no enforcement
    # site at all), 38 crypto.entropy and 39 tls.trust.read are minted by the
    # kernel per audited built-in app, and 43 ota.management is the update
    # authority, which has no guest consumer and must not be obtainable. A
    # host surface that offered one of them would mint a manifest the kernel
    # refuses.
    "CAP_AI_INFERENCE": 31,            # ai.inference: the on-device inference service.
    "CAP_SEARCH_SERVICE": 32,         # search.service: the system semantic search service.
    "CAP_AI_RESOURCE_DISCOVERY": 40,  # ai.resource_discovery: the AI model resource namespace.
    "CAP_PACKAGE_INSTALL": 41,        # package.install: the device-wide package registry.
    "CAP_SURFACE_CREATE": 42,         # surface.create: application-owned compositor surfaces.

    # Template-facing aliases.
    #
    # WHY every alias here must resolve to a capability whose documented type
    # actually delivers what the name promises: an alias is how a template ends
    # up holding authority nobody intended to hand it. An alias may only
    # restate an identifier above or narrow it to a documented sub-domain.
    "CAP_WINDOW_FOCUS": 17,          # EventPoll: input and event queues.
    "CAP_SECURE_STORAGE": 10,        # FileSystemWrite: sandboxed VFS persistence.
    "CAP_SENSOR_ACCEL": 23,          # SystemControl scoped to the sensor domain.
    "CAP_SENSOR_GYRO": 23,
    "CAP_SENSOR_HR": 23,
}

# Identifiers a template-facing alias must never resolve to, because handing one
# to a generated app would grant authority unrelated to what the template does:
# raw hardware bus access, raw block storage, IPC to a chosen endpoint, process
# control, or device-wide administration.
ALIAS_FORBIDDEN_CAPABILITY_IDS = frozenset({4, 5, 6, 7, 8, 11, 18})

TEMPLATES = {
    "basic": {
        "title": "Basic App",
        "description": "Standard #![no_std] Rust mobile app with UI frontend",
        "permissions": ["CAP_LOGGING", "CAP_WINDOW_FOCUS"],
    },
    "sensor": {
        "title": "Sensor Telemetry Hub",
        # WHY the sensor permissions are the sensor domain of SystemControl:
        # sys_sensor_read is gated on SERVICE_SENSOR_CONTROL_OBJECT, which is
        # capability 23. Mapping these to raw port I/O or to the timer would have
        # granted a telemetry app hardware bus access it cannot use.
        "description": (
            "Reads the IMU, accelerometer and biometric sensors through the "
            "sensor domain of SystemControl (capability 23)"
        ),
        "permissions": ["CAP_SENSOR_ACCEL", "CAP_SENSOR_GYRO", "CAP_SENSOR_HR"],
    },
}

SUPPORTED_DEVICES = {
    "x86_64": {
        "name": "InterOS x86_64 PC / VM",
        "arch": "x86_64",
        "machine": "pc-q35",
        "cpu": "qemu64",
        "boot_type": "BIOS/MBR Bootloader",
        "image": "target/inter-os-bios.img",
        "status": "Canonical QEMU Phone contract; build/runtime validation is explicit and evidence-based",
    },
    "aarch64": {
        "name": "InterOS AArch64 Virt Mobile",
        "arch": "aarch64",
        "machine": "virt",
        "cpu": "cortex-a53",
        "boot_type": "Direct Kernel flat arm64 Image",
        "image": "target/kernel-aarch64.img",
        "status": "Boot-verified in QEMU virt from the flat Image; physical hardware source-only",
    },
    "riscv64": {
        "name": "InterOS RISC-V Virt Mobile",
        "arch": "riscv64",
        "machine": "virt",
        "cpu": "rv64",
        "boot_type": "OpenSBI / Direct Kernel ELF",
        "image": "target/riscv64gc-unknown-none-elf/debug/kernel-riscv64",
        "status": "Boot-verified in QEMU virt (U-mode syscall round trip); physical hardware source-only",
    },
}

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


def log(msg, prefix="[*]"):
    print(f"{prefix} {msg}")


def log_success(msg):
    print(f"[OK] {msg}")


def log_error(msg):
    print(f"[ERROR] {msg}", file=sys.stderr)


def log_warn(msg):
    print(f"[WARN] {msg}")


def find_binary(name):
    """Find binary in PATH or common user tool directories."""
    p = shutil.which(name)
    if p:
        return p
    common_dirs = [
        Path.home() / "qemu",
        Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "qemu",
    ]
    if "QEMU_PATH" in os.environ:
        common_dirs.insert(0, Path(os.environ["QEMU_PATH"]))
    if "QEMU_DIR" in os.environ:
        common_dirs.insert(0, Path(os.environ["QEMU_DIR"]))
    for d in common_dirs:
        candidate = d / f"{name}.exe" if sys.platform == "win32" else d / name
        if candidate.exists():
            return str(candidate)
    return None


# =============================================================================
# COMMAND: doctor
# =============================================================================
def cmd_doctor(args):
    print("=" * 64)
    print("  InterOS Core Environment Diagnostic & Doctor")
    print("=" * 64)

    all_passed = True

    # 1. Rust Compiler
    rustc_path = shutil.which("rustc")
    if rustc_path:
        res = subprocess.run(["rustc", "--version"], capture_output=True, text=True)
        v = res.stdout.strip()
        log_success(f"Rust compiler: {v}")
    else:
        log_error("rustc not found in PATH")
        all_passed = False

    # 2. Cargo
    cargo_path = shutil.which("cargo")
    if cargo_path:
        res = subprocess.run(["cargo", "--version"], capture_output=True, text=True)
        log_success(f"Cargo: {res.stdout.strip()}")
    else:
        log_error("cargo not found in PATH")
        all_passed = False

    # 3. Rust Targets
    target_triples = [
        "x86_64-unknown-none",
        "aarch64-unknown-none",
        "riscv64gc-unknown-none-elf",
    ]
    installed_targets = []
    try:
        res = subprocess.run(["rustup", "target", "list", "--installed"], capture_output=True, text=True)
        if res.returncode == 0:
            installed_targets = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except Exception:
        pass

    for t in target_triples:
        if t in installed_targets:
            log_success(f"Rust target installed: {t}")
        else:
            log_warn(f"Rust target missing: {t} (Run: rustup target add {t})")
            all_passed = False

    # 4. QEMU Emulators
    qemu_binaries = {
        "x86_64": "qemu-system-x86_64",
        "aarch64": "qemu-system-aarch64",
        "riscv64": "qemu-system-riscv64",
    }
    for arch, qbin in qemu_binaries.items():
        found = find_binary(qbin)
        if found:
            log_success(f"QEMU {arch} emulator: {found}")
        else:
            log_error(f"QEMU {arch} emulator ({qbin}) not found")
            all_passed = False

    # 5. Python Cryptography
    try:
        import cryptography
        log_success(f"Python cryptography: v{cryptography.__version__}")
    except ImportError:
        log_error("Python 'cryptography' library not installed (Run: pip install cryptography)")
        all_passed = False

    # 6. Disk Builder (boot crate)
    boot_cargo = WORKSPACE_ROOT / "boot" / "Cargo.toml"
    if boot_cargo.exists():
        log_success(f"BIOS Disk image builder: {boot_cargo.relative_to(WORKSPACE_ROOT)}")
    else:
        log_error("boot/Cargo.toml missing")
        all_passed = False

    # 7. Canonical QEMU Phone manifest
    manifest = WORKSPACE_ROOT / "platform" / "x86_64" / "userspace-manifest.json"
    if manifest.exists():
        log_success(f"Canonical QEMU userspace manifest: {manifest.relative_to(WORKSPACE_ROOT)}")
    else:
        log_error(f"Canonical QEMU userspace manifest missing: {manifest}")
        all_passed = False

    # 7. Device Studio Port Status
    port = getattr(args, "port", 4300)
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/status", method="GET")
        with urllib.request.urlopen(req, timeout=1) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            log_success(f"Device Studio server active on port {port} (Platform: {data.get('platform', 'InterOS')})")
    except Exception:
        log_warn(f"Device Studio server not running on port {port} (Run: python emulator/server.py)")

    print("-" * 64)
    if all_passed:
        log_success("All core prerequisites and compilation targets are ready!")
        return 0
    else:
        log_warn("Some prerequisites are missing or need configuration.")
        return 1


# =============================================================================
# COMMAND: build
# =============================================================================
USERSPACE_MANIFEST = WORKSPACE_ROOT / "platform" / "x86_64" / "userspace-manifest.json"

def _load_x86_userspace_manifest():
    if not USERSPACE_MANIFEST.exists():
        raise RuntimeError(f"Canonical userspace manifest missing: {USERSPACE_MANIFEST}")
    try:
        data = json.loads(USERSPACE_MANIFEST.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Invalid userspace manifest: {exc}") from exc
    required = data.get("required")
    if not isinstance(required, list) or not required:
        raise RuntimeError("Canonical userspace manifest has no required artifacts")
    return data


def _resolve_llvm_strip():
    """Find llvm-strip (rustc sysroot first, then PATH)."""
    try:
        r = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        r = None
    if r is not None:
        sysroot = Path(r.stdout.strip())
        patterns = ["lib/rustlib/**/llvm-strip"]
        if sys.platform == "win32":
            patterns.append("lib/rustlib/**/llvm-strip.exe")
        for pattern in patterns:
            matches = list(sysroot.glob(pattern))
            if matches:
                return matches[0]
    on_path = shutil.which("llvm-strip")
    if on_path:
        return Path(on_path)
    return None


def _strip_embedded_elf(elf_path):
    """Strip debuginfo from one userspace ELF before the kernel embeds it.

    The kernel embeds every daemon ELF into its .rodata, so any debuginfo here
    is copied verbatim into the boot image: a 314MB image and a multi-minute
    int13h boot under TCG (see the [profile.dev] comment in Cargo.toml).
    Stripping lives in this artifact pipeline, NOT in [profile.dev]: ordinary
    developer builds keep their symbols for GDB.
    """
    strip_tool = _resolve_llvm_strip() or shutil.which("strip")
    if strip_tool is None:
        log_error("No llvm-strip/strip found; refusing to embed unstripped debuginfo into the kernel image")
        return False
    res = subprocess.run(
        [str(strip_tool), "--strip-debug", "--strip-unneeded", str(elf_path)],
        capture_output=True, text=True, check=False,
    )
    if res.returncode != 0:
        log_error(f"strip failed on {elf_path}: {res.stderr}")
        return False
    return True


def _cargo_build_manifest(manifest_path, target, bin_name=None):
    cmd = [
        "cargo", "build", "--locked",
        "--manifest-path", str(WORKSPACE_ROOT / manifest_path),
        "--target", target,
    ]
    if bin_name:
        cmd.extend(["--bin", bin_name])
    log(f"Building {bin_name or manifest_path} [{target}]...")
    env = dict(os.environ)
    if target == "x86_64-unknown-none":
        env["RUSTFLAGS"] = "-C relocation-model=static -C link-arg=-Ttext=0x00400000 -C link-arg=-no-pie -C opt-level=3 -C link-arg=-z -C link-arg=norelro --cfg curve25519_dalek_backend=\"fiat\""
    return subprocess.run(cmd, cwd=str(WORKSPACE_ROOT), env=env).returncode


def _build_arch_userspace(arch):
    """Build and strip the userspace graph for aarch64/riscv64 before the
    kernel build: both kernels embed these ELFs into .rodata via
    include_bytes!, so an unstripped artifact ships its debuginfo in every
    boot image (the x86_64 path enforces the same rule in _build_x86_userspace)."""
    log(f"Building canonical {arch} userspace via tools/build_userspace.py...")
    rc = subprocess.run(
        [sys.executable, str(WORKSPACE_ROOT / "tools" / "build_userspace.py"), "--arch", arch],
        cwd=str(WORKSPACE_ROOT),
    ).returncode
    if rc != 0:
        log_error(f"{arch} userspace build failed")
        return False
    return True


def _build_x86_userspace():
    ps1 = WORKSPACE_ROOT / "tools" / "build_userspace.ps1"
    if sys.platform == "win32" and ps1.exists():
        log("Building canonical x86_64 userspace via tools/build_userspace.ps1...")
        rc = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1)], cwd=str(WORKSPACE_ROOT)).returncode
        if rc == 0:
            return True
        log_warn("build_userspace.ps1 returned error, falling back to manifest builder")
    manifest = _load_x86_userspace_manifest()
    target = manifest["target_triple"]
    output_root = WORKSPACE_ROOT / manifest["output_root"]
    output_root.mkdir(parents=True, exist_ok=True)

    for item in manifest["required"]:
        name = item["name"]
        if item["kind"] == "system-service":
            rc = _cargo_build_manifest(item["manifest"], target, name)
        else:
            rc = _cargo_build_manifest(item["manifest"], target)
        if rc != 0:
            log_error(f"Userspace artifact build failed: {name}")
            return False

        built = output_root / name
        if not built.exists():
            alt = output_root / f"{name}.elf"
            if alt.exists():
                built = alt
        if not built.exists():
            log_error(f"Expected userspace ELF was not produced: {built}")
            return False

        if not _strip_embedded_elf(built):
            return False

        # Keep the exact path consumed by kernel/src/task/images.rs.
        if built != output_root / name:
            shutil.copy2(built, output_root / name)

    missing = [item["name"] for item in manifest["required"] if not (output_root / item["name"]).is_file()]
    if missing:
        log_error("Canonical userspace graph is incomplete: " + ", ".join(missing))
        return False
    log_success(f"Canonical x86_64 userspace graph ready ({len(manifest['required'])} ELF artifacts).")
    return True


def _build_x86_kernel_and_image():
    if not _build_x86_userspace():
        return 1

    log("Building InterOS Kernel [x86_64-unknown-none]...")
    # WHY release is the default here: the kernel IS the compositor and the
    # framebuffer writer, so its profile is the frame cost. Measured on this
    # repo, under QEMU's TCG accelerator at 720x1440, the same boot flips in a
    # 32.5M-rdtsc-cycle median as a release kernel against 44.3M as a debug
    # kernel, and the debug worst case is 94.3M against release's 41.8M. That is
    # the guest's single largest fixed cost, so shipping a debug kernel pays for
    # a speed the device does not have.
    #
    # WHY debug is still reachable: a profile switch is only trustworthy if it
    # can be turned back. `INTEROS_KERNEL_PROFILE=debug` builds the original
    # artefact so the two can be compared without editing the build.
    kernel_profile = os.environ.get("INTEROS_KERNEL_PROFILE", "release").strip().lower()
    if kernel_profile not in ("release", "debug"):
        kernel_profile = "release"
    cargo_build = [
        "cargo", "build", "--locked",
        "--manifest-path", "kernel/Cargo.toml",
        "--target", "x86_64-unknown-none"
    ]
    if kernel_profile == "release":
        cargo_build.append("--release")
    # WHY this is an explicit, loud opt-in: the COM1 console is an unauthenticated
    # control plane. The `debug-control-plane` cargo feature compiles IN verbs that
    # unlock the owner account without consulting a biometric matcher
    # (FINGERPRINT_INJECT), fabricate battery telemetry (BATTERY_SET), cut the radios
    # (KILLSWITCH_TOGGLE), read/write arbitrary guest paths (READ_FILE/WRITE_FILE),
    # mint a RAPP publisher trust root (RAPP_TRUST), install/revoke TLS trust anchors
    # (TLS_TRUST_BEGIN/CHUNK/COMMIT/REVOKE and the single-line TLS_TRUST), change the
    # panic policy (PANIC_POLICY SET) and force a kernel panic (TRIGGER_KERNEL_PANIC).
    # They are OFF by default and must never reach a production or `build demo` image
    # by accident. Only a developer who sets INTEROS_DEBUG_CONTROL_PLANE=1 gets them,
    # and the build announces it loudly. There is no runtime switch: with the feature
    # off those handlers are not in the binary at all, so no serial line can re-enable
    # them. Input injection, diagnostics, the read-only TLS_TRUST_LIST / PANIC_POLICY
    # GET observers and the path-confined STUDIO_FS channel are unaffected and stay
    # available in every build.
    debug_control_plane = os.environ.get("INTEROS_DEBUG_CONTROL_PLANE", "").strip().lower()
    features = []
    if debug_control_plane in ("1", "true", "yes", "on"):
        cargo_build += ["--features", "debug-control-plane"]
        features.append("debug-control-plane")
        log_warn("=" * 72)
        log_warn("DEBUG CONTROL PLANE ENABLED (INTEROS_DEBUG_CONTROL_PLANE=1).")
        log_warn("This kernel build COMPILES IN unauthenticated serial verbs that")
        log_warn("unlock the owner account, inject synthetic battery telemetry,")
        log_warn("toggle the hardware kill-switches, read/write arbitrary guest")
        log_warn("paths, mint RAPP publisher trust roots, install/revoke TLS trust")
        log_warn("anchors, change the panic policy, force a kernel panic and end")
        log_warn("the device's session (REBOOT/RESET, SHUTDOWN/POWEROFF)")
        log_warn("(FINGERPRINT_INJECT, BATTERY_SET, KILLSWITCH_TOGGLE, READ_FILE,")
        log_warn("WRITE_FILE, RAPP_TRUST, OTA_TRUST, TLS_TRUST*, PANIC_POLICY SET,")
        log_warn("TRIGGER_KERNEL_PANIC, REBOOT, RESET, SHUTDOWN, POWEROFF).")
        log_warn("DEVELOPMENT ONLY -- never ship or demo this image.")
        log_warn("=" * 72)
    else:
        log("Kernel debug control plane: DISABLED (production default; set "
            "INTEROS_DEBUG_CONTROL_PLANE=1 to opt in for development only).")

    is_debug_cp = "debug-control-plane" in features
    cargo_env = dict(os.environ)
    if is_debug_cp:
        target_base = WORKSPACE_ROOT / "target" / "kernel-debug-cp"
        cargo_env["CARGO_TARGET_DIR"] = str(target_base)
        target_mirror = WORKSPACE_ROOT / "target" / "verify" / "e2e_acceptance" / "kernel-debug-cp"
        img_path = WORKSPACE_ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
    else:
        target_base = Path(os.environ["CARGO_TARGET_DIR"]) if "CARGO_TARGET_DIR" in os.environ else (WORKSPACE_ROOT / "kernel" / "target")
        target_mirror = WORKSPACE_ROOT / "target" / "x86_64-unknown-none" / kernel_profile / "kernel"
        img_path = TARGET_DIR / "inter-os-bios.img"

    canonical_kernel = target_base / "x86_64-unknown-none" / kernel_profile / "kernel"
    if canonical_kernel.exists():
        try:
            canonical_kernel.unlink()
        except OSError:
            pass

    res = subprocess.run(cargo_build, cwd=str(WORKSPACE_ROOT), env=cargo_env)
    if res.returncode != 0:
        log_error("x86_64 kernel build failed")
        return res.returncode

    if not canonical_kernel.exists():
        log_error(f"Kernel artifact missing after successful cargo build: {canonical_kernel}")
        return 1

    target_mirror.parent.mkdir(parents=True, exist_ok=True)
    if canonical_kernel.resolve() != target_mirror.resolve():
        shutil.copy2(canonical_kernel, target_mirror)
    kernel_path = canonical_kernel

    img_path.parent.mkdir(parents=True, exist_ok=True)
    log(f"Packaging QEMU Phone BIOS image ({img_path.name})...")
    res = subprocess.run([
        "cargo", "run", "--locked",
        "--manifest-path", "boot/Cargo.toml",
        "--", str(kernel_path), str(img_path.relative_to(WORKSPACE_ROOT)).replace("\\", "/")
    ], cwd=str(WORKSPACE_ROOT))
    if res.returncode != 0:
        log_error("BIOS disk image packaging failed")
        return res.returncode

    if not img_path.exists():
        log_error(f"Boot image missing after packaging: {img_path}")
        return 1

    try:
        from tools.image_provenance import create_provenance_manifest
        embedded_json = target_base / "x86_64-unknown-none" / kernel_profile / "build"
        out_json = None
        for p in embedded_json.glob("kernel-*/out/embedded_image_digests.json"):
            out_json = p
            break
        manifest_path = create_provenance_manifest(
            img_path,
            canonical_kernel,
            profile=kernel_profile,
            features=features,
            embedded_digests_json=out_json,
        )
        log_success(f"Build provenance manifest generated: {manifest_path.name}")
    except Exception as e:
        log_warn(f"Notice: provenance manifest generation: {e}")

    log_success(f"x86_64 QEMU Phone image ready: {img_path.relative_to(WORKSPACE_ROOT)} ({img_path.stat().st_size} bytes)")
    return 0


# =============================================================================
# AArch64 flat arm64 Image packing
# =============================================================================
# WHY this step exists at all: `cargo build` stops at an ELF, and an ELF can
# never reach the device tree. QEMU's arm64 direct boot only hands the FDT
# address to the kernel for a *flat* file passed to -kernel: hw/arm/boot.c's
# load_aarch64_image() loads the whole file at `loader_start + text_offset` and
# runs a stub whose first instruction is `ldr x0, arg`, so x0 is the DTB. An ELF
# is entered at its own entry point with x0 = 0 instead, so kernel-aarch64's FDT
# parser is never given a blob to walk and every device-tree discovery silently
# degrades to the built-in defaults it prints as defaults. Nothing in this
# repository produced the flat Image, which is why the aarch64 leg of
# tests/qemu/test_qemu_boot.py could only ever report NOT BUILT (issue #175).
#
# WHY the segments are re-laid in Python instead of shelling out to objcopy: no
# objcopy is on PATH on the Windows hosts this repo is developed on, and the only
# copies are inside a rustup toolchain's private `lib/rustlib/<host>/bin/`
# directory, whose layout is a toolchain implementation detail, not an interface.
# A packaging step that succeeds only while one particular toolchain happens to
# be installed is not a packaging step. The output of this function is
# byte-for-byte identical to `llvm-objcopy -O binary` on the same ELF (checked
# against the kernel-aarch64 debug ELF on 2026-11-02).
AARCH64_KERNEL_DIR = WORKSPACE_ROOT / "kernel-aarch64"
AARCH64_TARGET_TRIPLE = "aarch64-unknown-none"
AARCH64_FLAT_IMAGE = TARGET_DIR / "kernel-aarch64.img"

# ELF64 / arm64 boot-header fields, from the ELF and arm64 boot specifications.
ELF64_IDENT = b"\x7fELF"
ELF64_CLASS = 2
ELF64_MACHINE_AARCH64 = 183
ELF_PT_LOAD = 1
ARM64_MAGIC_OFFSET = 0x38
ARM64_MAGIC_VALUE = b"ARM\x64"
ARM64_TEXT_OFFSET_FIELD = 0x08
ARM64_IMAGE_SIZE_FIELD = 0x10


def resolve_aarch64_kernel_elf(profile="debug"):
    target_base = Path(os.environ["CARGO_TARGET_DIR"]) if "CARGO_TARGET_DIR" in os.environ else (AARCH64_KERNEL_DIR / "target")
    canonical = target_base / AARCH64_TARGET_TRIPLE / profile / "kernel-aarch64"
    if canonical.exists():
        return canonical
    target_mirror = TARGET_DIR / AARCH64_TARGET_TRIPLE / profile / "kernel-aarch64"
    if target_mirror.exists():
        return target_mirror
    return canonical


def aarch64_elf_candidates():
    """Compatibility helper returning candidates in deterministic order."""
    candidates = []
    for root in (AARCH64_KERNEL_DIR / "target", TARGET_DIR):
        for profile in ("debug", "release"):
            candidates.append(root / AARCH64_TARGET_TRIPLE / profile / "kernel-aarch64")
    return candidates


def pack_aarch64_flat_image(elf_path, image_path):
    """Relays an AArch64 ELF's PT_LOAD segments as a flat arm64 Image.

    The image's byte 0 is the byte the linker placed at the lowest physical
    address, so the flat file occupies the initialized part of the physical
    window the kernel was linked for; gaps between segments are zero-filled and
    a segment's `memsz` beyond its `filesz` is omitted entirely, because that
    region is `.bss`/stack scratch -- `_start` clears it, and the boot header's
    `image_size` reserves the full window so the stack and heap that follow sit
    at their linked addresses.

    Returns the packed image's size, or None when the ELF cannot be packed; a
    caller must not write an artefact it cannot vouch for.
    """
    data = Path(elf_path).read_bytes()
    if data[:len(ELF64_IDENT)] != ELF64_IDENT or data[4] != ELF64_CLASS:
        log_error(f"{elf_path} is not an ELF64 object; refusing to pack it")
        return None

    (_, _, e_machine, _, e_entry, e_phoff, _, _, _, e_phentsize, e_phnum,
     _, _, _) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    if e_machine != ELF64_MACHINE_AARCH64:
        log_error(f"{elf_path} is not an AArch64 object (e_machine={e_machine})")
        return None

    segments = []
    for index in range(e_phnum):
        (p_type, _, p_offset, _, p_paddr, p_filesz, p_memsz,
         _) = struct.unpack_from("<IIQQQQQQ", data, e_phoff + index * e_phentsize)
        if p_type == ELF_PT_LOAD and p_memsz:
            segments.append((p_paddr, p_offset, p_filesz, p_memsz))
    if not segments:
        log_error(f"{elf_path} has no loaded segments to pack")
        return None

    base = min(paddr for paddr, _, _, _ in segments)
    # The image ends at the last file-backed byte. A segment's `memsz` beyond
    # its `filesz` is `.bss`/stack scratch: QEMU zeroes guest RAM at reset and
    # `_start` clears `.bss`, so shipping those zeros on disk only bloats the
    # image. The boot header's `image_size` still covers the full window, so
    # QEMU keeps DTB/initrd out of the kernel's linked footprint.
    end = max(paddr + filesz for paddr, _, filesz, _memsz in segments)
    image = bytearray(end - base)
    for paddr, offset, filesz, _memsz in sorted(segments):
        start = paddr - base
        image[start:start + filesz] = data[offset:offset + filesz]

    # WHY the boot header is verified rather than assumed: QEMU reads the magic
    # at 0x38 and only honours the text_offset field at 0x08 when image_size is
    # non-zero; without both it stops using what the image says about itself and
    # falls back to its own guess of where an arm64 kernel lives in RAM. Checking
    # here keeps a linker-script edit from silently shipping an image that is
    # loaded somewhere the kernel was not linked for.
    if bytes(image[ARM64_MAGIC_OFFSET:ARM64_MAGIC_OFFSET + 4]) != ARM64_MAGIC_VALUE:
        log_error(
            f"packed image has no arm64 boot header magic at 0x{ARM64_MAGIC_OFFSET:X}; "
            "kernel-aarch64/linker.ld must emit it at the image base"
        )
        return None
    text_offset = struct.unpack_from("<Q", image, ARM64_TEXT_OFFSET_FIELD)[0]
    image_size = struct.unpack_from("<Q", image, ARM64_IMAGE_SIZE_FIELD)[0]
    if image_size == 0:
        log_error("arm64 boot header declares image_size 0, so QEMU ignores its text_offset")
        return None

    image_path.parent.mkdir(parents=True, exist_ok=True)
    image_path.write_bytes(bytes(image))
    log(
        f"ELF entry 0x{e_entry:016X}, segments based at 0x{base:016X}, "
        f"header text_offset 0x{text_offset:X}"
    )
    return len(image)


def _pack_aarch64_image(profile="debug"):
    """Build-step entry point: pack the aarch64 ELF into the flat QEMU Image."""
    elf_path = resolve_aarch64_kernel_elf(profile)
    if not elf_path.exists():
        log_error(
            f"aarch64 kernel ELF not found at expected path: {elf_path.relative_to(WORKSPACE_ROOT)}"
        )
        return 1
    log(f"Packing flat arm64 Image for QEMU direct boot from {elf_path.name}...")
    size = pack_aarch64_flat_image(elf_path, AARCH64_FLAT_IMAGE)
    if size is None:
        return 1
    log_success(
        f"AArch64 flat Image ready: {AARCH64_FLAT_IMAGE.relative_to(WORKSPACE_ROOT)} "
        f"({size} bytes). QEMU loads it at its RAM base + text_offset and enters "
        "its first byte, the boot header, whose code0 branches to _start."
    )
    # WHY the flat Image gets a provenance sidecar: the x86 BIOS image has had
    # one since the provenance work, and the AArch64 flat Image is the artefact
    # QEMU actually boots. An image with no recorded digest cannot be told
    # apart from a stale one that happens to sit at the same path.
    _write_aarch64_image_provenance(elf_path, profile)
    return 0


def _write_aarch64_image_provenance(elf_path, profile, image_path=None, features=None):
    """Record the AArch64 flat Image's digest beside it.

    WHY a failure here is a warning and not a hard error: the image itself is
    already written and is a legitimate QEMU artefact. Refusing to hand it
    over because its sidecar could not be written would trade a useful build
    for a missing JSON file; the warning says plainly that the image is
    unrecorded, so nobody mistakes it for a verified one.

    The debug-control-plane build passes its own image path and feature list
    so a debug image is distinguishable by its recorded provenance, not only
    by its filename: a sidecar that silently claimed `features=[]` for a
    debug image would be worse than no sidecar at all.
    """
    try:
        from tools.image_provenance import create_provenance_manifest
        manifest_path = create_provenance_manifest(
            image_path or AARCH64_FLAT_IMAGE,
            Path(elf_path),
            profile=profile,
            features=list(features or []),
            target=AARCH64_TARGET_TRIPLE,
        )
        log_success(f"Build provenance manifest generated: {manifest_path.name}")
    except Exception as exc:
        log_warn(
            f"Notice: provenance manifest generation for the AArch64 flat Image: {exc}. "
            "The image is usable but unrecorded; verify it by digest before shipping it."
        )


def _fdt_payload_problem(payload: bytes) -> str | None:
    """Why a device tree payload is not a device tree, or None when it is one.

    WHY the check is this strict: the flasher once accepted a payload that was
    the FDT magic followed by ASCII text, and the boot image then reported a
    device tree that no device tree parser could walk. A blob is accepted only
    when its header's declared total size fits inside the file it came in.
    """
    if len(payload) < 40:
        return f"a device tree blob is at least 40 bytes; this one is {len(payload)}"
    magic = int.from_bytes(payload[0:4], "big")
    if magic != 0xD00DFEED:
        return f"the device tree magic is 0xD00DFEED; this payload starts with 0x{magic:08X}"
    totalsize = int.from_bytes(payload[4:8], "big")
    if totalsize < 40:
        return f"the device tree header declares a total size of {totalsize} bytes, which cannot hold a header"
    if totalsize > len(payload):
        return (
            f"the device tree header declares {totalsize} bytes but the file holds {len(payload)}"
        )
    return None


def _cpio_payload_problem(payload: bytes) -> str | None:
    """Why a ramdisk payload is not a cpio archive, or None when it is one.

    WHY the trailer is required: the cpio newc magic alone is six characters
    that a placeholder can carry. An archive without its TRAILER!!! record was
    never finished, and a boot image that carries one boots into a ramdisk
    that ends where it began.
    """
    if len(payload) < 6:
        return f"a cpio archive is at least 6 bytes; this one is {len(payload)}"
    magic = payload[0:6]
    if magic != b"070701":
        return f"the cpio newc magic is '070701'; this payload starts with {magic!r}"
    if b"TRAILER!!!" not in payload:
        return "the cpio archive has no TRAILER!!! record; it was never finished"
    return None


def _build_aarch64_board_image(args):
    """Package an AArch64 board boot image from a real device tree and ramdisk.

    WHY this needs explicit payloads and has no defaults: a board image
    without the board's device tree enumerates nothing, and one without a real
    ramdisk has no init to run. Both used to be placeholders the packer
    synthesised, which produced an image that flashed cleanly and then
    started nothing. The operator names the two files, and this build refuses
    to invent either.
    """
    dtb_arg = getattr(args, "dtb", None)
    ramdisk_arg = getattr(args, "ramdisk", None)
    if not dtb_arg or not ramdisk_arg:
        log_error(
            "A board image needs the board's own device tree and ramdisk. Pass both:\n"
            "  python tools/interos.py build aarch64-bootimg --dtb <board.dtb> --ramdisk <ramdisk.cpio>\n"
            "This build does not synthesise either payload: an image that names a device tree "
            "it does not carry reports a boot failure with no usable diagnosis."
        )
        return 1

    dtb_path = Path(dtb_arg)
    ramdisk_path = Path(ramdisk_arg)
    for label, path in (("device tree", dtb_path), ("ramdisk", ramdisk_path)):
        if not path.is_file():
            log_error(f"The {label} payload does not exist: {path}")
            return 1

    dtb_bytes = dtb_path.read_bytes()
    dtb_problem = _fdt_payload_problem(dtb_bytes)
    if dtb_problem:
        log_error(f"The device tree payload is not a device tree: {dtb_problem}")
        return 1

    ramdisk_bytes = ramdisk_path.read_bytes()
    ramdisk_problem = _cpio_payload_problem(ramdisk_bytes)
    if ramdisk_problem:
        log_error(f"The ramdisk payload is not a cpio archive: {ramdisk_problem}")
        return 1

    elf_path = resolve_aarch64_kernel_elf()
    if not elf_path.exists():
        log_error(
            f"aarch64 kernel ELF not found at expected path: {elf_path}. "
            "Run 'python tools/interos.py build --target aarch64' first."
        )
        return 1

    out_path = Path(getattr(args, "output", None) or (TARGET_DIR / "boot.img"))
    if not out_path.is_absolute():
        out_path = WORKSPACE_ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    log(f"Packaging AArch64 board image {out_path.name} from {dtb_path.name} and {ramdisk_path.name}...")
    res = subprocess.run([
        "cargo", "run", "--locked",
        "--manifest-path", "tools/mkbootimg/Cargo.toml",
        "--",
        "--kernel", str(elf_path),
        "--ramdisk", str(ramdisk_path),
        "--dtb", str(dtb_path),
        "--output", str(out_path),
    ], cwd=str(WORKSPACE_ROOT))
    if res.returncode != 0:
        log_error("AArch64 board image packaging failed")
        return res.returncode

    if not out_path.exists():
        log_error(f"Board image missing after packaging: {out_path}")
        return 1

    # WHY the sidecar binds the device tree and the ramdisk: those two files
    # decide what the board enumerates and what it starts. An image whose
    # sidecar records neither cannot be told apart from one built against a
    # different tree.
    _write_aarch64_image_provenance(elf_path, "debug")
    try:
        from tools.image_provenance import create_provenance_manifest
        manifest_path = create_provenance_manifest(
            out_path,
            Path(elf_path),
            profile="release",
            features=[],
            target=AARCH64_TARGET_TRIPLE,
            extra_payloads={"device_tree": dtb_path, "ramdisk": ramdisk_path},
        )
        log_success(f"Board image provenance manifest generated: {manifest_path.name}")
    except Exception as exc:
        log_warn(
            f"Notice: board image provenance manifest generation: {exc}. "
            "The image is usable but unrecorded; verify it by digest before flashing it."
        )

    log_success(
        f"AArch64 board image ready: {out_path.relative_to(WORKSPACE_ROOT)} "
        f"({out_path.stat().st_size} bytes). This image has not been booted on hardware: "
        "it has been packaged and recorded, not verified on a device."
    )
    return 0


def _canonical_data_disk_geometry():
    """The pristine data disk's path and size, as the canonical profile declares them.

    The profile is read from the repository; the disk itself is placed under the
    workspace root, so a caller that redirects the workspace gets its own disk
    with the geometry the profile publishes.
    """
    profile_path = WORKSPACE_ROOT / "platform" / "x86_64" / "qemu-phone.json"
    with open(profile_path, "r", encoding="utf-8") as handle:
        profile = json.load(handle)
    disk = profile["storage"]["data_disk"]
    return WORKSPACE_ROOT / disk["path"], int(disk["bytes"])


def _build_canonical_data_disk(args):
    """Create the canonical pristine data disk with the documented geometry.

    WHY this is a build step and not a side effect of launching: the disk the
    Studio refuses to resize is the user's persistent data, so the only safe
    way to get a correctly sized pristine disk is to create it deliberately,
    under a known name, with the geometry the kernel's storage ceiling
    allows. An existing disk is never resized, truncated or overwritten here:
    a wrong-sized file at that path is an audit copy or a user's data, and
    replacing it is a decision an operator has to make out loud.
    """
    try:
        disk_path, size_bytes = _canonical_data_disk_geometry()
    except (OSError, KeyError, ValueError) as exc:
        log_error(f"Canonical phone profile does not declare a data disk: {exc}")
        return 1

    if disk_path.exists():
        actual = disk_path.stat().st_size
        if actual != size_bytes:
            log_error(
                f"Canonical data disk '{disk_path}' has {actual} bytes; the profile declares "
                f"{size_bytes}. Refusing to resize or truncate it. Move the file aside "
                "yourself if it is an audit copy, then run this command again."
            )
            return 1
        log_success(
            f"Canonical data disk already present: {disk_path.relative_to(WORKSPACE_ROOT)} "
            f"({actual} bytes)."
        )
        return 0

    disk_path.parent.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(str(disk_path.parent)).free
    if free_bytes < size_bytes:
        log_error(
            f"Only {free_bytes} bytes are free on the volume that holds '{disk_path}', and the "
            f"canonical data disk needs {size_bytes}. Refusing to create an image that would "
            "fill the host."
        )
        return 1

    qemu_img = shutil.which("qemu-img")
    if qemu_img:
        result = subprocess.run(
            [qemu_img, "create", "-f", "raw", str(disk_path), str(size_bytes)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            log_error(f"qemu-img could not create the data disk: {result.stderr.strip()}")
            return 1
    else:
        with open(disk_path, "wb") as handle:
            handle.truncate(size_bytes)

    log_success(
        f"Canonical data disk created: {disk_path.relative_to(WORKSPACE_ROOT)} "
        f"({size_bytes} bytes, {size_bytes // 512} sectors). The guest formats it as its own "
        "filesystem on first mount; Studio writes to a disposable overlay, never to this file."
    )
    return 0


def _debug_control_plane_enabled():
    """True when INTEROS_DEBUG_CONTROL_PLANE opts into the unauthenticated COM1 verbs."""
    return os.environ.get("INTEROS_DEBUG_CONTROL_PLANE", "").strip().lower() in ("1", "true", "yes", "on")


def cmd_build(args):
    target_arg = getattr(args, "target", None) or getattr(args, "name", "all")
    target_lower = target_arg.lower().replace("-", "_")

    # Known application: build it for the explicitly selected architecture.
    app_dir = APPS_DIR / target_lower
    if app_dir.exists():
        arch_target = getattr(args, "arch", None) or "x86_64-unknown-none"
        log(f"Compiling application '{target_lower}' for target {arch_target}...")
        env = dict(os.environ)
        if arch_target == "x86_64-unknown-none":
            env["RUSTFLAGS"] = "-C relocation-model=static -C link-arg=-Ttext=0x00400000 -C link-arg=-z -C link-arg=norelro --cfg curve25519_dalek_backend=\"fiat\""
        elif arch_target == "aarch64-unknown-none":
            # NOTE: Entry point _start is required for no_main
            env["RUSTFLAGS"] = "-C relocation-model=static -C link-arg=-Ttext=0x80000000"
        res = subprocess.run([
            "cargo", "build", "--locked", "--manifest-path", str(app_dir / "Cargo.toml"),
            "--target", arch_target
        ], cwd=str(WORKSPACE_ROOT), env=env)
        if res.returncode != 0:
            log_error(f"Application build failed for {target_lower}")
            return res.returncode
        bin_dir = app_dir / "bin"
        bin_dir.mkdir(exist_ok=True)
        out_elf = bin_dir / f"{target_lower}.elf"
        elf_src = WORKSPACE_ROOT / "target" / arch_target / "debug" / target_lower
        if not elf_src.exists():
            elf_src = WORKSPACE_ROOT / "target" / arch_target / "debug" / f"{target_lower}.exe"
        if not elf_src.exists():
            log_error(f"Cargo completed but ELF output was not found: {elf_src}")
            return 1
        shutil.copy2(elf_src, out_elf)
        log_success(f"Built ELF binary: {out_elf.relative_to(WORKSPACE_ROOT)} ({out_elf.stat().st_size} bytes)")
        return 0

    if target_lower in ("demo", "qemu", "phone"):
        return _build_x86_kernel_and_image()

    if target_lower in ("aarch64_bootimg", "aarch64-bootimg", "board_image", "board-image"):
        return _build_aarch64_board_image(args)

    if target_lower in ("data_disk", "data-disk", "datadisk"):
        return _build_canonical_data_disk(args)

    if target_lower in ("acceptance_dev", "acceptance-dev", "e2e_dev", "e2e-dev", "acceptance"):
        os.environ["INTEROS_DEBUG_CONTROL_PLANE"] = "1"
        return _build_x86_kernel_and_image()

    if target_lower in ("userspace", "apps", "services"):
        return 0 if _build_x86_userspace() else 1

    targets_to_build = []
    if target_lower in ["x86_64", "x86", "pc"]:
        targets_to_build.append("x86_64")
    elif target_lower in ["aarch64", "arm64"]:
        targets_to_build.append("aarch64")
    elif target_lower in ["riscv64", "riscv"]:
        targets_to_build.append("riscv64")
    elif target_lower in ["all", "kernels"]:
        targets_to_build = ["x86_64", "aarch64", "riscv64"]
    else:
        log_error(f"Unknown build target or application: {target_arg}")
        return 1

    for t in targets_to_build:
        if t == "x86_64":
            rc = _build_x86_kernel_and_image()
            if rc != 0:
                return rc
        elif t == "aarch64":
            if not _build_arch_userspace("aarch64"):
                return 1
            log(f"Building InterOS Kernel [{AARCH64_TARGET_TRIPLE}]...")
            if _debug_control_plane_enabled():
                log_warn("DEBUG CONTROL PLANE ENABLED (INTEROS_DEBUG_CONTROL_PLANE=1) for aarch64 -- DEVELOPMENT ONLY, never ship or demo this image.")
                env = dict(os.environ)
                env["CARGO_TARGET_DIR"] = str(WORKSPACE_ROOT / "target" / "kernel-aarch64-debugcp")
                res = subprocess.run([
                    "cargo", "build", "--locked", "--manifest-path", "kernel-aarch64/Cargo.toml",
                    "--target", AARCH64_TARGET_TRIPLE, "--features", "debug-control-plane"
                ], cwd=str(WORKSPACE_ROOT), env=env)
                if res.returncode != 0:
                    log_error("aarch64 kernel build failed (debug control plane)")
                    return res.returncode
                elf = Path(env["CARGO_TARGET_DIR"]) / AARCH64_TARGET_TRIPLE / "debug" / "kernel-aarch64"
                img = WORKSPACE_ROOT / "target" / "verify" / "e2e_acceptance" / "kernel-aarch64-debugcp.img"
                log(f"Packing flat arm64 Image for QEMU direct boot from {elf.name}...")
                if pack_aarch64_flat_image(elf, img) is None:
                    log_error("aarch64 debug-cp image packing failed")
                    return 1
                log_success(f"AArch64 flat Image ready (debug control plane): {img.relative_to(WORKSPACE_ROOT)} ({img.stat().st_size} bytes)")
                _write_aarch64_image_provenance(
                    elf, "debug", image_path=img, features=["debug-control-plane"]
                )
            else:
                res = subprocess.run([
                    "cargo", "build", "--locked", "--manifest-path", "kernel-aarch64/Cargo.toml",
                    "--target", AARCH64_TARGET_TRIPLE
                ], cwd=str(WORKSPACE_ROOT))
                if res.returncode != 0:
                    log_error("aarch64 kernel build failed")
                    return res.returncode
                # WHY the build does not stop at the ELF: only the flat arm64 Image
                # can reach the device tree under QEMU's direct boot, so an ELF-only
                # build leaves the aarch64 boot contract untestable. See the packing
                # block above for the protocol detail that makes the ELF a dead end.
                rc = _pack_aarch64_image()
                if rc != 0:
                    return rc
        elif t == "riscv64":
            if not _build_arch_userspace("riscv64"):
                return 1
            log("Building InterOS Kernel [riscv64gc-unknown-none-elf]...")
            if _debug_control_plane_enabled():
                log_warn("DEBUG CONTROL PLANE ENABLED (INTEROS_DEBUG_CONTROL_PLANE=1) for riscv64 -- DEVELOPMENT ONLY, never ship or demo this image.")
                env = dict(os.environ)
                env["CARGO_TARGET_DIR"] = str(WORKSPACE_ROOT / "target" / "kernel-riscv64-debugcp")
                res = subprocess.run([
                    "cargo", "build", "--locked", "--manifest-path", "kernel-riscv64/Cargo.toml",
                    "--target", "riscv64gc-unknown-none-elf", "--features", "debug-control-plane"
                ], cwd=str(WORKSPACE_ROOT), env=env)
                if res.returncode != 0:
                    log_error("riscv64 kernel build failed (debug control plane)")
                    return res.returncode
                log_success(f"riscv64 kernel ELF ready (debug control plane): {Path(env['CARGO_TARGET_DIR']) / 'riscv64gc-unknown-none-elf' / 'debug' / 'kernel-riscv64'}")
            else:
                res = subprocess.run([
                    "cargo", "build", "--locked", "--manifest-path", "kernel-riscv64/Cargo.toml",
                    "--target", "riscv64gc-unknown-none-elf"
                ], cwd=str(WORKSPACE_ROOT))
                if res.returncode != 0:
                    log_error("riscv64 kernel build failed")
                    return res.returncode

    log_success("Requested build(s) completed successfully.")
    return 0


# =============================================================================
# COMMAND: test
# =============================================================================
# WHY this exists: `cargo test --manifest-path kernel/Cargo.toml` is the command
# AGENTS.md requires before every commit, but nothing in the tree ran it. A run
# that failed therefore left no record of which test failed -- a single
# "288 passed; 1 failed" with no test name is not diagnosable. This wrapper keeps
# the full output, names the failing tests and classifies the failure, so a
# future failure is actionable instead of anecdotal.
KERNEL_TEST_CMD = ["cargo", "test", "--manifest-path", "kernel/Cargo.toml", "--no-fail-fast"]
TEST_LOG_DIR = WORKSPACE_ROOT / "target" / "test-logs"

# Ordered most-specific first: the first pattern that matches names the category.
_FAILURE_PATTERNS = (
    ("process launch error", ("could not execute", "no such file or directory", "is not recognized")),
    ("compile error", ("error[E", "error: could not compile", "error: aborting")),
    ("timeout", ("timed out", "timeout", "deadline exceeded")),
    ("panic", ("panicked at", "thread '", "RUST_BACKTRACE")),
    ("assertion failure", ("assertion failed", "assert `left == right` failed", "assertion `")),
)


def classify_test_failure(output):
    """Classify a failed cargo test run from its own output.

    WHY this reads the log rather than the exit code: cargo reports 101 for an
    assertion, a panic and a compile error alike, so the exit code alone cannot
    tell a real regression from a broken toolchain. Returns the categories that
    matched, in the order above, and an empty list when nothing matched -- an
    unclassified failure is still reported, never silently dropped.
    """
    lowered = output.lower()
    found = [name for name, needles in _FAILURE_PATTERNS if any(n in lowered for n in needles)]
    return found


def failing_test_names(output):
    """Extract the names of failing tests from libtest output.

    Covers both the per-test `test <name> ... FAILED` lines and the `failures:`
    block, which lists the same names again. Names are returned in first-seen
    order and de-duplicated so one failure is not reported twice.
    """
    names = []
    in_failures = False
    for raw in output.splitlines():
        line = raw.strip()
        if line == "failures:":
            in_failures = True
            continue
        if in_failures and line and not line.startswith(" ") and not line.startswith("\t"):
            in_failures = False
        if line.startswith("test ") and line.endswith("FAILED"):
            candidate = line[len("test "):-len(" FAILED")].strip()
            candidate = candidate.split(" ...")[0].strip()
            if candidate and candidate not in names:
                names.append(candidate)
            continue
        if in_failures and line.startswith("    ") and not line.startswith("     "):
            candidate = line.strip()
            if candidate and candidate not in names:
                names.append(candidate)
    return names


def test_count_summary(output):
    """Pull the `N passed; M failed` totals out of libtest output, or None.

    WHY the first result with any tests in it rather than the last match:
    `cargo test` runs more than one test binary (here the 289 unit tests, then a
    second binary that reports none), and the trailing one is routinely "0 passed".
    Taking the last match reports "0 passed" for a suite that really ran 289 --
    which is exactly the kind of wrong-but-plausible number this exists to stop.
    """
    import re
    matches = re.findall(r"(\d+) passed; (\d+) failed", output)
    for passed, failed in matches:
        if int(passed) + int(failed) > 0:
            return (int(passed), int(failed))
    if matches:
        return (0, 0)
    passed = re.search(r"(\d+) passed", output)
    if passed:
        return (int(passed.group(1)), 0)
    return None


def _diagnostic_environment():
    """Environment facts that explain a kernel test failure, with no secrets.

    WHY this list: a `no_std` kernel suite fails differently under a different
    toolchain or with a different test-threads setting, and both are worth seeing.
    Anything that could carry a credential is deliberately excluded.
    """
    return {
        "cwd": str(WORKSPACE_ROOT),
        "os": f"{sys.platform} {platform.release()}",
        "python": sys.version.split()[0],
        "RUSTUP_TOOLCHAIN": os.environ.get("RUSTUP_TOOLCHAIN", "<unset>"),
        "RUSTFLAGS": os.environ.get("RUSTFLAGS", "<unset>"),
        "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR", "<unset>"),
        "RUST_TEST_THREADS": os.environ.get("RUST_TEST_THREADS", "<unset>"),
        "num_cpus": str(os.cpu_count()),
    }


def run_kernel_tests():
    """Run the mandated kernel unit suite, preserving full diagnostics on failure.

    Returns the cargo exit code. Output is written to a timestamped log under
    target/test-logs/ on every run, so a failure that only appears once still has
    its evidence on disk afterwards.
    """
    command = " ".join(KERNEL_TEST_CMD)
    log(f"Running kernel unit tests: {command}")

    try:
        completed = subprocess.run(
            KERNEL_TEST_CMD,
            cwd=str(WORKSPACE_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        returncode = completed.returncode
        output = completed.stdout or ""
    except OSError as exc:
        # A missing toolchain must be reported as itself, not as a test failure.
        returncode = 127
        output = f"failed to execute the test command: {exc}\n"

    TEST_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    log_path = TEST_LOG_DIR / f"kernel-tests-{stamp}.log"
    log_path.write_text(output, encoding="utf-8", errors="replace")

    counts = test_count_summary(output)
    if returncode == 0:
        log_success(f"Kernel tests passed ({counts[0]} passed)." if counts else "Kernel tests passed.")
        log(f"Full output: {log_path}")
        return 0

    log_error(f"Kernel tests FAILED (exit code {returncode}).")
    log_error(f"Command: {command}")
    log_error(f"Working directory: {WORKSPACE_ROOT}")
    if counts:
        log_error(f"Result: {counts[0]} passed; {counts[1]} failed")
    categories = classify_test_failure(output)
    log_error(f"Failure classification: {', '.join(categories) if categories else 'unclassified (see log)'}")
    names = failing_test_names(output)
    if names:
        log_error(f"Failing test{'s' if len(names) != 1 else ''} ({len(names)}):")
        for name in names:
            log_error(f"  - {name}")
    else:
        log_error("No individual test name was reported; the run failed before or outside libtest.")
    log_error(f"Complete stdout+stderr: {log_path}")
    for key, value in _diagnostic_environment().items():
        log(f"  {key}={value}")
    return returncode


TEST_TARGETS = (
    "unit",
    "kernel",
    "x86_64",
    "x86",
    "aarch64",
    "aarch64_interactive",
    "aarch64_smp",
    "riscv64",
    "riscv64_interactive",
    "cross_arch_persistence",
    "security",
    "adversarial",
    "qemu",
    "lifecycle",
    "contracts",
    "stress",
    "recovery",
    "persistence",
    "storage_recovery",
    "crash",
    "watchdog",
    "panic",
    "ota",
    "inference",
    "fault_containment",
    "audio",
    "acr",
    "smartphone",
    "all",
)

PYTHON_TEST_TARGETS = {
    "x86_64": (("x86_64 boot verification", "tests/verify_x86_boot.py"),),
    "x86": (("x86_64 boot verification", "tests/verify_x86_boot.py"),),
    "aarch64": (("AArch64 boot verification", "tests/verify_aarch64_boot.py"),),
    "aarch64_interactive": (("AArch64 interactive verification", "tests/verify_aarch64_interactive.py"),),
    "aarch64_smp": (("AArch64 SMP verification", "tests/verify_aarch64_smp.py"),),
    "riscv64": (("RISC-V boot verification", "tests/verify_riscv_boot.py"),),
    "riscv64_interactive": (("RISC-V interactive verification", "tests/verify_riscv_interactive.py"),),
    "cross_arch_persistence": (("cross-architecture persistence", "tests/test_cross_arch_persistence.py"),),
    "qemu": (
        ("x86_64 boot verification", "tests/verify_x86_boot.py"),
        ("interactive smartphone lifecycle", "tests/test_interactive_lifecycle.py"),
    ),
    "lifecycle": (("interactive smartphone lifecycle", "tests/test_interactive_lifecycle.py"),),
    "stress": (("lifecycle stress", "tests/test_lifecycle_stress.py"),),
    "recovery": (("reboot recovery", "tests/test_reboot_recovery.py"),),
    "persistence": (("persistent storage", "tests/test_persistence.py"),),
    "storage_recovery": (("storage recovery", "tests/test_storage_recovery.py"),),
    "crash": (("storage recovery", "tests/test_storage_recovery.py"),),
    "watchdog": (("crash watchdog", "tests/test_crash_watchdog.py"),),
    "panic": (("crash watchdog", "tests/test_crash_watchdog.py"),),
    "ota": (("QEMU OTA update", "tests/test_ota_qemu_update.py"),),
    "inference": (("QEMU inference acceptance", "tests/test_qemu_inference_acceptance.py"),),
    "embedding": (("QEMU embedding acceptance", "tests/test_qemu_embedding_acceptance.py"),),
    "fault_containment": (("ring-3 fault containment", "tests/test_ring3_fault_containment.py"),),
    "audio": (("QEMU audio acceptance", "tests/test_qemu_audio.py"),),
    "acr": (("Android compatibility runtime acceptance", "tests/verify_acr_x86.py"),),
    "smartphone": (("end-to-end smartphone acceptance", "tests/test_end_to_end_smartphone_acceptance.py"),),
    "security": (
        ("adversarial security", "tests/test_adversarial_security.py"),
        ("Studio security", "tests/test_studio_security.py"),
    ),
    "adversarial": (
        ("adversarial security", "tests/test_adversarial_security.py"),
        ("Studio security", "tests/test_studio_security.py"),
    ),
}

PYTHON_TEST_TARGETS["all"] = (
    ("x86_64 boot verification", "tests/verify_x86_boot.py"),
    ("interactive smartphone lifecycle", "tests/test_interactive_lifecycle.py"),
    ("AArch64 boot verification", "tests/verify_aarch64_boot.py"),
    ("AArch64 interactive verification", "tests/verify_aarch64_interactive.py"),
    ("AArch64 SMP verification", "tests/verify_aarch64_smp.py"),
    ("RISC-V boot verification", "tests/verify_riscv_boot.py"),
    ("RISC-V interactive verification", "tests/verify_riscv_interactive.py"),
    ("cross-architecture persistence", "tests/test_cross_arch_persistence.py"),
    ("adversarial security", "tests/test_adversarial_security.py"),
    ("Studio security", "tests/test_studio_security.py"),
    ("lifecycle stress", "tests/test_lifecycle_stress.py"),
    ("reboot recovery", "tests/test_reboot_recovery.py"),
    ("persistent storage", "tests/test_persistence.py"),
    ("storage recovery", "tests/test_storage_recovery.py"),
    ("crash watchdog", "tests/test_crash_watchdog.py"),
    ("QEMU OTA update", "tests/test_ota_qemu_update.py"),
    ("QEMU inference acceptance", "tests/test_qemu_inference_acceptance.py"),
    ("QEMU embedding acceptance", "tests/test_qemu_embedding_acceptance.py"),
    ("ring-3 fault containment", "tests/test_ring3_fault_containment.py"),
    ("QEMU audio acceptance", "tests/test_qemu_audio.py"),
    ("Android compatibility runtime acceptance", "tests/verify_acr_x86.py"),
    ("end-to-end smartphone acceptance", "tests/test_end_to_end_smartphone_acceptance.py"),
)


def _run_test_command(label, command):
    result = subprocess.run(command, cwd=str(WORKSPACE_ROOT))
    if result.returncode == 0:
        log_success(f"{label}: PASS")
    elif result.returncode == 2:
        log_error(f"{label}: BLOCKED (exit 2)")
    else:
        log_error(f"{label}: FAIL (exit {result.returncode})")
    return result.returncode


def _run_test_script(label, relative_path):
    script = WORKSPACE_ROOT / relative_path
    if not script.is_file():
        log_error(f"{label}: BLOCKED (runner missing: {relative_path})")
        return 2
    return _run_test_command(label, [sys.executable, "-u", str(script)])


def _run_test_target(target):
    results = []
    if target in ("unit", "all"):
        results.append(_run_test_command(
            "host-compatible crate tests",
            ["cargo", "test", "--locked", "-p", "interos-std"],
        ))
        if (WORKSPACE_ROOT / "boot" / "Cargo.toml").is_file():
            results.append(_run_test_command(
                "boot crate tests",
                ["cargo", "test", "--locked", "--manifest-path", "boot/Cargo.toml"],
            ))

    if target in ("kernel", "all"):
        results.append(run_kernel_tests())

    if target in ("contracts", "all"):
        results.append(_run_test_script("contract battery", "tests/run_all_contracts.py"))

    for name, script in PYTHON_TEST_TARGETS.get(target, ()):
        results.append(_run_test_script(name, script))

    failures = [result for result in results if result != 0]
    if failures:
        return failures[0]
    return 0


def cmd_test(args):
    test_target = getattr(args, "target", "all").lower()
    if test_target not in TEST_TARGETS:
        log_error(f"Unknown test target: '{test_target}'. Valid targets: {', '.join(TEST_TARGETS)}")
        return 1

    log(f"Executing InterOS test suite (Target: {test_target})...")
    result = _run_test_target(test_target)
    if result == 2:
        log_error("Test execution is BLOCKED by a missing prerequisite.")
    elif result != 0:
        log_error(f"Test execution finished with failure (code: {result}).")
    else:
        log_success("Test execution finished successfully.")
    return result


# =============================================================================
# COMMAND: package (alias: pack)
# =============================================================================
def _rapp_v2_encode(manifest_data, publisher_key, signature, payload, arch_name=None):
    arch_map = {"x86_64": 0, "aarch64": 1, "riscv64": 2}
    arch_name = arch_name or manifest_data.get("architecture", "x86_64")
    if arch_name not in arch_map:
        raise ValueError(f"Unsupported architecture: {arch_name}")
    version = tuple(int(x) for x in str(manifest_data["version"]).split("."))
    if len(version) != 3 or any(x < 0 or x > 65535 for x in version):
        raise ValueError("version must be MAJOR.MINOR.PATCH with u16 components")
    caps = [RAPP_CAPABILITY_IDS[p] for p in manifest_data.get("permissions", [])]
    if len(set(caps)) != len(caps):
        raise ValueError("duplicate capability permissions are not allowed")
    if len(caps) > 1024:
        raise ValueError("too many capabilities")
    caps.sort()
    pkg = manifest_data["id"].encode("utf-8")
    if not pkg or len(pkg) > 32:
        raise ValueError("package id must be 1..32 UTF-8 bytes")
    digest = hashlib.sha256(payload).digest()
    header = bytearray()
    header += b"RAPP" + (2).to_bytes(2, "little") + arch_map[arch_name].to_bytes(2, "little")
    header += pkg.ljust(32, b"\0")
    header += publisher_key
    header += version[0].to_bytes(2, "little") + version[1].to_bytes(2, "little") + version[2].to_bytes(2, "little")
    header += len(caps).to_bytes(2, "little")
    header += digest
    header += signature
    header += len(payload).to_bytes(4, "little")
    for cap in caps:
        header += int(cap).to_bytes(2, "little")
    return bytes(header) + payload


def _rapp_v2_signing_bytes(package_bytes):
    data = bytearray(package_bytes)
    data[0x70:0xB0] = b"\0" * 64
    return bytes(data[:0xB4] + data[0xB4:])


# The intent kinds a RAPP v4 manifest may declare, and their wire values.
RAPP_INTENT_KINDS = {"mime": 0, "scheme": 1, "action": 2}
RAPP_MAX_INTENTS = 64
RAPP_MAX_INTENT_VALUE_LEN = 96


def _rapp_intent_table(manifest_data):
    """Encodes the manifest's declared handlers into the RAPP v4 intent table.

    WHY the table is inside the signed package: "this package handles
    image/png" is a claim the device acts on when it resolves an intent, and a
    claim that could be edited after signing would be no claim at all.
    """
    intents = manifest_data.get("intents") or {}
    if not isinstance(intents, dict):
        raise ValueError("intents must be an object with mime/scheme/action lists")
    entries = []
    for kind in ("mime", "scheme", "action"):
        values = intents.get(kind, []) or []
        if not isinstance(values, list):
            raise ValueError(f"intents.{kind} must be a list")
        for value in sorted(values):
            if not isinstance(value, str) or not value:
                raise ValueError(f"intents.{kind} entries must be non-empty strings")
            encoded = value.encode("utf-8")
            if len(encoded) > RAPP_MAX_INTENT_VALUE_LEN:
                raise ValueError(f"intent value too long: {value}")
            entries.append((RAPP_INTENT_KINDS[kind], encoded))
    if len(entries) > RAPP_MAX_INTENTS:
        raise ValueError("too many intent declarations")
    table = bytearray(len(entries).to_bytes(2, "little"))
    for kind, encoded in entries:
        table += bytes([kind, len(encoded)]) + encoded
    return bytes(table)


def _rapp_v4_encode(manifest_data, publisher_key, signature, payload, arch_name=None):
    """Encodes a RAPP v4 package: the v3 header plus a signed intent table.

    WHY v4 and not an extension of v2: a package that declares no handlers
    must still be describable, and the intent table is a different kind of
    declaration from a dependency. v4 leaves every earlier format's bytes
    unchanged.
    """
    arch_map = {"x86_64": 0, "aarch64": 1, "riscv64": 2}
    arch_name = arch_name or manifest_data.get("architecture", "x86_64")
    if arch_name not in arch_map:
        raise ValueError(f"Unsupported architecture: {arch_name}")
    version = tuple(int(x) for x in str(manifest_data["version"]).split("."))
    if len(version) != 3 or any(x < 0 or x > 65535 for x in version):
        raise ValueError("version must be MAJOR.MINOR.PATCH with u16 components")
    caps = [RAPP_CAPABILITY_IDS[p] for p in manifest_data.get("permissions", [])]
    if len(set(caps)) != len(caps):
        raise ValueError("duplicate capability permissions are not allowed")
    if len(caps) > 1024:
        raise ValueError("too many capabilities")
    caps.sort()
    pkg = manifest_data["id"].encode("utf-8")
    if not pkg or len(pkg) > 32:
        raise ValueError("package id must be 1..32 UTF-8 bytes")
    intent_table = _rapp_intent_table(manifest_data)
    dep_table = b"\0\0"
    section = (
        len(dep_table).to_bytes(4, "little")
        + len(intent_table).to_bytes(4, "little")
        + dep_table
        + intent_table
    )
    digest = hashlib.sha256(payload).digest()
    header = bytearray()
    header += b"RAPP" + (4).to_bytes(2, "little") + arch_map[arch_name].to_bytes(2, "little")
    header += pkg.ljust(32, b"\0")
    header += publisher_key
    header += version[0].to_bytes(2, "little") + version[1].to_bytes(2, "little") + version[2].to_bytes(2, "little")
    header += len(caps).to_bytes(2, "little")
    header += digest
    header += signature
    header += len(payload).to_bytes(4, "little")
    header += len(section).to_bytes(4, "little")
    for cap in caps:
        header += int(cap).to_bytes(2, "little")
    return bytes(header) + section + payload


# =============================================================================
# RAPP v5: the hybrid-signed container
# =============================================================================
# WHY THE HOST ENCODER EXISTS: the kernel admits a v5 container only when the
# envelope at its end carries an Ed25519 signature and an ML-DSA-65 signature
# over the same package digest, so the tool that builds a package has to write
# that byte layout exactly. The offsets below are the kernel's
# (kernel/src/package/rapp.rs), and the contract test pins them against the
# kernel source.
RAPP_V5_FORMAT_VERSION = 5
RAPP_V5_HEADER_SIZE = 0xDC
RAPP_V5_ENVELOPE_LEN_OFFSET = 0xB8
RAPP_V5_PACKAGE_DIGEST_OFFSET = 0xBC
RAPP_V5_PACKAGE_DIGEST_LEN = 32
RAPP_V5_PAYLOAD_DIGEST_OFFSET = 0x50
RAPP_V5_PAYLOAD_LEN_OFFSET = 0xB0
RAPP_V5_SECTION_LEN_OFFSET = 0xB4
RAPP_V5_CAP_COUNT_OFFSET = 0x4E
RAPP_V5_PUBLISHER_KEY_OFFSET = 0x28
RAPP_SIGNATURE_OFFSET = 0x70
RAPP_SIGNATURE_SIZE = 64

# The signature envelope (crates/interos-pqc/src/envelope.rs).
ENVELOPE_MAGIC = b"IOSQ"
ENVELOPE_VERSION = 1
ENVELOPE_HEADER_LEN = 40
ENVELOPE_SIGNING_DOMAIN = b"INTEROS-SIG-ENV-V1"
ENVELOPE_KEY_ID_LEN = 32
ENVELOPE_DIGEST_LEN = 32
ENVELOPE_MAX_SIGNATURES = 4
ENVELOPE_MAX_SIGNATURE_LEN = 8192
ENVELOPE_MAX_ENVELOPE_BYTES = (
    ENVELOPE_HEADER_LEN
    + ENVELOPE_MAX_SIGNATURES * (2 + ENVELOPE_KEY_ID_LEN + 2 + ENVELOPE_MAX_SIGNATURE_LEN)
)
ENVELOPE_ALGORITHM_ED25519 = 1
ENVELOPE_ALGORITHM_MLDSA65 = 2
ED25519_SIGNATURE_LEN = 64
MLDSA65_SIGNATURE_LEN = 3309
MLDSA65_PUBLIC_KEY_LEN = 1952


def _rapp_v5_manifest_fields(manifest_data, arch_name=None):
    """The identity, version and capability table a v5 container carries.

    WHY THE RULES ARE STATED AGAIN HERE: the v2 and v4 encoders enforce the
    same rules in their own bodies, and a container whose identity the kernel
    refuses is a package the publisher cannot install.
    """
    arch_map = {"x86_64": 0, "aarch64": 1, "riscv64": 2}
    arch_name = arch_name or manifest_data.get("architecture", "x86_64")
    if arch_name not in arch_map:
        raise ValueError(f"Unsupported architecture: {arch_name}")
    version = tuple(int(x) for x in str(manifest_data["version"]).split("."))
    if len(version) != 3 or any(x < 0 or x > 65535 for x in version):
        raise ValueError("version must be MAJOR.MINOR.PATCH with u16 components")
    caps = [RAPP_CAPABILITY_IDS[p] for p in manifest_data.get("permissions", [])]
    if len(set(caps)) != len(caps):
        raise ValueError("duplicate capability permissions are not allowed")
    if len(caps) > 1024:
        raise ValueError("too many capabilities")
    caps.sort()
    pkg = manifest_data["id"].encode("utf-8")
    if not pkg or len(pkg) > 32:
        raise ValueError("package id must be 1..32 UTF-8 bytes")
    # WHY THE KERNEL'S OWN IDENTIFIER RULES: the kernel refuses an id that
    # holds a path separator, a parent reference or a NUL byte, because the id
    # names a path in the package store.
    if b"\0" in pkg or b"/" in pkg or b"\\" in pkg or b".." in pkg:
        raise ValueError("package id must not hold a separator, '..' or a NUL byte")
    return pkg, version, caps, arch_map[arch_name]


def _rapp_v5_package_digest(data, covered_end):
    """The digest a v5 container's envelope signs.

    WHY THE DIGEST FIELD IS LEFT OUT OF ITS OWN INPUT: the field holds the
    digest, so hashing it as it stands would hash a value that is only known
    after the hash is computed. The field is skipped and the verifier
    recomputes the digest and compares it with the field.
    """
    hasher = hashlib.sha256()
    hasher.update(data[:RAPP_V5_PACKAGE_DIGEST_OFFSET])
    hasher.update(data[RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN:covered_end])
    return hasher.digest()


def _rapp_v5_signed_section(intents):
    """The signed section a v5 container carries: the dependency and intent tables.

    WHY THE LENGTHS COME FIRST: a reader has to know where the dependency
    table ends before it can read the intent table, and the lengths are what
    tell it. The kernel reads the same section in a v4 container.
    """
    intent_table = _rapp_intent_table({"intents": intents or {}})
    dep_table = b"\0\0"
    return (
        len(dep_table).to_bytes(4, "little")
        + len(intent_table).to_bytes(4, "little")
        + dep_table
        + intent_table
    )


def _rapp_v5_encode_prefix(package_id, publisher_key, version, arch_id, capabilities,
                           intents, payload, envelope_len):
    """Lays out a v5 container up to the envelope trailer.

    WHY THE BUILDER IS SPLIT FROM THE SIGNING: the container's digest covers
    the envelope's length, and the envelope's signatures cover the container's
    digest, so the container has to be laid out before it can be signed and
    signed before it can be final.
    """
    digest = hashlib.sha256(payload).digest()
    section = _rapp_v5_signed_section(intents)
    header = bytearray()
    header += b"RAPP" + RAPP_V5_FORMAT_VERSION.to_bytes(2, "little") + arch_id.to_bytes(2, "little")
    header += package_id.ljust(32, b"\0")
    header += publisher_key
    header += version[0].to_bytes(2, "little") + version[1].to_bytes(2, "little") + version[2].to_bytes(2, "little")
    header += len(capabilities).to_bytes(2, "little")
    header += digest
    # WHY THE INLINE SIGNATURE IS EMPTY IN v5: the container's signatures live
    # in the envelope, and a second copy of a signature in the header would be
    # a second thing to keep in step with the first.
    header += b"\0" * RAPP_SIGNATURE_SIZE
    header += len(payload).to_bytes(4, "little")
    header += len(section).to_bytes(4, "little")
    header += envelope_len.to_bytes(4, "little")
    header += b"\0" * RAPP_V5_PACKAGE_DIGEST_LEN
    for cap in capabilities:
        header += cap.to_bytes(2, "little")
    prefix = bytes(header) + section + payload
    return prefix, _rapp_v5_package_digest(prefix, len(prefix))


def _check_envelope_shape(signature_lengths):
    """Refuses an envelope the format cannot carry.

    WHY THE WRITER CHECKS: the algorithm count and every signature length are
    fixed-width fields, so an entry that does not fit would have its length
    truncated and been written out as an envelope that means something else.
    A writer that cannot express the envelope must refuse.
    """
    if not signature_lengths or len(signature_lengths) > ENVELOPE_MAX_SIGNATURES:
        raise ValueError(
            f"an envelope carries one to {ENVELOPE_MAX_SIGNATURES} signatures, "
            f"not {len(signature_lengths)}"
        )
    for length in signature_lengths:
        if length <= 0 or length > ENVELOPE_MAX_SIGNATURE_LEN:
            raise ValueError(
                f"a signature of {length} bytes is outside the format's "
                f"1..={ENVELOPE_MAX_SIGNATURE_LEN} byte range"
            )
    total = ENVELOPE_HEADER_LEN + len(signature_lengths) * (
        2 + ENVELOPE_KEY_ID_LEN + 2
    ) + sum(signature_lengths)
    if total > ENVELOPE_MAX_ENVELOPE_BYTES:
        raise ValueError(
            f"an envelope of {total} bytes is past the format's "
            f"{ENVELOPE_MAX_ENVELOPE_BYTES} byte ceiling"
        )


def _signature_envelope_signed_message(payload_digest, entries):
    """The message every signature in an envelope covers.

    WHY THE SIGNATURE BYTES ARE NOT IN THE MESSAGE: the message carries each
    entry's header -- algorithm, key id and signature length -- so the
    algorithm list and the key list are bound into every signature, and the
    signature bytes are checked separately. An attacker who removes a
    signature or swaps an algorithm identifier invalidates every signature in
    the envelope.
    """
    _check_envelope_shape([entry[2] for entry in entries])
    message = bytearray()
    message += ENVELOPE_SIGNING_DOMAIN
    message += b"\0"
    message += ENVELOPE_MAGIC
    message += bytes([ENVELOPE_VERSION])
    message += bytes([len(entries)])
    message += (0).to_bytes(2, "little")
    message += payload_digest
    for algorithm, key_id, signature_len in entries:
        message += algorithm.to_bytes(2, "little")
        message += key_id
        message += signature_len.to_bytes(2, "little")
    return bytes(message)


def _signature_envelope_bytes(payload_digest, entries):
    """The envelope trailer: the header, then one entry per signature."""
    _check_envelope_shape([len(entry[2]) for entry in entries])
    out = bytearray()
    out += ENVELOPE_MAGIC
    out += bytes([ENVELOPE_VERSION])
    out += bytes([len(entries)])
    out += (0).to_bytes(2, "little")
    out += payload_digest
    for algorithm, key_id, signature in entries:
        out += algorithm.to_bytes(2, "little")
        out += key_id
        out += len(signature).to_bytes(2, "little")
        out += signature
    return bytes(out)


def _parse_signature_envelope(data):
    """Parses an envelope trailer and returns (payload_digest, entries).

    WHY THE PARSER IS TOTAL AND EXACT: an envelope is attacker-controlled
    input, so every field is bounds-checked, the count of signatures is
    bounded, and bytes after the last signature are a refusal rather than
    something to ignore.
    """
    if len(data) < ENVELOPE_HEADER_LEN:
        raise ValueError("the envelope is shorter than its header")
    if len(data) > ENVELOPE_MAX_ENVELOPE_BYTES:
        raise ValueError(
            f"the envelope is longer than the format's {ENVELOPE_MAX_ENVELOPE_BYTES} byte ceiling"
        )
    if data[:4] != ENVELOPE_MAGIC:
        raise ValueError("the envelope does not begin with its magic")
    if data[4] != ENVELOPE_VERSION:
        raise ValueError("the envelope names an unknown format version")
    count = data[5]
    if count == 0 or count > ENVELOPE_MAX_SIGNATURES:
        raise ValueError("the envelope names no algorithm or too many")
    if int.from_bytes(data[6:8], "little") != 0:
        raise ValueError("the envelope sets a flag this implementation does not define")
    payload_digest = data[8:ENVELOPE_HEADER_LEN]
    entries = []
    cursor = ENVELOPE_HEADER_LEN
    for _ in range(count):
        if cursor + 2 + ENVELOPE_KEY_ID_LEN + 2 > len(data):
            raise ValueError("the envelope is shorter than one entry")
        algorithm = int.from_bytes(data[cursor:cursor + 2], "little")
        key_id = data[cursor + 2:cursor + 2 + ENVELOPE_KEY_ID_LEN]
        cursor += 2 + ENVELOPE_KEY_ID_LEN
        signature_len = int.from_bytes(data[cursor:cursor + 2], "little")
        cursor += 2
        if signature_len == 0:
            raise ValueError("the envelope carries an empty signature")
        if signature_len > ENVELOPE_MAX_SIGNATURE_LEN:
            raise ValueError(
                f"the envelope carries a {signature_len} byte signature, past the "
                f"format's {ENVELOPE_MAX_SIGNATURE_LEN} byte limit"
            )
        if cursor + signature_len > len(data):
            raise ValueError("the envelope is shorter than one signature")
        signature = data[cursor:cursor + signature_len]
        cursor += signature_len
        if any(entry[0] == algorithm for entry in entries):
            raise ValueError("the envelope names one algorithm twice")
        entries.append((algorithm, key_id, signature))
    if cursor != len(data):
        raise ValueError("the bytes continue past the end of the envelope")
    return payload_digest, entries


def build_rapp_v5_container(manifest_data, ed25519_private_key, mldsa65_private_key,
                            payload, arch_name=None):
    """Builds a hybrid-signed RAPP v5 container and the trust material for it.

    WHY BOTH SIGNATURES COVER THE SAME MESSAGE: the envelope's signed message
    carries the algorithm list and the key list, so a signature that covered
    only its own algorithm would leave the other one outside its coverage.
    Both signatures are therefore computed over the one message the finished
    envelope describes.

    Returns a dict holding:
      package              the container bytes
      publisher_key        the Ed25519 public key the container names
      mldsa65_public_key   the ML-DSA-65 public key the device has to install
      ed25519_key_id       the identifier the envelope names the Ed25519 key by
      mldsa65_key_id       the identifier the envelope names the ML-DSA-65 key by
      package_digest       the digest the envelope signs
      envelope             the trailer bytes
    """
    package_id, version, capabilities, arch_id = _rapp_v5_manifest_fields(manifest_data, arch_name)
    publisher_key = ed25519_private_key.public_key().public_bytes_raw()
    if len(publisher_key) != 32:
        raise ValueError("the Ed25519 public key must be 32 bytes")
    mldsa65_public_key = mldsa65_private_key.public_key().public_bytes_raw()
    if len(mldsa65_public_key) != MLDSA65_PUBLIC_KEY_LEN:
        raise ValueError(f"the ML-DSA-65 public key must be {MLDSA65_PUBLIC_KEY_LEN} bytes")
    ed25519_key_id = hashlib.sha256(publisher_key).digest()
    mldsa65_key_id = hashlib.sha256(mldsa65_public_key).digest()
    envelope_len = (
        ENVELOPE_HEADER_LEN
        + (2 + ENVELOPE_KEY_ID_LEN + 2 + ED25519_SIGNATURE_LEN)
        + (2 + ENVELOPE_KEY_ID_LEN + 2 + MLDSA65_SIGNATURE_LEN)
    )
    prefix, package_digest = _rapp_v5_encode_prefix(
        package_id, publisher_key, version, arch_id, capabilities,
        manifest_data.get("intents"), payload, envelope_len,
    )
    message = _signature_envelope_signed_message(package_digest, [
        (ENVELOPE_ALGORITHM_ED25519, ed25519_key_id, ED25519_SIGNATURE_LEN),
        (ENVELOPE_ALGORITHM_MLDSA65, mldsa65_key_id, MLDSA65_SIGNATURE_LEN),
    ])
    ed25519_signature = ed25519_private_key.sign(message)
    mldsa65_signature = mldsa65_private_key.sign(message)
    if len(ed25519_signature) != ED25519_SIGNATURE_LEN:
        raise ValueError("the Ed25519 signature is not 64 bytes")
    if len(mldsa65_signature) != MLDSA65_SIGNATURE_LEN:
        raise ValueError(f"the ML-DSA-65 signature is not {MLDSA65_SIGNATURE_LEN} bytes")
    envelope = _signature_envelope_bytes(package_digest, [
        (ENVELOPE_ALGORITHM_ED25519, ed25519_key_id, ed25519_signature),
        (ENVELOPE_ALGORITHM_MLDSA65, mldsa65_key_id, mldsa65_signature),
    ])
    if len(envelope) != envelope_len:
        raise ValueError("the envelope is not the length the header declares")
    container = bytearray(prefix)
    container[RAPP_V5_PACKAGE_DIGEST_OFFSET:
              RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN] = package_digest
    container += envelope
    return {
        "package": bytes(container),
        "publisher_key": publisher_key,
        "mldsa65_public_key": mldsa65_public_key,
        "ed25519_key_id": ed25519_key_id,
        "mldsa65_key_id": mldsa65_key_id,
        "package_digest": package_digest,
        "envelope": envelope,
    }


def _load_or_create_ed25519_key(key_path):
    """Loads the developer's Ed25519 signing key, creating it once if absent.

    WHY THE SAME FILE THE v2/v4 PATH USES: a publisher that signs one package
    with one key is a publisher the device can trust once.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    if key_path.exists():
        raw = key_path.read_bytes()
        try:
            return serialization.load_pem_private_key(raw, password=None)
        except ValueError:
            return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    priv_key = ed25519.Ed25519PrivateKey.generate()
    key_path.write_bytes(priv_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    log(f"Generated developer Ed25519 signing key at {key_path}")
    return priv_key


def _load_or_create_mldsa65_key(key_path):
    """Loads the developer's ML-DSA-65 signing key, creating it once if absent.

    WHY THE KEY IS A 32-BYTE SEED: it is the whole private key, and the
    cryptography library rebuilds the key pair from it.
    """
    from cryptography.hazmat.primitives.asymmetric import mldsa
    if key_path.exists():
        seed = key_path.read_bytes()
        if len(seed) != 32:
            raise ValueError(f"the ML-DSA-65 seed at {key_path} must be 32 bytes, got {len(seed)}")
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    priv_key = mldsa.MLDSA65PrivateKey.generate()
    key_path.write_bytes(priv_key.private_bytes_raw())
    log(f"Generated developer ML-DSA-65 signing key at {key_path}")
    return priv_key


def _print_pq_trust_commands(public_key, publisher="developer", chunk_bytes=24):
    """Prints the device-console commands that install an ML-DSA-65 trust root.

    WHY THE COMMANDS ARE PRINTED RATHER THAN SENT: the root is installed over
    the DEBUG-ONLY COM1 path (kernel/src/serial.rs), because the console
    carries no capability and cannot mint a root in a production image. The
    chunk is 24 bytes because the console refuses a hex chunk longer than 48
    characters.
    """
    log("Device trust-root provisioning (COM1, a debug-control-plane image only):")
    log(f"  PQ_TRUST_BEGIN PACKAGE MLDSA65 {publisher}")
    for offset in range(0, len(public_key), chunk_bytes):
        chunk = public_key[offset:offset + chunk_bytes]
        log(f"  PQ_TRUST_CHUNK {offset} {chunk.hex()}")
    log("  PQ_TRUST_COMMIT")


def cmd_pack(args):
    app_name = args.name.lower().replace("-", "_")
    app_dir = APPS_DIR / app_name
    if not app_dir.exists():
        log_error(f"App not found at {app_dir}")
        return 1
    manifest_file = app_dir / "manifest.json"
    if not manifest_file.exists():
        log_error(f"manifest.json missing in {app_dir}")
        return 1
    try:
        manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    except Exception as e:
        log_error(f"Invalid JSON in manifest.json: {e}")
        return 1
    # Harmonize schema differences across manifest formats (app_id/id, entry_point/entrypoint, capabilities/permissions)
    if "id" not in manifest_data and "app_id" in manifest_data:
        manifest_data["id"] = manifest_data["app_id"]
    if "permissions" not in manifest_data and "capabilities" in manifest_data:
        manifest_data["permissions"] = manifest_data["capabilities"]
    if "entrypoint" not in manifest_data and "entry_point" in manifest_data:
        manifest_data["entrypoint"] = manifest_data["entry_point"]

    for field in ["id", "name", "version", "permissions"]:
        if field not in manifest_data:
            log_error(f"Manifest missing required field: {field}")
            return 1
    if not isinstance(manifest_data.get("permissions"), list):
        log_error("Manifest field 'permissions' must be a list")
        return 1
    for s_field in ["id", "name", "version"]:
        if not isinstance(manifest_data.get(s_field), str):
            log_error(f"Manifest field '{s_field}' must be a string")
            return 1
    bin_dir = app_dir / "bin"
    raw_ep = manifest_data.get("entrypoint", f"{app_name}.elf")
    if isinstance(raw_ep, dict):
        ep_name = raw_ep.get("backend") or raw_ep.get("binary") or raw_ep.get("elf") or f"{app_name}.elf"
        entrypoint = Path(ep_name).name
    elif isinstance(raw_ep, str):
        entrypoint = Path(raw_ep).name
    else:
        entrypoint = f"{app_name}.elf"
    target_elf = bin_dir / entrypoint
    if not target_elf.exists():
        build_ret = cmd_build(argparse.Namespace(name=app_name, target=None, arch="x86_64-unknown-none"))
        if build_ret != 0:
            return build_ret
        if not target_elf.exists():
            elf_candidates = list(bin_dir.glob("*.elf")) if bin_dir.exists() else []
            if elf_candidates:
                target_elf = elf_candidates[0]
            else:
                log_error(f"No ELF payload {entrypoint} found in app/bin after the build")
                return 1
    payload = target_elf.read_bytes()
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
        key_dir = Path.home() / ".interos"
        key_dir.mkdir(exist_ok=True)
        key_file = key_dir / "developer_ed25519.key"
        if key_file.exists():
            raw = key_file.read_bytes()
            try:
                priv_key = serialization.load_pem_private_key(raw, password=None)
            except ValueError:
                priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        else:
            priv_key = ed25519.Ed25519PrivateKey.generate()
            key_file.write_bytes(priv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            log(f"Generated developer signing key at {key_file}")
        pub = priv_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        # WHY the format is chosen by the manifest: a package that declares
        # handlers needs the intent table, and a package that declares none
        # stays on the older format so that a reader that predates v4 can
        # still install it.
        declares_intents = bool(manifest_data.get("intents"))
        encode = _rapp_v4_encode if declares_intents else _rapp_v2_encode
        unsigned = encode(manifest_data, pub, b"\0" * 64, payload, getattr(args, "arch", None))
        signature = priv_key.sign(_rapp_v2_signing_bytes(unsigned))
        package_bytes = encode(manifest_data, pub, signature, payload, getattr(args, "arch", None))
    except Exception as e:
        log_error(f"RAPP signing failed: {e}")
        return 1
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    output = Path(getattr(args, "output", None) or DIST_DIR / f"{app_name}.rapp")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(package_bytes)
    log_success(f"RAPP package created: {output} ({len(package_bytes)} bytes)")
    log(f"  • Publisher key: {pub.hex()}")
    log(f"  • Ed25519 signature: {signature.hex()[:24]}...")
    log(f"  • Architecture: {manifest_data.get('architecture', 'x86_64')}")
    if declares_intents:
        declared = sum(len(v) for v in (manifest_data.get("intents") or {}).values())
        log(f"  • Declared handlers: {declared} (signed into the intent table)")
    return 0


# =============================================================================
# COMMAND: package-v5
# =============================================================================
def cmd_package_v5(args):
    """Builds a hybrid-signed RAPP v5 package and the trust material for it.

    WHY A SEPARATE COMMAND: the v2/v4 path signs one Ed25519 signature over
    the container, and the v5 container carries a versioned envelope whose two
    signatures cover one digest. Changing the older path would have changed
    the bytes every published package already has.
    """
    app_name = (getattr(args, "name", None) or "").lower().replace("-", "_")
    manifest_file = getattr(args, "manifest", None)
    manifest_file = Path(manifest_file) if manifest_file else None
    if manifest_file is None:
        if not app_name:
            log_error("Give an app name or --manifest")
            return 1
        manifest_file = APPS_DIR / app_name / "manifest.json"
    if not manifest_file.exists():
        log_error(f"manifest.json missing at {manifest_file}")
        return 1
    try:
        manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    except Exception as e:
        log_error(f"Invalid JSON in {manifest_file}: {e}")
        return 1
    # The same schema harmonisation the v2/v4 path applies, so one manifest
    # describes one package in every format.
    if "id" not in manifest_data and "app_id" in manifest_data:
        manifest_data["id"] = manifest_data["app_id"]
    if "permissions" not in manifest_data and "capabilities" in manifest_data:
        manifest_data["permissions"] = manifest_data["capabilities"]
    for field in ("id", "version", "permissions"):
        if field not in manifest_data:
            log_error(f"Manifest missing required field: {field}")
            return 1
    if not isinstance(manifest_data.get("permissions"), list):
        log_error("Manifest field 'permissions' must be a list")
        return 1
    for s_field in ("id", "version"):
        if not isinstance(manifest_data.get(s_field), str):
            log_error(f"Manifest field '{s_field}' must be a string")
            return 1

    payload_path = getattr(args, "payload", None)
    payload_path = Path(payload_path) if payload_path else None
    if payload_path is None:
        if not app_name:
            log_error("Give --payload when no app name is given")
            return 1
        app_dir = APPS_DIR / app_name
        bin_dir = app_dir / "bin"
        raw_ep = manifest_data.get("entrypoint", f"{app_name}.elf")
        if isinstance(raw_ep, dict):
            ep_name = raw_ep.get("backend") or raw_ep.get("binary") or raw_ep.get("elf") or f"{app_name}.elf"
            entrypoint = Path(ep_name).name
        elif isinstance(raw_ep, str):
            entrypoint = Path(raw_ep).name
        else:
            entrypoint = f"{app_name}.elf"
        payload_path = bin_dir / entrypoint
        if not payload_path.exists():
            build_ret = cmd_build(argparse.Namespace(name=app_name, target=None, arch="x86_64-unknown-none"))
            if build_ret != 0:
                return build_ret
            elf_candidates = list(bin_dir.glob("*.elf")) if bin_dir.exists() else []
            if elf_candidates:
                payload_path = elf_candidates[0]
            else:
                log_error(f"No ELF payload {entrypoint} found in app/bin after the build")
                return 1
    if not payload_path.exists():
        log_error(f"ELF payload not found: {payload_path}")
        return 1
    payload = payload_path.read_bytes()

    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa  # noqa: F401
    except ImportError as e:
        log_error(f"Python 'cryptography' library with Ed25519 and ML-DSA-65 required: {e}")
        return 1

    key_dir = Path.home() / ".interos"
    ed_key_path = Path(args.ed_key) if getattr(args, "ed_key", None) else key_dir / "developer_ed25519.key"
    pq_key_path = Path(args.pq_key) if getattr(args, "pq_key", None) else key_dir / "developer_mldsa65.key"
    try:
        ed_key = _load_or_create_ed25519_key(ed_key_path)
        pq_key = _load_or_create_mldsa65_key(pq_key_path)
        built = build_rapp_v5_container(
            manifest_data, ed_key, pq_key, payload, getattr(args, "arch", None)
        )
    except Exception as e:
        log_error(f"RAPP v5 signing failed: {e}")
        return 1

    output = Path(getattr(args, "output", None) or DIST_DIR / f"{app_name or 'package'}.rapp")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(built["package"])
    # WHY THE TRUST ROOT IS WRITTEN NEXT TO THE CONTAINER: the device cannot
    # admit this package until the owner installs the ML-DSA-65 root, and the
    # root is the one piece of the journey the operator has to carry by hand.
    trust_root = Path(getattr(args, "trust_root", None) or f"{output}.mldsa65.pub")
    trust_root.parent.mkdir(parents=True, exist_ok=True)
    trust_root.write_bytes(built["mldsa65_public_key"])

    log_success(f"RAPP v5 package created: {output} ({len(built['package'])} bytes)")
    log(f"  • Publisher key (Ed25519): {built['publisher_key'].hex()}")
    log(f"  • Ed25519 key id: {built['ed25519_key_id'].hex()}")
    log(f"  • ML-DSA-65 key id: {built['mldsa65_key_id'].hex()}")
    log(f"  • ML-DSA-65 trust root: {trust_root} ({len(built['mldsa65_public_key'])} bytes)")
    log(f"  • Package digest: {built['package_digest'].hex()}")
    log(f"  • Architecture: {manifest_data.get('architecture', 'x86_64')}")
    log("  • Protection: hybrid classical and post-quantum (the device policy requires both)")
    _print_pq_trust_commands(built["mldsa65_public_key"], getattr(args, "publisher", None) or "developer")
    return 0


def _rapp_v5_verify(data, pq_root=None):
    """Checks a v5 container the way the kernel does.

    Returns a dict with "ok" and, on success, the fields the report names. The
    order is the kernel's: layout, payload digest, package digest, envelope,
    then each required signature on its own.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    def refuse(reason):
        return {"ok": False, "reason": reason}

    if len(data) < RAPP_V5_HEADER_SIZE:
        return refuse("package shorter than the v5 header")
    if data[:4] != b"RAPP":
        return refuse("invalid RAPP magic")
    version = int.from_bytes(data[4:6], "little")
    if version != RAPP_V5_FORMAT_VERSION:
        return refuse(f"not a v5 container (format version {version})")
    cap_count = int.from_bytes(data[RAPP_V5_CAP_COUNT_OFFSET:RAPP_V5_CAP_COUNT_OFFSET + 2], "little")
    section_len = int.from_bytes(data[RAPP_V5_SECTION_LEN_OFFSET:RAPP_V5_SECTION_LEN_OFFSET + 4], "little")
    payload_len = int.from_bytes(data[RAPP_V5_PAYLOAD_LEN_OFFSET:RAPP_V5_PAYLOAD_LEN_OFFSET + 4], "little")
    envelope_len = int.from_bytes(data[RAPP_V5_ENVELOPE_LEN_OFFSET:RAPP_V5_ENVELOPE_LEN_OFFSET + 4], "little")
    payload_offset = RAPP_V5_HEADER_SIZE + cap_count * 2 + section_len
    payload_end = payload_offset + payload_len
    envelope_start = payload_end
    envelope_end = envelope_start + envelope_len
    # WHY THE CONTAINER MUST END EXACTLY AT THE ENVELOPE: bytes after the
    # envelope are bytes no signature covers, and bytes before it that the
    # envelope does not name are bytes the device did not read.
    if len(data) != envelope_end:
        return refuse("the container does not end exactly at the envelope")
    payload_digest = data[RAPP_V5_PAYLOAD_DIGEST_OFFSET:RAPP_V5_PAYLOAD_DIGEST_OFFSET + 32]
    if hashlib.sha256(data[payload_offset:payload_end]).digest() != payload_digest:
        return refuse("payload digest mismatch")
    package_digest = _rapp_v5_package_digest(data, envelope_start)
    if package_digest != data[RAPP_V5_PACKAGE_DIGEST_OFFSET:
                              RAPP_V5_PACKAGE_DIGEST_OFFSET + RAPP_V5_PACKAGE_DIGEST_LEN]:
        return refuse("package digest mismatch")
    try:
        envelope_digest, entries = _parse_signature_envelope(data[envelope_start:envelope_end])
    except ValueError as e:
        return refuse(str(e))
    if envelope_digest != package_digest:
        return refuse("the envelope names a different payload")

    publisher_key = data[RAPP_V5_PUBLISHER_KEY_OFFSET:RAPP_V5_PUBLISHER_KEY_OFFSET + 32]
    message = _signature_envelope_signed_message(
        package_digest, [(algorithm, key_id, len(signature)) for algorithm, key_id, signature in entries]
    )
    verified = set()
    for algorithm, key_id, signature in entries:
        if algorithm == ENVELOPE_ALGORITHM_ED25519:
            if hashlib.sha256(publisher_key).digest() != key_id:
                return refuse("the envelope's Ed25519 key id does not name the container's publisher key")
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(publisher_key).verify(signature, message)
            except Exception:
                return refuse("the Ed25519 signature did not verify")
            verified.add(algorithm)
        elif algorithm == ENVELOPE_ALGORITHM_MLDSA65:
            if pq_root is None:
                return refuse("no ML-DSA-65 trust root was supplied for the post-quantum signature")
            if hashlib.sha256(pq_root).digest() != key_id:
                return refuse("the ML-DSA-65 key id does not name the supplied trust root")
            try:
                mldsa.MLDSA65PublicKey.from_public_bytes(pq_root).verify(signature, message)
            except Exception:
                return refuse("the ML-DSA-65 signature did not verify")
            verified.add(algorithm)
        else:
            return refuse(f"the envelope names an algorithm this device does not permit ({algorithm})")
    if ENVELOPE_ALGORITHM_ED25519 not in verified:
        return refuse("the envelope is missing the Ed25519 signature the device policy requires")
    if ENVELOPE_ALGORITHM_MLDSA65 not in verified:
        return refuse("the envelope is missing the ML-DSA-65 signature the device policy requires")
    return {
        "ok": True,
        "reason": "both signatures verified",
        "publisher_key": publisher_key,
        "package_digest": package_digest,
        "envelope_digest": envelope_digest,
        "mldsa65_key_id": hashlib.sha256(pq_root).digest() if pq_root else None,
        "protection": "hybrid classical and post-quantum",
    }


def _cmd_verify_v5(args, data):
    """Verifies a v5 container: layout, digests, and both envelope signatures."""
    pq_root = None
    root_path = getattr(args, "pq_root", None)
    if root_path:
        root_path = Path(root_path)
        if not root_path.exists():
            log_error(f"ML-DSA-65 trust root not found: {root_path}")
            return 1
        pq_root = root_path.read_bytes()
        if len(pq_root) != MLDSA65_PUBLIC_KEY_LEN:
            log_error(f"the ML-DSA-65 trust root must be {MLDSA65_PUBLIC_KEY_LEN} bytes, got {len(pq_root)}")
            return 1
    result = _rapp_v5_verify(data, pq_root)
    if not result["ok"]:
        log_error(f"Rejected: {result['reason']}")
        return 1
    pkg_id = data[8:40].split(b"\0", 1)[0].decode("utf-8", errors="strict")
    log_success(f"RAPP v5 '{pkg_id}' verified: hybrid classical and post-quantum")
    log(f"  • Publisher key: {result['publisher_key'].hex()}")
    log(f"  • ML-DSA-65 key id: {result['mldsa65_key_id'].hex()}")
    log(f"  • Package digest: {result['package_digest'].hex()}")
    log("  • Device trust: must be provisioned by the kernel trust store (RAPP_TRUST and PQ_TRUST_COMMIT)")
    return 0


def cmd_verify(args):
    pkg_path = Path(args.package_path)
    if not pkg_path.exists():
        log_error(f"Package file not found: {pkg_path}")
        return 1
    data = pkg_path.read_bytes()
    if len(data) < 4 or data[:4] != b"RAPP":
        log_error("Invalid RAPP package header")
        return 1
    format_version = int.from_bytes(data[4:6], "little")
    if format_version == RAPP_V5_FORMAT_VERSION:
        return _cmd_verify_v5(args, data)
    if len(data) < 0xB4:
        log_error("Invalid RAPP package header")
        return 1
    if format_version not in (2, 3, 4):
        log_error(f"Rejected: unsupported RAPP format version {format_version} (expected 2, 3, 4, or 5)")
        return 1
    header_size = 0xB4 if format_version == 2 else 0xB8
    if len(data) < header_size:
        log_error("Rejected: package shorter than header size")
        return 1
    pub = data[0x28:0x48]
    sig = data[0x70:0xB0]
    payload_len = int.from_bytes(data[0xB0:0xB4], "little")
    section_len = 0 if format_version == 2 else int.from_bytes(data[0xB4:0xB8], "little")
    cap_count = int.from_bytes(data[0x4E:0x50], "little")
    payload_offset = header_size + cap_count * 2 + section_len
    if payload_offset + payload_len != len(data):
        log_error("Rejected: malformed payload bounds")
        return 1
    digest = data[0x50:0x70]
    if hashlib.sha256(data[payload_offset:]).digest() != digest:
        log_error("Rejected: payload digest mismatch")
        return 1
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PublicKey.from_public_bytes(pub)
        key.verify(sig, _rapp_v2_signing_bytes(data))
    except Exception as e:
        log_error(f"Rejected: Ed25519 verification failed: {e}")
        return 1
    pkg_id = data[8:40].split(b"\0", 1)[0].decode("utf-8", errors="strict")
    version = (int.from_bytes(data[0x48:0x4A], "little"), int.from_bytes(data[0x4A:0x4C], "little"), int.from_bytes(data[0x4C:0x4E], "little"))
    log_success(f"RAPP v{format_version} '{pkg_id}' cryptographically verified")
    log(f"  • Publisher key: {pub.hex()}")
    log(f"  • Version: {version[0]}.{version[1]}.{version[2]}")
    log(f"  • Payload: {payload_len} bytes")
    log("  • Device trust: must be provisioned by the kernel trust store")
    return 0



# =============================================================================
# COMMAND: reality
# =============================================================================
def cmd_reality(args):
    """Report the repository's explicit implementation/verification contract."""
    print("=" * 64)
    print("  InterOS Platform Reality Contract")
    print("=" * 64)
    print("Hardware state:      unavailable unless a backend reports presence")
    print("QEMU state:          emulated; never physical-hardware evidence")
    print("Verification levels: source-only / unit-tested / QEMU-verified / hardware-verified")
    print("Package trust:       Ed25519 signature + payload digest")
    print("Userspace isolation: required platform invariant")
    print("Persistent state:    required platform invariant")
    print("-" * 64)
    print("Use 'interos devices' for target profiles and 'interos contracts' for static checks.")
    return 0

# =============================================================================
# COMMAND: devices
# =============================================================================
def cmd_devices(args):
    print("=" * 64)
    print("  InterOS Supported Target Device Matrix")
    print("=" * 64)
    for dev_id, d in SUPPORTED_DEVICES.items():
        print(f"Profile: [{dev_id}] {d['name']}")
        print(f"  Architecture:  {d['arch']}")
        print(f"  QEMU Machine:  {d['machine']}")
        print(f"  CPU Model:     {d['cpu']}")
        print(f"  Boot Scheme:   {d['boot_type']}")
        print(f"  Target Image:  {d['image']}")
        print(f"  Status:        {d['status']}")
        print("-" * 64)
    return 0


# =============================================================================
# COMMAND: inspect
# =============================================================================
def cmd_inspect(args):
    target = getattr(args, "target", "").strip()
    if not target:
        log_error("Missing target argument for inspect (expected package path or host[:port])")
        return 1

    p = Path(target)
    if p.suffix == ".rapp" or (not ":" in target and not target.replace(".", "").isdigit() and target not in ("localhost", "127.0.0.1") and not target.startswith("http")):
        if p.exists() and p.suffix == ".rapp":
            return cmd_verify(argparse.Namespace(package_path=str(p)))
        log_error(f"Package or file not found: {target}")
        return 1

    # Otherwise query running studio
    port = getattr(args, "port", 4300)
    host = "127.0.0.1"
    if target.startswith("http://") or target.startswith("https://"):
        parsed = urllib.parse.urlparse(target)
        host = parsed.hostname or host
        if parsed.port:
            port = parsed.port
    elif ":" in target:
        parts = target.split(":", 1)
        host = parts[0]
        try:
            port = int(parts[1])
        except ValueError:
            log_error(f"Invalid port in inspect target: {target}")
            return 1
    elif target in ("localhost", "127.0.0.1") or target.replace(".", "").isdigit():
        host = target

    url = f"http://{host}:{port}/api/status"
    log(f"Inspecting running InterOS Studio instance at {url}...")
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print(json.dumps(data, indent=2))
            return 0
    except Exception as e:
        log_error(f"Failed to query Studio at {url}: {e}")
        return 1


# =============================================================================
# COMMAND: new
# =============================================================================
def cmd_new(args):
    app_name = args.name.lower().replace("-", "_")
    app_dir = APPS_DIR / app_name
    template_key = args.template
    tmpl = TEMPLATES.get(template_key, TEMPLATES["basic"])

    if app_dir.exists():
        log_error(f"App directory already exists: {app_dir}")
        return 1

    log(f"Scaffolding new .rapp application '{app_name}' (template: {template_key})...")
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "src").mkdir(exist_ok=True)
    (app_dir / "ui").mkdir(exist_ok=True)

    cargo_toml = f"""[package]
name = "{app_name}"
version = "0.1.0"
edition = "2021"
authors = ["InterOS Community <dev@interos.org>"]
description = "{tmpl['description']}"

[dependencies]
interos-std = {{ path = "../../sdk/rust/interos-std" }}

[[bin]]
name = "{app_name}"
path = "src/main.rs"
"""
    (app_dir / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")

    manifest = {
        "id": f"org.interos.{app_name}",
        "name": app_name.replace("_", " ").title(),
        "version": "1.0.0",
        "category": "utility",
        "description": tmpl["description"],
        "icon": "ui/icon.svg",
        "entrypoint": {
            "ui": "ui/index.html",
            "backend": f"bin/{app_name}.elf"
        },
        "permissions": tmpl["permissions"],
        "min_sdk_version": sdk_version()
    }
    (app_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    main_rs = f"""//! InterOS Core Application: {app_name}
#![no_std]
#![no_main]

use interos_std::ipc;
use interos_std::log;

#[no_mangle]
pub extern "C" fn _start() -> ! {{
    log::init("org.interos.{app_name}");
    log::info("{app_name} initialized inside Ring 3 sandbox");

    loop {{
        let mut msg_buf = [0u8; 512];
        if let Ok((sender_id, msg_type, _len)) = ipc::receive_any(&mut msg_buf) {{
            log::info("Received IPC packet from sender");
            let _ = ipc::send(sender_id, msg_type + 1, b"ACK");
        }}
        interos_std::yield_now();
    }}
}}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {{
    loop {{}}
}}
"""
    (app_dir / "src" / "main.rs").write_text(main_rs, encoding="utf-8")
    (app_dir / "ui" / "index.html").write_text("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>InterOS App</title>
<style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;background:#101318;color:#f5f7fa}main{max-width:720px;margin:12vh auto;padding:32px}button{padding:10px 16px;border-radius:10px;border:0}</style>
</head><body><main><h1>InterOS App</h1><p>InterOS application scaffold. Build the Ring-3 backend and implement UI behavior here.</p></main></body></html>
""", encoding="utf-8")
    (app_dir / "ui" / "icon.svg").write_text("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="28" fill="#151922"/><path d="M32 36h64v56H32z" fill="none" stroke="#fff" stroke-width="8"/><circle cx="48" cy="60" r="6" fill="#fff"/><circle cx="80" cy="60" r="6" fill="#fff"/></svg>
""", encoding="utf-8")

    root_cargo = WORKSPACE_ROOT / "Cargo.toml"
    if root_cargo.exists():
        content = root_cargo.read_text(encoding="utf-8")
        member_line = f'    "apps/{app_name}",'
        if member_line not in content and 'members = [' in content:
            new_content = content.replace('members = [', f'members = [\n{member_line}')
            root_cargo.write_text(new_content, encoding="utf-8")
            log(f"Registered apps/{app_name} in root Cargo.toml")

    log_success(f"Created application at {app_dir.relative_to(WORKSPACE_ROOT)}")
    return 0


# =============================================================================
# COMMAND: run
# =============================================================================
def _ensure_studio(port):
    """Return True when Device Studio is reachable, starting it when necessary."""
    url = f"http://127.0.0.1:{port}/api/status"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=1):
            return True
    except Exception:
        pass

    server = WORKSPACE_ROOT / "emulator" / "server.py"
    if not server.exists():
        log_error(f"Device Studio server missing: {server}")
        return False

    log("Device Studio is offline; starting the local server...")
    # The server reads its ports from the environment, so a requested Studio
    # port has to reach it: without this the server binds its own default and
    # the readiness probe below watches a port nothing ever opens.
    env = os.environ.copy()
    env["STUDIO_PORT"] = str(port)
    env.setdefault("SERIAL_PORT", str(port + 1))
    env.setdefault("QMP_PORT", str(port + 2))
    kwargs = {"cwd": str(WORKSPACE_ROOT), "env": env}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([sys.executable, str(server)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)

    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=1):
                log_success(f"Device Studio is ready on port {port}.")
                return True
        except Exception:
            time.sleep(0.25)

    log_error(f"Device Studio did not become ready on port {port}.")
    return False


def cmd_run(args):
    target_name = args.name.lower().replace("-", "_")
    target = getattr(args, "target", "x86_64-unknown-none")
    port = getattr(args, "port", 4300)

    # Architecture profile boot mode
    if target_name in ("x86_64", "aarch64", "riscv64", "qemu", "phone", "demo", "kernel"):
        arch = "x86_64" if target_name in ("qemu", "phone", "demo", "kernel") else target_name
        log(f"Building {arch} microkernel...")
        b_args = argparse.Namespace(name=arch, target=None)
        if cmd_build(b_args) != 0:
            return 1
        if not _ensure_studio(port):
            return 1
        url = f"http://127.0.0.1:{port}/api/qemu/launch"
        log(f"Launching QEMU {arch} microkernel via Device Studio API...")
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps({"profile": arch}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("success"):
                    log_success(f"{data.get('message')}")
                    log(f"Connect to serial logs: .\\interos logs -f")
                    log(f"Connect to serial shell: .\\interos shell")
                    return 0
                else:
                    log_error(f"Launch failed: {data.get('message')}")
                    return 1
        except Exception as e:
            log_error(f"Failed to communicate with Studio: {e}")
            return 1

    app_name = target_name
    if not _ensure_studio(port):
        return 1

    # The application path requires a live canonical x86 QEMU guest. Start one
    # only when Studio reports that no guest is currently active.
    try:
        with urllib.request.urlopen(
            urllib.request.Request(f"http://127.0.0.1:{port}/api/status", method="GET"),
            timeout=3,
        ) as resp:
            studio_status = json.loads(resp.read().decode("utf-8"))
        if not studio_status.get("qemu_alive", False):
            launch_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/qemu/launch",
                data=json.dumps({"profile": "x86_64"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(launch_req, timeout=10) as resp:
                launch_data = json.loads(resp.read().decode("utf-8"))
            if not launch_data.get("success"):
                log_error(f"Unable to start canonical QEMU guest: {launch_data.get('message')}")
                return 1
    except Exception as e:
        log_error(f"Unable to prepare QEMU guest: {e}")
        return 1

    # 1. Build
    build_args = argparse.Namespace(name=app_name, arch=target)
    ret = cmd_build(build_args)
    if ret != 0:
        return ret

    # 2. Package
    rapp_path = DIST_DIR / f"{app_name}.rapp"
    pack_args = argparse.Namespace(name=app_name, output=str(rapp_path), arch=("aarch64" if "aarch64" in target else ("riscv64" if "riscv64" in target else "x86_64")))
    ret = cmd_pack(pack_args)
    if ret != 0:
        return ret

    # 3. Deploy
    url = f"http://127.0.0.1:{port}/api/rapp/install"
    log(f"Deploying {rapp_path.name} to InterOS Device Studio at {url}...")
    try:
        data = rapp_path.read_bytes()
        # WHY the trust root is provisioned here: the guest OS trusts no
        # publisher until the owner of the device installs one, and deploying
        # an app to a local device is that owner's decision to trust the
        # publisher of it.
        trust_ok, trust_detail = _provision_guest_trust(data, "developer", port)
        if not trust_ok:
            log_error(f"The guest does not trust this publisher yet: {trust_detail}")
            return 1
        log(f"Publisher 'developer' trusted in the guest trust store: {trust_detail}")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Package-Name": rapp_path.name
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            log_success(f"Installed to emulator: {body}")

        launch_url = f"http://127.0.0.1:{port}/api/rapp/launch"
        launch_req = urllib.request.Request(
            launch_url,
            data=json.dumps({"app_id": f"org.interos.{app_name}"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(launch_req, timeout=5) as resp:
            log_success(f"App {app_name} launched on Device Studio display!")
    except urllib.error.URLError as e:
        log_error(f"Could not connect to InterOS Studio on port {port}: {e}")
        return 1
    return 0


# =============================================================================
# COMMAND: contracts
# =============================================================================
def cmd_contracts(args):
    """Run fast static system-contract checks without building the kernel."""
    # WHY this note: `contracts` reads and unit-tests source only; it never
    # boots a guest. A green contracts run is not runtime evidence. The release
    # checklist must pair it with `runtime-smoke` (or `test --target qemu`).
    log("NOTE: contracts is STATIC ONLY (no QEMU boot). For a real boot gate "
        "run: python tools/interos.py runtime-smoke (or: test --target qemu).")
    # WHY the licence gate is on this list too: `contracts` is the fast static
    # check the contribution rules ask for before anything is built, and whether a
    # source file carries the AGPL notice, whether a tracked file is declared in
    # REUSE.toml, and whether a manifest's licence field agrees are all static
    # facts about the tree that cost about two seconds to read. The gate lives in
    # tests/, where run_all_contracts.py also discovers it, so the two entry
    # points check the same thing and cannot drift apart.
    overall_rc = 0
    for test_name in ("test_system_contracts.py", "test_licence_contracts.py"):
        test_file = WORKSPACE_ROOT / "tests" / test_name
        if not test_file.exists():
            log_error(f"System contract test file is missing: tests/{test_name}")
            return 1
        log(f"Running InterOS system contract checks ({test_name})...")
        result = subprocess.run([sys.executable, str(test_file)], cwd=str(WORKSPACE_ROOT))
        if result.returncode == 0:
            log_success(f"System contract checks passed ({test_name}).")
        else:
            log_error(f"System contract checks failed ({test_name}).")
            overall_rc = result.returncode
    return overall_rc


# =============================================================================
# COMMAND: runtime-smoke
# =============================================================================
RUNTIME_SMOKE_TARGETS = {
    "x86_64": ("x86_64 boot verification", "tests/verify_x86_boot.py"),
}


def cmd_runtime_smoke(args):
    """Quick QEMU boot gate for the release checklist.

    This is a REAL boot (unlike `contracts`, which is static only) and reports
    the verifier's own exit code unchanged: 0 pass, 1 fail, 2 blocked (missing
    prerequisite is never a passing boot). A separate subcommand rather than a
    new `test --target` because that battery runs many suites and takes minutes
    to hours; this is the one-minute "does the image boot at all" gate the
    release checklist needs between `contracts` and the full suites.
    """
    target = (getattr(args, "target", None) or "x86_64").lower()
    if target not in RUNTIME_SMOKE_TARGETS:
        log_error(f"Unknown runtime-smoke target: {target}. "
                  f"Valid: {', '.join(sorted(RUNTIME_SMOKE_TARGETS))}")
        return 1
    label, script = RUNTIME_SMOKE_TARGETS[target]
    log("runtime-smoke: this is a REAL QEMU boot (unlike `contracts`, static only).")
    rc = _run_test_script(label, script)
    if rc == 0:
        log_success(f"runtime-smoke: {label} PASS (exit 0)")
    elif rc == 2:
        log_error(f"runtime-smoke: {label} BLOCKED (exit 2)")
    else:
        log_error(f"runtime-smoke: {label} FAIL (exit {rc})")
    return rc


# =============================================================================
# COMMAND: list, uninstall, install
# =============================================================================
def _refusal_reason(error):
    """The reason the Studio gave alongside an HTTP error, if it gave one."""
    try:
        return json.loads(error.read().decode("utf-8")).get("error")
    except Exception:
        return None


def cmd_list(args):
    port = getattr(args, "port", 4300)
    url = f"http://127.0.0.1:{port}/api/rapp/list"
    log(f"Querying installed packages from {url}...")
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        # WHY the body is read: the Studio refuses with 503 and says in the
        # body which half of the path did not answer -- the device, the guest
        # registry or the bridge -- and "HTTP Error 503" alone throws that
        # away.
        log_error(_refusal_reason(e) or f"Failed to query emulator: {e}")
        return 1
    except Exception as e:
        log_error(f"Failed to query emulator: {e}")
        return 1
    # WHY an unconfirmed query is not an empty list: a device that refused,
    # timed out or answered in a shape the tool does not recognise is not
    # evidence that nothing is installed, and reporting zero packages would be
    # a claim about the guest that the guest never made.
    if not data.get("success"):
        log_error(f"The device did not confirm the query: {data.get('error', 'no reason given')}")
        return 1
    apps = data.get("apps")
    if apps is None:
        log_error("The device answered without a package list.")
        return 1
    print(f"\nFound {len(apps)} installed packages:")
    for a in apps:
        # WHY the optional fields: the guest registry reports the packages it
        # holds, and for a system app that is a name and an id with no category
        # and no permission list. Printing the missing values as "[None]" and an
        # empty list would read as a device that declared none, which the device
        # never said.
        category = a.get("category")
        print(f"  • {a.get('name', 'Unknown')} ({a.get('id')}) v{a.get('version')}"
              + (f" [{category}]" if category else ""))
        permissions = a.get("permissions") or []
        print("    Permissions: " + (", ".join(permissions) if permissions else "not reported by the device"))
    print()
    return 0


def cmd_models(args):
    """Reports the models this device knows about and the ones it holds.

    WHY the device is asked rather than the repository: the catalogue says
    which models the platform published, and only the device can say which of
    them its own storage holds. Reading the catalogue from the host and
    printing it as the device's inventory would report every model on every
    machine, which is a list of possibilities rather than a list of facts.
    """
    action = getattr(args, "action", "list").lower()
    if action == "catalogue":
        return _models_print_catalogue()
    if action == "verify":
        return _models_verify_file(getattr(args, "file", None))
    if action in MODEL_VERB_ACTIONS:
        return _models_run_verb(
            action,
            getattr(args, "model", None),
            getattr(args, "port", 4300),
        )
    if action != "list":
        log_error(
            f"Unknown models action: '{action}'. Valid actions: list, catalogue, verify, "
            + ", ".join(sorted(MODEL_VERB_ACTIONS))
            + "."
        )
        return 1

    port = getattr(args, "port", 4300)
    path = MODEL_REGISTRY_STATE_PATH
    content, error = _guest_fs_read(port, path)
    if content is None:
        log_error(error or "The device did not answer the model registry query.")
        # WHY this is spelled out: the Studio reads guest files over the COM1
        # STUDIO_FS channel, and the kernel compiles that channel out of a
        # production image. A production guest therefore cannot answer this
        # query at all -- that is the build talking, not a broken device.
        log_error(
            "The Studio filesystem channel is compiled out of production images; "
            "build a development image with INTEROS_DEBUG_CONTROL_PLANE=1 to read "
            "the device's registry over the console, or read the Agent Manager's "
            "Model registry card on the phone itself."
        )
        return 1
    return _models_print_registry(content)


MODEL_REGISTRY_STATE_PATH = "/data/models/registry.state"
MODEL_CATALOGUE_PATH = REPO_ROOT / "models" / "registry.json"

# The shape of the registry record this command reads.
#
# WHY the version is named here: the record's columns are positional, so a
# record of another shape would put a role where a size belongs. The version
# says which shape the record is in, and this command refuses what it does
# not know instead of printing a list that says something the device never
# said.
MODEL_REGISTRY_RECORD_VERSION = "2"

# The model verbs the device's own model manager answers, and the console verb
# each one travels as.
#
# WHY the device performs the verb and not this tool: the model namespace and
# the catalogue are the platform's, and a tool that moved the bytes itself
# would be doing the platform's work without the platform's authority. The
# device's Agent Manager asks the inference service, and the answer that comes
# back is the platform's own words.
MODEL_VERB_ACTIONS = {
    "install": "INSTALL",
    "uninstall": "UNINSTALL",
    "load": "LOAD",
    "unload": "UNLOAD",
    "ask": "LIST",
}

# The line the device writes when the platform's answer is over.
#
# WHY the device says so: the answer to a listing is a list, and a reader that
# stopped at the first line would report a list whose tail it never read.
MODEL_ANSWER_END_MARKER = "END OF ANSWER"

# How long each verb's answer is waited for.
#
# WHY the loading verb waits longer: making a model resident means walking its
# descriptor table, and a table of a 318 MiB artifact takes the device a
# while. A wait that ended before the device finished would report a timeout
# for work the device was still doing.
#
# WHY the install verb waits longest: an install is the one verb that reads
# every byte of the artifact, because the state it settles is the one that
# says the device's bytes are the catalogue's bytes. A 2 GiB mobile model read
# through the device's own read path is tens of minutes of guest time, and a
# host that gave up sooner would report a timeout for a verification the
# device was still performing.
MODEL_VERB_TIMEOUTS = {
    "LOAD": 300.0,
    "INSTALL": 5400.0,
}


def _models_run_verb(action, model_id, port):
    """Asks the device to perform one model verb and reports what it answered."""
    verb = MODEL_VERB_ACTIONS[action]
    model_id = (model_id or "").strip()
    if verb != "LIST" and not model_id:
        log_error(f"{action} needs a model: interos models {action} <model-id>")
        return 1
    if model_id and (len(model_id) > 56 or not all(ch.isalnum() or ch in "-_." for ch in model_id)):
        # WHY the identifier is checked here: it is carried into the device as
        # a name the catalogue published, and a name holding spaces or
        # punctuation is a name no catalogue identifier holds.
        log_error("The model identifier holds characters a catalogue identifier never holds.")
        return 1
    command = f"MODEL {verb}"
    if model_id:
        command += f" {model_id}"
    answer, error = _guest_console_command(
        port,
        command,
        expect=f"[AGENT_MGR] MODEL {verb}",
        timeout=MODEL_VERB_TIMEOUTS.get(verb, 60.0),
    )
    if error:
        log_error(error)
        return 1
    # WHY the answer is printed as it arrived: the sentence is the platform's
    # measurement, and a summary of it here would be this tool's opinion about
    # a file it never read.
    for line in answer:
        print(line)
    return 0


def _guest_serial_cursor(port):
    """Returns the console cursor the device has reached.

    WHY the cursor is asked for on its own: the console of a long session can
    hold tens of thousands of lines, and a reader that wanted only "where has
    the console got to" would have paid for all of them. `limit=0` asks the
    Studio for the cursor without the lines behind it.
    """
    _, cursor, error = _guest_serial_lines(port, 0, limit=0)
    if error:
        return None, error
    return cursor, None


def _guest_serial_lines(port, after, limit=None):
    """Reads the device's console output from the given cursor onwards.

    The cursor is absolute: it keeps meaning the same moment in the guest's
    life even when the Studio's ring buffer drops its oldest lines, so a
    reader that passes the cursor back cannot miss or repeat a line.
    """
    url = f"http://127.0.0.1:{port}/api/serial?after={after}"
    if limit is not None:
        url = f"{url}&limit={limit}"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8"))
        except Exception:
            detail = {}
        return None, after, detail.get("error") or f"The device refused the console read: {e}"
    except Exception as e:
        return None, after, f"Failed to read the device's console: {e}"
    lines = data.get("lines") or []
    # WHY the cursor and not the next index when nothing was asked for: a
    # read with `limit=0` returns no lines, so its next index is where it
    # started. The cursor is where the console has got to, and that is what a
    # reader asking for the cursor alone wants.
    if limit == 0:
        return lines, int(data.get("cursor", after)), None
    return lines, int(data.get("next_index", after)), None


def _guest_console_command(port, command, expect=None, timeout=60.0):
    """Sends one line to the device's console and waits for the device's answer.

    WHY the wait is on the device's own output: the answer to a model verb is
    the inference service's measurement of the device, and it reaches the
    console as the Agent Manager's own line. A tool that reported its own
    summary of what it asked for would be reporting a request, not an answer.
    """
    cursor, error = _guest_serial_cursor(port)
    if error:
        return None, error
    body = json.dumps({"command": command}).encode("utf-8")
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/serial/write", data=body, method="POST"
        )
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8"))
        except Exception:
            detail = {}
        return None, detail.get("error") or f"The device refused the console write: {e}"
    except Exception as e:
        return None, f"Failed to reach the device's console: {e}"
    if not data.get("success"):
        return None, data.get("error") or "The device did not confirm the console write."

    deadline = time.time() + timeout
    collected = []
    while time.time() < deadline:
        lines, next_cursor, error = _guest_serial_lines(port, cursor)
        if error:
            return None, error
        for line in lines:
            # WHY a refusal ends the wait: the device has said it will not do
            # this, and waiting for an answer to a request that was refused
            # would turn a refusal into a timeout.
            #
            # WHY the match is a containment and not a prefix: the device
            # prints a task's own lines behind the task's log prefix, so the
            # answer this tool is waiting for is inside the line and not at
            # the start of it.
            if "[MODELS] ERROR" in line or "[MODELS] REFUSED" in line or "[MODELS] err=REFUSED" in line:
                return None, line
            if expect and expect in line:
                collected.append(line)
                # WHY the wait ends on the device's own end marker: the
                # platform's answer can be a list, and a reader that stopped
                # at the first line would report a list whose tail it never
                # read.
                if MODEL_ANSWER_END_MARKER in line:
                    return collected, None
        # WHY the cursor moves with the lines that were read: the console is
        # absolute, so the cursor is the index after the last line this read
        # carried. Keeping the old cursor would make every poll fetch the
        # whole answer again.
        cursor = max(cursor, next_cursor)
        time.sleep(0.25)
    if collected:
        return None, "The device began an answer but did not finish it before the wait ended."
    return None, "The device did not answer the request in time."


def _guest_fs_read(port, path):
    """Reads a file out of the running guest through the Studio's FS channel."""
    url = f"http://127.0.0.1:{port}/api/fs/read"
    body = json.dumps({"path": path}).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8"))
        except Exception:
            detail = {}
        return None, detail.get("error") or f"The device refused the read: {e}"
    except Exception as e:
        return None, f"Failed to query the device: {e}"
    if not data.get("success"):
        return None, data.get("error") or "The device did not confirm the read."
    content = data.get("content")
    if content is None:
        return None, "The device answered without a file."
    return content, None


def _models_print_registry(content):
    """Prints the device's own model registry record."""
    lines = [line for line in content.splitlines() if line.strip()]
    if not lines:
        log_error("The device's model registry record is empty.")
        return 1
    header = lines[0].split("\t")
    if len(header) < 2 or header[0] != "interos-model-registry":
        log_error("The device's model registry record is not in the expected form.")
        return 1
    # WHY the version is refused rather than read: the record's columns are
    # positional, so a record of another shape would put a role where a size
    # belongs and print a list that says something the device never said.
    if header[1] != MODEL_REGISTRY_RECORD_VERSION:
        log_error(
            f"The device's model registry record is version {header[1]}, and this "
            f"command reads version {MODEL_REGISTRY_RECORD_VERSION}.")
        return 1
    print(f"\nModel registry (record version {header[1]}):")
    if len(header) > 2:
        # The header's third field is the publisher's own count of catalogue
        # entries it could not read. They are absent from the rows below, and
        # the count is printed rather than absorbed: a record that silently
        # omitted models would otherwise read as a complete catalogue.
        print(
            f"({header[2]} catalogue entries could not be read by the device "
            "and are absent from this record.)"
        )
    rows = []
    for line in lines[1:]:
        fields = line.split("\t")
        # WHY the role is read: the record says which job each model does, and
        # a reader that skipped that column would be printing a list without
        # the binding the platform made.
        if len(fields) < 7:
            continue
        model_id, state, admission, role, size, digest, path = fields[:7]
        reason = fields[7] if len(fields) > 7 else ""
        rows.append((model_id, state, admission, role, size, digest, path, reason))
    if not rows:
        log_error("The device's model registry record names no models.")
        return 1
    for model_id, state, admission, role, size, digest, path, reason in rows:
        try:
            size_mb = int(size) / (1024 * 1024)
        except ValueError:
            size_mb = 0.0
        print(f"  • {model_id}  [{state}/{admission}/{role}]  {size_mb:.1f} MiB  {path}")
        print(f"      digest {digest}")
        if reason:
            print(f"      reason: {reason}")
    print()
    return 0


def _models_print_catalogue():
    """Prints the catalogue the platform published, from the repository."""
    if not MODEL_CATALOGUE_PATH.exists():
        log_error(f"No model catalogue at {MODEL_CATALOGUE_PATH}")
        return 1
    try:
        catalogue = json.loads(MODEL_CATALOGUE_PATH.read_text(encoding="utf-8"))
    except Exception as e:
        log_error(f"The model catalogue could not be read: {e}")
        return 1
    models = catalogue.get("models") or []
    print(f"\nPublished model catalogue (version {catalogue.get('version', 'unknown')}):")
    for model in models:
        print(f"  • {model.get('id')}  [{model.get('admission')}]  {model.get('architecture')}"
              f"  {model.get('size_bytes')} bytes")
        print(f"      digest {model.get('digest')}")
        print(f"      device path {model.get('device_path')}")
        if model.get("refusal_reason"):
            print(f"      reason: {model.get('refusal_reason')}")
    print()
    return 0


def _models_verify_file(path):
    """Checks a local model file against the catalogue's own statement of it."""
    if not path:
        log_error("verify needs a file: interos models verify --file <path>")
        return 1
    candidate = Path(path)
    if not candidate.exists():
        log_error(f"File not found: {candidate}")
        return 1
    if not MODEL_CATALOGUE_PATH.exists():
        log_error(f"No model catalogue at {MODEL_CATALOGUE_PATH}")
        return 1
    catalogue = json.loads(MODEL_CATALOGUE_PATH.read_text(encoding="utf-8"))
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    size = candidate.stat().st_size
    print(f"\n{candidate}  {size} bytes")
    print(f"  sha256 {digest}")
    matched = False
    for model in catalogue.get("models") or []:
        if model.get("digest") == digest:
            matched = True
            print(f"  the catalogue describes these bytes as {model.get('id')}"
                  f" [{model.get('admission')}]")
            if model.get("refusal_reason"):
                print(f"  reason: {model.get('refusal_reason')}")
    if not matched:
        # WHY this is not an error: a file the catalogue does not describe is
        # a file this platform has no statement about, and saying so is the
        # honest answer. The caller decides whether that is a problem.
        print("  the catalogue describes no model with these bytes")
    print()
    return 0


def cmd_uninstall(args):
    target = args.name
    port = getattr(args, "port", 4300)
    if not _ensure_studio(port):
        return 1
    url = f"http://127.0.0.1:{port}/api/apps/uninstall"
    payload = json.dumps({"app_id": target, "name": target}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("success"):
                log_success(f"Package '{target}' uninstalled.")
                return 0
            else:
                log_error(f"Uninstallation failed: {data.get('error')}")
                if data.get("remedy"):
                    log_error(data["remedy"])
                return 1
    except Exception as e:
        log_error(f"Could not connect to emulator: {e}")
        return 1


def _provision_guest_trust(data, publisher, port):
    """Installs a publisher's public key into the guest's publisher trust store.

    WHY the guest needs this: the OS carries no publisher trust root of its
    own, so a package whose publisher the owner never installed is refused by
    the kernel. The owner of a local device is whoever drives the Studio
    console, and asking to install a package is that owner's decision to
    trust the publisher of it -- the same decision the `trust` command
    records on its own.

    WHY this can fail on a production image: the guest installs the root over
    the COM1 `RAPP_TRUST` verb, which is compiled OUT of production builds
    behind the `debug-control-plane` cargo feature (the console carries no
    CapHandle, so an attacker could otherwise mint their own publisher root).
    Provisioning is a once-only act on a build made with
    INTEROS_DEBUG_CONTROL_PLANE=1; the root is journalled and restored at boot
    by REVOCATION_REGISTRY.seed, so a production image keeps the roots it was
    provisioned with but cannot add new ones from the console.

    Returns (ok, detail) so a caller can report what the guest said.
    """
    if len(data) < 0xB0 or data[:4] != b"RAPP":
        return False, "Invalid RAPP package"
    public_key = data[0x28:0x48].hex()
    url = f"http://127.0.0.1:{port}/api/rapp/trust"
    payload = json.dumps({"public_key": public_key, "publisher": publisher}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return False, str(e)
    if result.get("success"):
        return True, public_key
    return False, result.get("message", result.get("error", "unknown error"))


def cmd_install(args):
    pkg_path = Path(args.package_path)
    if not pkg_path.exists():
        log_error(f"Package file not found: {pkg_path}")
        return 1

    # Verify first
    ver_ret = cmd_verify(args)
    if ver_ret != 0:
        log_error("Package installation aborted due to signature verification failure.")
        return ver_ret

    port = getattr(args, "port", 4300)
    if not _ensure_studio(port):
        return 1
    filename = pkg_path.name
    data = pkg_path.read_bytes()
    publisher = getattr(args, "publisher", "developer")
    trust_ok, trust_detail = _provision_guest_trust(data, publisher, port)
    if not trust_ok:
        log_error(f"The guest does not trust this publisher yet: {trust_detail}")
        log_error("Provisioning installs a publisher trust root over the COM1 RAPP_TRUST")
        log_error("verb, which is compiled OUT of production images (debug-control-plane")
        log_error("OFF). On a production guest 'interos.py trust' cannot mint a new root")
        log_error("either. Build the provisioning image with INTEROS_DEBUG_CONTROL_PLANE=1,")
        log_error(f"run 'interos.py trust {filename}' once, then install. The root is")
        log_error("journalled to persistent storage and restored at boot by")
        log_error("REVOCATION_REGISTRY.seed where the journal is bound; a production image")
        log_error("keeps the roots it was provisioned with but cannot add new ones.")
        return 1
    log(f"Publisher '{publisher}' trusted in the guest trust store: {trust_detail}")
    log(f"Uploading verified package '{filename}' to InterOS Studio (port {port})...")
    url = f"http://127.0.0.1:{port}/api/rapp/install"
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/octet-stream",
            "X-Package-Name": filename
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            log_success(f"Package '{filename}' installed successfully into guest sandbox!")
            return 0
    except Exception as e:
        # A 409 from the Studio API carries the guest's refusal and, for a
        # production image, the remedy (see server._guest_control_plane_reply).
        detail = e
        read = getattr(e, "read", None)
        if callable(read):
            try:
                payload = json.loads(read().decode("utf-8", errors="replace"))
                detail = payload.get("error") or detail
                if payload.get("remedy"):
                    log_error(payload["remedy"])
            except Exception:
                pass
        log_error(f"Installation failed: {detail}")
        return 1


def cmd_trust(args):
    pkg_path = Path(args.package_path)
    if not pkg_path.exists():
        log_error(f"Package file not found: {pkg_path}")
        return 1
    data = pkg_path.read_bytes()
    publisher = getattr(args, "publisher", "developer")
    port = getattr(args, "port", 4300)
    if not _ensure_studio(port):
        return 1
    ok, detail = _provision_guest_trust(data, publisher, port)
    if ok:
        log_success(f"Publisher trust root provisioned in QEMU guest: {detail}")
        return 0
    log_error(f"Guest trust provisioning failed: {detail}")
    log_error("RAPP_TRUST is compiled OUT of production images (debug-control-plane OFF).")
    log_error("To provision a new publisher root, build the image with")
    log_error("INTEROS_DEBUG_CONTROL_PLANE=1 and run this command once; the root is")
    log_error("journalled to persistent storage and restored at boot by")
    log_error("REVOCATION_REGISTRY.seed where the storage journal is bound.")
    return 1


# =============================================================================
# COMMANDS: sign, stop, restart, logs, shell, snapshot, trace
# =============================================================================
def cmd_sign(args):
    """Cryptographically signs an arbitrary file or .rapp with Ed25519."""
    target_path = Path(args.target)
    if not target_path.exists():
        log_error(f"Target file not found: {target_path}")
        return 1

    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        log_error("Python 'cryptography' library required. Run: pip install cryptography")
        return 1

    key_path = Path(args.key) if getattr(args, "key", None) else (PACKAGES_DIR / "developer.key")
    if key_path.exists():
        priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
    else:
        log(f"Generating new developer Ed25519 key at {key_path}...")
        key_path.parent.mkdir(parents=True, exist_ok=True)
        priv_key = ed25519.Ed25519PrivateKey.generate()
        key_path.write_bytes(priv_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        ))

    file_bytes = target_path.read_bytes()
    file_sha = hashlib.sha256(file_bytes).hexdigest()
    sig_bytes = priv_key.sign(file_sha.encode("utf-8"))
    sig_out = target_path.with_suffix(target_path.suffix + ".sig")
    sig_doc = {
        "file": target_path.name,
        "sha256": file_sha,
        "public_key": priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        ).hex(),
        "signature": sig_bytes.hex()
    }
    sig_out.write_text(json.dumps(sig_doc, indent=2), encoding="utf-8")
    log_success(f"Signature written to {sig_out}")
    log(f"  • SHA-256: {file_sha}")
    log(f"  • Ed25519: {sig_bytes.hex()[:24]}...")
    return 0


def cmd_stop(args):
    """Stops the running QEMU microkernel instance."""
    port = getattr(args, "port", 4300)
    url = f"http://127.0.0.1:{port}/api/qemu/stop"
    log(f"Sending stop signal to QEMU via Studio (port {port})...")
    try:
        req = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("success"):
                log_success("QEMU microkernel process terminated successfully.")
                return 0
    except Exception as e:
        log_warn(f"Studio API unreachable ({e}). QEMU process must be stopped via its owning session.")
        return 1
    return 1


def cmd_restart(args):
    """Triggers hardware reset or warm restart of the microkernel."""
    port = getattr(args, "port", 4300)
    url = f"http://127.0.0.1:{port}/api/qemu/reset"
    log(f"Dispatching hardware reset signal to QEMU (port {port})...")
    try:
        req = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            log_success("System reset signal acknowledged by QEMU microkernel.")
            return 0
    except Exception as e:
        log_error(f"Failed to reset: {e}")
        return 1


def cmd_logs(args):
    """Displays or follows live serial UART logs."""
    port = getattr(args, "port", 4300)
    follow = getattr(args, "follow", False)
    after = 0
    log("Connecting to live serial log stream...")
    try:
        while True:
            url = f"http://127.0.0.1:{port}/api/serial?after={after}"
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    lines = data.get("lines", [])
                    for l in lines:
                        print(l)
                    after = data.get("next_index", after + len(lines))
            except Exception:
                pass
            if not follow:
                break
            time.sleep(0.5)
        return 0
    except KeyboardInterrupt:
        return 0


def cmd_shell(args):
    """Opens an interactive serial shell session to the microkernel."""
    port = getattr(args, "port", 4301)
    host = "127.0.0.1"
    log(f"Connecting to guest serial UART at {host}:{port}...")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((host, port))
            log_success("Connected to InterOS Serial UART. Press Ctrl+C to exit.")
            s.setblocking(False)
            while True:
                try:
                    data = s.recv(1024)
                    if data:
                        sys.stdout.write(data.decode("utf-8", errors="replace"))
                        sys.stdout.flush()
                except BlockingIOError:
                    pass
                time.sleep(0.05)
    except ConnectionRefusedError:
        log_error(f"Cannot connect to serial console at {host}:{port}. Is QEMU running with serial TCP active?")
        return 1
    except KeyboardInterrupt:
        print("\n[Shell disconnected]")
        return 0


def cmd_snapshot(args):
    """Manages QEMU snapshots (save, load, list)."""
    port = getattr(args, "port", 4300)
    action = getattr(args, "action", "list")
    name = getattr(args, "name", "snap1")
    url = f"http://127.0.0.1:{port}/api/qemu/snapshot"
    log(f"Dispatching snapshot action '{action}' (name='{name}')...")
    payload = json.dumps({"action": action, "name": name}).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            out = data.get("output", "")
            if out:
                print(out)
            log_success(f"Snapshot operation '{action}' completed.")
            return 0
    except Exception as e:
        log_error(f"Snapshot command failed: {e}")
        return 1


def cmd_trace(args):
    """Queries and displays live guest telemetry and execution trace."""
    port = getattr(args, "port", 4300)
    url = f"http://127.0.0.1:{port}/api/qemu/telemetry"
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print("================================================================")
            print("  InterOS Guest Execution Trace & Telemetry")
            print("================================================================")
            print(f"Status:      {data.get('status')} (Mode: {data.get('mode')})")
            print(f"QEMU Alive:  {data.get('qemu_alive')}")
            cpu = data.get("cpu", {})
            print(f"CPU Arch:    {cpu.get('arch')} (Thread: {cpu.get('thread_id')}, Halted: {cpu.get('halted')})")
            print(f"RIP/PC:      {cpu.get('rip')}")
            regs = cpu.get("registers", {})
            if regs:
                print("\nRegisters:")
                for k, v in sorted(regs.items()):
                    print(f"  {k:8s} = {v}")
            else:
                print("\nRegisters:   (Offline / Standby)")
            print("================================================================")
            return 0
    except Exception as e:
        log_error(f"Could not connect to Studio telemetry API: {e}")
        return 1


def cmd_provision(args):
    """Fetch an external test artifact once and verify it fail-closed.

    Normal unit/contract runs never touch the network; this is the explicit,
    cross-platform provisioning step (replaces platform-specific scripts).
    """
    import provisioning

    if args.artifact == "android-apk":
        path = provisioning.provision_android_apk()
        return 0 if path.is_file() else 1
    log_error(f"Unknown artifact: {args.artifact}")
    return 1


def main():
    parser = argparse.ArgumentParser(
        description="InterOS Core Developer CLI (interos)",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # doctor
    p_doc = subparsers.add_parser("doctor", help="Inspect and validate development environment")
    p_doc.add_argument("--port", type=int, default=4300, help="Device Studio port")
    p_doc.set_defaults(func=cmd_doctor)

    # build
    p_bld = subparsers.add_parser("build", help="Build the canonical QEMU demo, kernels, or an application")
    p_bld.add_argument("name", nargs="?", default="all", help="demo/qemu, architecture, app name, or aarch64-bootimg")
    p_bld.add_argument("--target", default=None, help="Target architecture or triple")
    p_bld.add_argument("--arch", default=None, help="Application Rust target triple")
    p_bld.add_argument(
        "--dtb",
        default=None,
        help="Board device tree blob for 'build aarch64-bootimg'; the board's own DTB, not a placeholder",
    )
    p_bld.add_argument(
        "--ramdisk",
        default=None,
        help="cpio ramdisk for 'build aarch64-bootimg'; a real archive, not a placeholder",
    )
    p_bld.add_argument(
        "--output",
        default=None,
        help="Output path for 'build aarch64-bootimg' (default target/boot.img)",
    )
    p_bld.set_defaults(func=cmd_build)

    # test
    p_tst = subparsers.add_parser("test", help="Execute automated test suite across targets")
    p_tst.add_argument("--target", choices=list(TEST_TARGETS), default="all", help="Select a specific local test suite")
    p_tst.set_defaults(func=cmd_test)

    # new
    p_new = subparsers.add_parser("new", help="Scaffold a new .rapp project")
    p_new.add_argument("name", help="App name")
    p_new.add_argument("--template", choices=list(TEMPLATES.keys()), default="basic", help="App template")
    p_new.set_defaults(func=cmd_new)

    # package (pack)
    p_pack = subparsers.add_parser("package", aliases=["pack"], help="Bundle and sign app into .rapp package")
    p_pack.add_argument("name", help="App name")
    p_pack.add_argument("--output", help="Output file path (default: dist/<name>.rapp)")
    p_pack.add_argument("--arch", choices=["x86_64", "aarch64", "riscv64"], default=None, help="RAPP target architecture")
    p_pack.set_defaults(func=cmd_pack)

    # package-v5
    p_pack5 = subparsers.add_parser(
        "package-v5",
        help="Bundle and sign an app into a hybrid-signed (Ed25519 + ML-DSA-65) RAPP v5 package")
    p_pack5.add_argument("name", nargs="?", default=None, help="App name under apps/")
    p_pack5.add_argument("--output", help="Output file path (default: dist/<name>.rapp)")
    p_pack5.add_argument("--arch", choices=["x86_64", "aarch64", "riscv64"], default=None, help="RAPP target architecture")
    p_pack5.add_argument("--manifest", help="Manifest JSON to package (default: apps/<name>/manifest.json)")
    p_pack5.add_argument("--payload", help="ELF payload to package (default: apps/<name>/bin/<entrypoint>.elf)")
    p_pack5.add_argument("--ed-key", help="Path to the Ed25519 signing key")
    p_pack5.add_argument("--pq-key", help="Path to the ML-DSA-65 signing key (32-byte seed)")
    p_pack5.add_argument("--trust-root", help="Path for the ML-DSA-65 public key the device installs")
    p_pack5.add_argument("--publisher", default="developer", help="Publisher label the device stores with the root")
    p_pack5.set_defaults(func=cmd_package_v5)

    # verify
    p_ver = subparsers.add_parser("verify", help="Cryptographically verify a .rapp package")
    p_ver.add_argument("package_path", help="Path to .rapp package")
    p_ver.add_argument("--pq-root", help="ML-DSA-65 public key (raw bytes) to check a v5 envelope against")
    p_ver.set_defaults(func=cmd_verify)

    # provision
    p_prov = subparsers.add_parser("provision", help="Provision an external test artifact (one-time, network required)")
    p_prov.add_argument("artifact", choices=["android-apk"], help="External artifact to provision")
    p_prov.set_defaults(func=cmd_provision)

    # contracts
    p_contracts = subparsers.add_parser("contracts", help="Run fast static system contract checks")
    p_contracts.set_defaults(func=cmd_contracts)

    # runtime-smoke: real QEMU boot gate for the release checklist
    p_smoke = subparsers.add_parser(
        "runtime-smoke",
        help="Quick QEMU boot gate: real boot via tests/verify_x86_boot.py, reports exit code")
    p_smoke.add_argument("--target", default="x86_64", help="Arch to smoke-boot (default x86_64)")
    p_smoke.set_defaults(func=cmd_runtime_smoke)

    # reality
    p_real = subparsers.add_parser("reality", help="Report implementation and hardware verification reality")
    p_real.set_defaults(func=cmd_reality)

    # devices
    p_dev = subparsers.add_parser("devices", help="List supported target device profiles")
    p_dev.set_defaults(func=cmd_devices)

    # inspect
    p_insp = subparsers.add_parser("inspect", help="Inspect .rapp package or running Studio state")
    p_insp.add_argument("target", nargs="?", default="", help="Package path or target")
    p_insp.add_argument("--port", type=int, default=4300, help="Studio port")
    p_insp.set_defaults(func=cmd_inspect)

    # run
    p_run = subparsers.add_parser("run", help="Build and launch the canonical QEMU demo or deploy an application")
    p_run.add_argument("name", help="demo/qemu or app name")
    p_run.add_argument("--target", default="x86_64-unknown-none", help="Application target triple")
    p_run.add_argument("--port", type=int, default=4300, help="Studio port")
    p_run.set_defaults(func=cmd_run)

    # list
    p_lst = subparsers.add_parser("list", help="List installed packages on emulator")
    p_lst.add_argument("--port", type=int, default=4300, help="Studio port")
    p_lst.set_defaults(func=cmd_list)

    # models
    p_models = subparsers.add_parser(
        "models",
        help="Report the models the device knows about, the ones it holds, and the published catalogue")
    p_models.add_argument(
        "action", nargs="?", default="list",
        help=("list (the device's own registry), catalogue (what the platform published), "
              "verify (a local file), ask (the device's own answer), install, uninstall, "
              "load, unload (the device performs the verb)"))
    p_models.add_argument("--file", default=None, help="The model file to check against the catalogue")
    p_models.add_argument("--model", default=None, help="The model identifier the verb names")
    p_models.add_argument("--port", type=int, default=4300, help="Studio port")
    p_models.set_defaults(func=cmd_models)

    # trust
    p_trust = subparsers.add_parser("trust", help="Explicitly provision an RAPP publisher key into the live QEMU developer guest")
    p_trust.add_argument("package_path", help="RAPP package whose publisher key should be trusted")
    p_trust.add_argument("--publisher", default="developer", help="Publisher label stored with the trust root")
    p_trust.add_argument("--port", type=int, default=4300, help="Studio port")
    p_trust.set_defaults(func=cmd_trust)

    # install
    p_inst = subparsers.add_parser("install", help="Verify and install package onto emulator")
    p_inst.add_argument("package_path", help="Path to package")
    p_inst.add_argument("--publisher", default="developer", help="Publisher label stored with the trust root")
    p_inst.add_argument("--pq-root", help="ML-DSA-65 public key (raw bytes) to check a v5 envelope against")
    p_inst.add_argument("--port", type=int, default=4300, help="Studio port")
    p_inst.set_defaults(func=cmd_install)

    # uninstall
    p_un = subparsers.add_parser("uninstall", help="Uninstall package from emulator")
    p_un.add_argument("name", help="App ID or name")
    p_un.add_argument("--port", type=int, default=4300, help="Studio port")
    p_un.set_defaults(func=cmd_uninstall)

    # sign
    p_sgn = subparsers.add_parser("sign", help="Sign a file or package with Ed25519")
    p_sgn.add_argument("target", help="File or package to sign")
    p_sgn.add_argument("--key", help="Path to Ed25519 private key")
    p_sgn.set_defaults(func=cmd_sign)

    # stop
    p_stp = subparsers.add_parser("stop", help="Stop running QEMU microkernel")
    p_stp.add_argument("--port", type=int, default=4300, help="Studio port")
    p_stp.set_defaults(func=cmd_stop)

    # restart
    p_rst = subparsers.add_parser("restart", help="Reset/restart QEMU microkernel")
    p_rst.add_argument("--port", type=int, default=4300, help="Studio port")
    p_rst.set_defaults(func=cmd_restart)

    # logs
    p_log = subparsers.add_parser("logs", help="Display or follow live serial UART logs")
    p_log.add_argument("--port", type=int, default=4300, help="Studio port")
    p_log.add_argument("-f", "--follow", action="store_true", help="Follow log stream continuously")
    p_log.set_defaults(func=cmd_logs)

    # shell
    p_shl = subparsers.add_parser("shell", help="Connect to microkernel serial UART console")
    p_shl.add_argument("--port", type=int, default=4301, help="Serial TCP port")
    p_shl.set_defaults(func=cmd_shell)

    # snapshot
    p_snp = subparsers.add_parser("snapshot", help="Manage QEMU snapshots (save, load, list)")
    p_snp.add_argument("--action", choices=["save", "load", "list", "delete"], default="list", help="Action")
    p_snp.add_argument("--name", default="snap1", help="Snapshot name")
    p_snp.add_argument("--port", type=int, default=4300, help="Studio port")
    p_snp.set_defaults(func=cmd_snapshot)

    # trace
    p_trc = subparsers.add_parser("trace", help="Display real-time CPU registers and guest telemetry")
    p_trc.add_argument("--port", type=int, default=4300, help="Studio port")
    p_trc.set_defaults(func=cmd_trace)

    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
