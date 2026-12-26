# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Production-exclusion contract for the AArch64 / RISC-V fault seam and the
debug-control-plane package upload/install console verbs (and the x86 fault seam).

WHY this suite exists alongside tests/test_serial_debug_production_exclusion.py:
that suite proves the x86 serial trust/panic/stage verbs are compiled out of a
default image. It does NOT cover the crash-window fault seam (`package::fault`)
or the AArch64 / RISC-V console install verbs added in e1639124 / 72a36075
(`RAPP_BEGIN` / `RAPP_CHUNK` / `RAPP_COMMIT` / `RAPP_FAULT_SEAM` /
`RAPP_FAULT_INSTALL` / `RAPP_LAUNCH`). Those verbs drive the real
syscall-27 install transaction over the unauthenticated COM1/PL011 console and
can pin a deterministic crash window, so a production image must not carry them
and must not carry the fault-seam halt point at all.

The contract is proven in the same three layers, mirroring the x86 suite:

  1. Source contract -- `debug-control-plane` is declared but OFF by default in
     every architecture's Cargo.toml; the `package::fault` module and every
     gated console handler sit behind `#[cfg(feature = "debug-control-plane")]`
     (with a `#[cfg(not(...))]` production-refusal arm that names the feature).

  2. Binary contract (the load-bearing, non-vacuous proof) -- the PRODUCTION
     artifact of each architecture is scanned for ABSENCE of the gated handlers'
     reply markers, AND the DEBUG-CP artifact of the same architecture is
     scanned for PRESENCE of those same markers. The presence half is what makes
     the check non-vacuous: a marker the debug build contains must be absent from
     production. A binary scan that is skipped, that scans only source, or that
     scans for verb literals the optimizer folds away, proves nothing.

  3. Packer contract -- tools/interos.py routes production and debug-cp builds to
     SEPARATE target dirs / image paths and records the feature in the image's
     provenance sidecar, so the packer cannot silently substitute a debug artifact
     for a production one.

WHY reply markers and not verb literals: the release optimizer folds the
`eq_ignore_ascii_case("VERB")` comparison literals into code, so a bare verb name
(RAPP_FAULT_SEAM, RAPP_COMMIT, ...) is absent even in a feature-on build and
scanning for it is vacuous. The handlers' reply format strings survive in .rodata
and are emitted ONLY when the gated handler is compiled in. Verified
comparatively on the built artifacts of this tree: every marker in
COMMON_DEBUG_MARKERS / ARCH_UPLOAD_MARKERS is PRESENT in the matching debug-cp
artifact and ABSENT in the matching production artifact.

ARCH ASYMMETRY (documented, not a defect of this suite): on AArch64 and RISC-V
the whole upload/install family (`RAPP_BEGIN` / `RAPP_CHUNK` / `RAPP_COMMIT` /
`RAPP_LAUNCH`) is compiled out of production. On x86 only the install/fault half
(`RAPP_COMMIT`, `RAPP_FAULT_SEAM`, `RAPP_FAULT_INSTALL`, `RAPP_STAGE*`,
`RAPP_TRUST`, `RAPP_UNINSTALL`) is gated; `RAPP_BEGIN` / `RAPP_CHUNK` merely
accumulate a RAM transfer buffer and `RAPP_LAUNCH` launches an already-verified
package, so their reply markers (`[RAPP_HOST] READY package=`,
`[RAPP_HOST] CHUNK offset=`, `[RAPP_HOST] LAUNCHED`) are present in an x86
production image BY DESIGN. This suite therefore scans x86 only for the markers
that are gated on x86 (the fault seam, install commit, trust), and scans
AArch64 / RISC-V for the full family.
"""

from pathlib import Path
import json
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]

FEATURE = "debug-control-plane"
CFG_GATE = '#[cfg(feature = "debug-control-plane")]'
CFG_NOT_GATE = '#[cfg(not(feature = "debug-control-plane"))]'

# ---------------------------------------------------------------------------
# Source layout per architecture
# ---------------------------------------------------------------------------
ARCH_SOURCES = {
    "x86": {
        "cargo_toml": ROOT / "kernel" / "Cargo.toml",
        "package_mod": ROOT / "kernel" / "src" / "package" / "mod.rs",
        "console": ROOT / "kernel" / "src" / "serial.rs",
        "syscall": ROOT / "kernel" / "src" / "syscall" / "mod.rs",
    },
    "aarch64": {
        "cargo_toml": ROOT / "kernel-aarch64" / "Cargo.toml",
        "package_mod": ROOT / "kernel-aarch64" / "src" / "package.rs",
        "console": ROOT / "kernel-aarch64" / "src" / "input_queue.rs",
        "syscall": None,
    },
    "riscv64": {
        "cargo_toml": ROOT / "kernel-riscv64" / "Cargo.toml",
        "package_mod": ROOT / "kernel-riscv64" / "src" / "package.rs",
        "console": ROOT / "kernel-riscv64" / "src" / "input_queue.rs",
        "syscall": None,
    },
}

# ---------------------------------------------------------------------------
# Built artifacts. Production first, then the debug-control-plane twin of the
# SAME architecture. The binary scan needs BOTH: absence in production proves the
# exclusion, presence in debug-cp proves the scan is not vacuous.
# ---------------------------------------------------------------------------
PRODUCTION_ARTIFACTS = {
    "x86": (
        ROOT / "target" / "inter-os-bios.img",
        ROOT / "target" / "x86_64-unknown-none" / "release" / "kernel",
        ROOT / "kernel" / "target" / "x86_64-unknown-none" / "release" / "kernel",
    ),
    "aarch64": (
        ROOT / "target" / "kernel-aarch64.img",
        ROOT / "kernel-aarch64" / "target" / "aarch64-unknown-none" / "debug" / "kernel-aarch64",
    ),
    "riscv64": (
        ROOT / "kernel-riscv64" / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64",
        ROOT / "target" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64",
    ),
}

DEBUG_CP_ARTIFACTS = {
    "x86": (
        ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img",
        ROOT / "target" / "kernel-debug-cp" / "x86_64-unknown-none" / "release" / "kernel",
    ),
    "aarch64": (
        ROOT / "target" / "verify" / "e2e_acceptance" / "kernel-aarch64-debugcp.img",
        ROOT / "target" / "kernel-aarch64-debugcp" / "aarch64-unknown-none" / "debug" / "kernel-aarch64",
    ),
    "riscv64": (
        ROOT / "target" / "kernel-riscv64-debugcp" / "riscv64gc-unknown-none-elf" / "debug" / "kernel-riscv64",
    ),
}

# ---------------------------------------------------------------------------
# Binary markers. These are reply format strings emitted ONLY by the
# cfg(feature = "debug-control-plane")-gated handlers / fault module. They survive
# in .rodata; the bare verb literals do not.
# ---------------------------------------------------------------------------

# The fault seam (package::fault) and the install-commit / trust replies: gated on
# ALL THREE architectures, so they are absent from every production artifact and
# present in every debug-cp artifact.
COMMON_DEBUG_MARKERS = (
    "[RAPP_FAULT] HALT_AT_STAGE_COMMIT",
    "[RAPP_FAULT] SEAM ARMED",
    "[RAPP_FAULT] SEAM DISARMED",
    "[RAPP_FAULT] INSTALL COMMITTED",
    "[RAPP_FAULT] INSTALL FAILED",
    "[RAPP_HOST] INSTALLED",
    "[RAPP_HOST] TRUSTED",
)

# The upload/launch replies: gated on AArch64 and RISC-V ONLY. On x86 these three
# verbs are not gated (see the module docstring), so they are present in an x86
# production image by design and must NOT be scanned for absence there.
ARCH_UPLOAD_MARKERS = (
    "[RAPP_HOST] READY package=",
    "[RAPP_HOST] CHUNK offset=",
    "[RAPP_HOST] LAUNCHED",
)

# Production refusal replies: a production image refuses each gated verb BY NAME
# and the refusal must name the feature it needs. These MUST be present in a
# production artifact -- their absence would mean the verb is silently ignored or,
# worse, that the refusal path was compiled out too.
ARCH_REFUSAL_MARKERS = (
    "[RAPP_HOST] REJECT production package upload requires the debug-control-plane feature",
    "[RAPP_HOST] REJECT production chunk upload requires the debug-control-plane feature",
    "[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature",
    "[RAPP_FAULT] REJECT production fault seam requires the debug-control-plane feature",
    "[RAPP_FAULT] REJECT production fault install requires the debug-control-plane feature",
    "[RAPP_HOST] REJECT production launch verb requires the debug-control-plane feature",
    "[RAPP_HOST] REJECT production trust provisioning requires the debug-control-plane feature",
    "[PUBLISHER] REJECT production revocation requires the debug-control-plane feature",
)

# x86 production carries only the refusals for the verbs it actually gates. The
# upload/launch/trust-provisioning/revocation refusals above belong to the arch
# kernels; x86 refuses the legacy commit and the two fault verbs by name.
X86_REFUSAL_MARKERS = (
    "[RAPP_HOST] REJECT legacy commit: production install control requires the debug-control-plane feature",
    "[RAPP_FAULT] REJECT production fault seam requires the debug-control-plane feature",
    "[RAPP_FAULT] REJECT production fault install requires the debug-control-plane feature",
)

# The marker set each architecture's production image must be ABSENT of and its
# debug-cp twin must be PRESENT of.
ARCH_DEBUG_MARKERS = {
    "x86": COMMON_DEBUG_MARKERS,
    "aarch64": COMMON_DEBUG_MARKERS + ARCH_UPLOAD_MARKERS,
    "riscv64": COMMON_DEBUG_MARKERS + ARCH_UPLOAD_MARKERS,
}

ARCH_REFUSALS = {
    "x86": X86_REFUSAL_MARKERS,
    "aarch64": ARCH_REFUSAL_MARKERS,
    "riscv64": ARCH_REFUSAL_MARKERS,
}

# The gated console verbs and the handler that serves each, per architecture.
# Three gating shapes exist in this tree:
#   "gate_above"   -- x86: the cfg gate sits directly above `if verb.eq_...(...)`,
#                     with one debug arm and one production-refusal arm.
#   "dispatch"     -- AArch64: the dispatch arm is `} else if verb.eq_...(...) {`
#                     and carries BOTH cfg arms inside its block (refusal + handler).
#   "fn"           -- AArch64/RISC-V: the verb delegates to a handler function whose
#                     body carries both cfg arms.
GATED_HANDLERS = {
    "x86": {
        "RAPP_FAULT_SEAM": ("gate_above", None, "production fault seam requires the debug-control-plane feature"),
        "RAPP_FAULT_INSTALL": ("gate_above", None, "production fault install requires the debug-control-plane feature"),
    },
    "aarch64": {
        "RAPP_BEGIN": ("dispatch", None, "production package upload requires the debug-control-plane feature"),
        "RAPP_CHUNK": ("dispatch", None, "production chunk upload requires the debug-control-plane feature"),
        "RAPP_COMMIT": ("dispatch", None, "production install control requires the debug-control-plane feature"),
        "RAPP_FAULT_SEAM": ("fn", "handle_rapp_fault_seam", "production fault seam requires the debug-control-plane feature"),
        "RAPP_FAULT_INSTALL": ("fn", "handle_rapp_fault_install", "production fault install requires the debug-control-plane feature"),
        "RAPP_LAUNCH": ("fn", "handle_rapp_launch", "production launch verb requires the debug-control-plane feature"),
        "RAPP_TRUST": ("fn", "handle_rapp_trust", "production trust provisioning requires the debug-control-plane feature"),
        "PUBLISHER_REVOKE": ("fn", "handle_publisher_revoke", "production revocation requires the debug-control-plane feature"),
    },
    "riscv64": {
        "RAPP_BEGIN": ("fn", "handle_rapp_begin", "production package upload requires the debug-control-plane feature"),
        "RAPP_CHUNK": ("fn", "handle_rapp_chunk", "production chunk upload requires the debug-control-plane feature"),
        "RAPP_COMMIT": ("fn", "handle_rapp_commit", "production install control requires the debug-control-plane feature"),
        "RAPP_FAULT_SEAM": ("fn", "handle_rapp_fault_seam", "production fault seam requires the debug-control-plane feature"),
        "RAPP_FAULT_INSTALL": ("fn", "handle_rapp_fault_install", "production fault install requires the debug-control-plane feature"),
        "RAPP_LAUNCH": ("fn", "handle_rapp_launch", "production launch verb requires the debug-control-plane feature"),
        "RAPP_TRUST": ("fn", "handle_rapp_trust", "production trust provisioning requires the debug-control-plane feature"),
        "PUBLISHER_REVOKE": ("fn", "handle_publisher_revoke", "production revocation requires the debug-control-plane feature"),
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _features_block(text: str) -> str:
    """The body of the [features] table in a Cargo.toml."""
    match = re.search(r"^\[features\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert match, "Cargo.toml has no [features] table"
    return match.group(1)


def _fn_body(lines, fn_name: str):
    """The lines of a top-level `fn fn_name(...) { ... }` body.

    Extracted from the signature line to the function's closing brace at column
    0. The gated handlers are simple top-level functions with no nested `fn`, so
    the first column-0 `}` after the signature ends the body.
    """
    start = next(
        (i for i, l in enumerate(lines) if re.search(rf"\bfn\s+{re.escape(fn_name)}\b", l)),
        None,
    )
    assert start is not None, f"handler function {fn_name!r} not found"
    for j in range(start + 1, len(lines)):
        if lines[j].rstrip() == "}":
            return lines[start:j + 1]
    return lines[start:]


def _gate_lines_for_verb(lines, verb: str):
    """Every attribute line that guards an `if verb.eq_ignore_ascii_case(...)` arm.

    A gated verb has two arms (a `#[cfg(feature = ...)]` debug arm and a
    `#[cfg(not(feature = ...))]` production-refusal arm), so this collects the gate
    above each occurrence. Walking back over comments/blank lines means an
    explanatory comment block above a gate does not hide a missing gate.
    """
    gates = []
    for i, line in enumerate(lines):
        if f'eq_ignore_ascii_case("{verb}")' not in line:
            continue
        if not line.lstrip().startswith("if "):
            continue
        j = i - 1
        while j >= 0:
            stripped = lines[j].strip()
            if stripped == "" or stripped.startswith("//"):
                j -= 1
                continue
            break
        assert j >= 0, f"no attribute line above the {verb} handler"
        gates.append(lines[j].strip())
    assert gates, f"handler for verb {verb!r} not found"
    return gates


def _dispatch_window_gates(lines, verb: str):
    """The cfg arms inside an AArch64 `} else if verb.eq_...(...) {` dispatch block.

    AArch64 gates the upload verbs inline at the dispatch: the block carries a
    `#[cfg(not(...))]` refusal and a `#[cfg(feature = ...)]` handler call. The
    block is short (refusal kprintln + handler call), so a fixed forward window
    from the dispatch line captures both arms without bleeding into the next verb.
    """
    idx = next(
        (i for i, l in enumerate(lines) if f'eq_ignore_ascii_case("{verb}")' in l),
        None,
    )
    assert idx is not None, f"dispatch arm for verb {verb!r} not found"
    window = "\n".join(lines[idx:idx + 7])
    return window


def _first_artifact(candidates):
    """The first existing candidate path, or None."""
    return next((p for p in candidates if p.is_file()), None)


def _require_artifact(candidates, arch: str, kind: str):
    """An existing artifact, or a loud FAIL naming the build command.

    A missing artifact is a FAILURE, never a skip: a binary scan that does not run
    proves nothing, and a skipped scan is not a pass.
    """
    path = _first_artifact(candidates)
    if path is None:
        build = {
            ("x86", "production"): "python tools/interos.py build demo",
            ("aarch64", "production"): "python tools/interos.py build --target aarch64",
            ("riscv64", "production"): "python tools/interos.py build --target riscv64",
            ("x86", "debugcp"): "INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build acceptance_dev",
            ("aarch64", "debugcp"): "INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build --target aarch64",
            ("riscv64", "debugcp"): "INTEROS_DEBUG_CONTROL_PLANE=1 python tools/interos.py build --target riscv64",
        }[(arch, kind)]
        pytest.fail(
            f"LOUD FAIL (NOT A PASS): no {arch} {kind} artifact at any of "
            f"{[str(c) for c in candidates]}. Build it with `{build}` and re-run. "
            "A skipped or vacuous binary scan is a failure, not a pass."
        )
    return path


# ---------------------------------------------------------------------------
# Layer 1 -- source / config contract (always runs, always passes on a correct tree)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("arch", ("x86", "aarch64", "riscv64"))
def test_feature_is_declared_but_off_by_default(arch):
    """`debug-control-plane` is declared in the arch's [features] and is NOT in the
    default set, so a plain `cargo build` of that arch compiles the fault seam and
    the gated console verbs out."""
    cargo = ARCH_SOURCES[arch]["cargo_toml"]
    assert cargo.is_file(), f"{cargo} not found"
    block = _features_block(cargo.read_text(encoding="utf-8"))
    assert re.search(rf"^\s*{re.escape(FEATURE)}\s*=", block, re.M), (
        f"{FEATURE} is not declared in {cargo.name} [features]"
    )
    default = re.search(r"^\s*default\s*=\s*\[(.*?)\]", block, re.M | re.S)
    if default is None:
        # The arch crates declare no `default` key at all, which means an empty
        # default feature set: `debug-control-plane` is off unless a build opts in
        # explicitly with --features. That is the same guarantee the x86
        # `default = []` line gives. Assert no other manifest key turns it on.
        assert not re.search(
            rf"^\s*default\s*=\s*\[[^\]]*{re.escape(FEATURE)}", block, re.M
        ), f"{cargo.name} enables {FEATURE} in a default list"
    else:
        assert FEATURE not in default.group(1), (
            f"{FEATURE} is enabled by default in {cargo.name}; production images "
            "would ship the fault seam and the gated console verbs"
        )


@pytest.mark.parametrize("arch", ("x86", "aarch64", "riscv64"))
def test_fault_module_is_cfg_gated(arch):
    """The `package::fault` module -- the crash-window halt point -- is declared
    behind the feature gate, so a production image does not carry the module at
    all (the seam flag, the drain loop and the HALT_AT_STAGE_COMMIT marker do not
    exist there)."""
    mod = ARCH_SOURCES[arch]["package_mod"]
    assert mod.is_file(), f"{mod} not found"
    lines = mod.read_text(encoding="utf-8").splitlines()
    idx = next((i for i, l in enumerate(lines) if re.search(r"\bpub\s+mod\s+fault\b", l)), None)
    assert idx is not None, f"no `pub mod fault;` declaration in {mod.name}"
    j = idx - 1
    while j >= 0:
        stripped = lines[j].strip()
        if stripped == "" or stripped.startswith("//"):
            j -= 1
            continue
        break
    assert j >= 0, f"no attribute line above `pub mod fault;` in {mod.name}"
    assert lines[j].strip() == CFG_GATE, (
        f"{mod.name}: `pub mod fault;` is not compiled out of production builds: "
        f"the line above it is {lines[j].strip()!r}, expected {CFG_GATE!r}"
    )


def test_x86_seam_call_site_is_cfg_gated():
    """The single call to the fault seam inside the syscall-27 transaction is
    itself feature-gated, so even the call site does not exist in a production
    x86 image."""
    syscall = ARCH_SOURCES["x86"]["syscall"]
    assert syscall is not None and syscall.is_file()
    lines = syscall.read_text(encoding="utf-8").splitlines()
    idx = next(
        (i for i, l in enumerate(lines) if "maybe_halt_after_stage_commit" in l),
        None,
    )
    assert idx is not None, "no maybe_halt_after_stage_commit call site in syscall/mod.rs"
    j = idx - 1
    while j >= 0:
        stripped = lines[j].strip()
        if stripped == "" or stripped.startswith("//"):
            j -= 1
            continue
        break
    assert j >= 0, "no attribute line above the fault-seam call site"
    assert lines[j].strip() == CFG_GATE, (
        f"the fault-seam call site is not gated: the line above it is "
        f"{lines[j].strip()!r}, expected {CFG_GATE!r}"
    )


@pytest.mark.parametrize("arch", ("x86", "aarch64", "riscv64"))
def test_gated_console_verbs_have_feature_gate_and_refusal_arm(arch):
    """Every gated console verb has BOTH a `#[cfg(feature = ...)]` debug arm and a
    `#[cfg(not(feature = ...))]` production-refusal arm that names the feature, and
    the refusal string is present in the source.

    x86 gates inline at the dispatch (`if verb.eq_ignore_ascii_case(...)` with the
    cfg directly above); AArch64 / RISC-V gate inside the handler function body.
    Both shapes are checked so a missing gate is caught before any build.
    """
    console = ARCH_SOURCES[arch]["console"]
    assert console.is_file(), f"{console} not found"
    lines = console.read_text(encoding="utf-8").splitlines()
    text = "\n".join(lines)
    for verb, (kind, fn_name, refusal) in GATED_HANDLERS[arch].items():
        if kind == "gate_above":
            gates = _gate_lines_for_verb(lines, verb)
            assert CFG_GATE in gates, (
                f"{arch} {verb}: no {CFG_GATE} arm at the dispatch"
            )
            assert CFG_NOT_GATE in gates, (
                f"{arch} {verb}: no {CFG_NOT_GATE} production-refusal arm at the "
                "dispatch -- a production image would accept the verb silently"
            )
        elif kind == "dispatch":
            window = _dispatch_window_gates(lines, verb)
            assert CFG_NOT_GATE in window, (
                f"{arch} {verb}: no {CFG_NOT_GATE} production-refusal arm inside the "
                "dispatch block -- a production image would accept the verb silently"
            )
            assert CFG_GATE in window, (
                f"{arch} {verb}: no {CFG_GATE} debug arm inside the dispatch block"
            )
        else:  # "fn"
            body = "\n".join(_fn_body(lines, fn_name))
            assert CFG_NOT_GATE in body, (
                f"{arch} {verb} ({fn_name}): no {CFG_NOT_GATE} production-refusal "
                "arm in the handler body"
            )
            assert CFG_GATE in body, (
                f"{arch} {verb} ({fn_name}): no {CFG_GATE} debug arm in the handler body"
            )
        # The refusal must name the feature it needs, somewhere in the console source.
        assert refusal in text, (
            f"{arch} {verb}: the production refusal does not contain "
            f"{refusal!r}; the guest would have to guess why the verb was refused"
        )


# ---------------------------------------------------------------------------
# Layer 2 -- binary contract (non-vacuous: absence in production + presence in debug-cp)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("arch", ("x86", "aarch64", "riscv64"))
def test_production_excludes_debug_markers_and_debugcp_contains_them(arch):
    """The load-bearing proof, per architecture:

      * the PRODUCTION artifact contains NONE of the arch's gated debug reply
        markers (the fault seam, the install-commit/trust replies and -- on
        AArch64/RISC-V -- the upload/launch replies), and
      * the DEBUG-CP artifact of the same architecture contains ALL of them.

    The presence half is non-vacuity: a marker the debug build carries must be
    absent from production. If the debug-cp artifact did not contain a marker, the
    absence check in production would prove nothing.
    """
    prod = _require_artifact(PRODUCTION_ARTIFACTS[arch], arch, "production")
    dbg = _require_artifact(DEBUG_CP_ARTIFACTS[arch], arch, "debugcp")
    markers = ARCH_DEBUG_MARKERS[arch]

    prod_data = prod.read_bytes()
    dbg_data = dbg.read_bytes()

    leaked = [m for m in markers if m.encode("ascii") in prod_data]
    assert not leaked, (
        f"{arch} production artifact {prod} still contains gated debug-control-plane "
        f"reply markers {leaked}. The fault seam / upload-install handlers were not "
        "compiled out (feature ON, or a stale/debug image at a production path). "
        "Rebuild production with the feature OFF (the default) and re-run."
    )

    missing = [m for m in markers if m.encode("ascii") not in dbg_data]
    assert not missing, (
        f"{arch} debug-cp artifact {dbg} is MISSING the debug markers {missing} that "
        "the production-exclusion check relies on for non-vacuity. The debug-cp build "
        "was not compiled with --features debug-control-plane, or it is stale. "
        "Rebuild it with INTEROS_DEBUG_CONTROL_PLANE=1 and re-run."
    )


@pytest.mark.parametrize("arch", ("x86", "aarch64", "riscv64"))
def test_production_keeps_named_refusals(arch):
    """A production image refuses each gated verb BY NAME and the refusal names the
    feature it needs. The refusal strings survive in .rodata, so their presence in
    the production artifact proves the refusal path -- not the verb -- is compiled
    in. Their absence would mean the verb is silently ignored."""
    prod = _require_artifact(PRODUCTION_ARTIFACTS[arch], arch, "production")
    data = prod.read_bytes()
    missing = [m for m in ARCH_REFUSALS[arch] if m.encode("ascii") not in data]
    assert not missing, (
        f"{arch} production artifact {prod} is missing the named refusal markers "
        f"{missing}. The gated verbs must be refused by name, naming the feature they "
        "require, rather than being silently dropped."
    )


def test_all_production_arch_artifacts_exclude_common_fault_markers():
    """Cross-architecture sweep: the COMMON fault-seam / install / trust markers are
    gated on every architecture, so NONE of the three production artifacts may carry
    any of them, and EVERY debug-cp artifact must carry all of them."""
    for arch in ("x86", "aarch64", "riscv64"):
        prod = _require_artifact(PRODUCTION_ARTIFACTS[arch], arch, "production")
        dbg = _require_artifact(DEBUG_CP_ARTIFACTS[arch], arch, "debugcp")
        prod_data = prod.read_bytes()
        dbg_data = dbg.read_bytes()
        leaked = [m for m in COMMON_DEBUG_MARKERS if m.encode("ascii") in prod_data]
        assert not leaked, (
            f"{arch} production artifact {prod} carries common debug markers {leaked}"
        )
        missing = [m for m in COMMON_DEBUG_MARKERS if m.encode("ascii") not in dbg_data]
        assert not missing, (
            f"{arch} debug-cp artifact {dbg} is missing common debug markers {missing}; "
            "the non-vacuity half of the exclusion proof is void"
        )


# ---------------------------------------------------------------------------
# Layer 3 -- packer / provenance contract (read-only verification of tools/interos.py)
# ---------------------------------------------------------------------------
def test_packer_routes_production_and_debugcp_to_separate_paths():
    """tools/interos.py must not let the packer silently select a debug artifact for
    a production image: the production and debug-cp image/ELF paths of every
    architecture are distinct, and the debug-cp build is the only one that sets
    CARGO_TARGET_DIR to a debug-cp dir and passes --features debug-control-plane."""
    interos = (ROOT / "tools" / "interos.py").read_text(encoding="utf-8")

    # The opt-in is explicit and guards the --features append (x86 path) ...
    assert "INTEROS_DEBUG_CONTROL_PLANE" in interos
    # ... and the arch paths route debug-cp to a separate CARGO_TARGET_DIR + image.
    assert 'env["CARGO_TARGET_DIR"] = str(WORKSPACE_ROOT / "target" / "kernel-aarch64-debugcp")' in interos
    assert 'env["CARGO_TARGET_DIR"] = str(WORKSPACE_ROOT / "target" / "kernel-riscv64-debugcp")' in interos
    assert '"kernel-aarch64-debugcp.img"' in interos
    assert '"inter-os-bios-tls-dev.img"' in interos

    # The production image paths and the debug-cp image paths are different files.
    x86_prod = ROOT / "target" / "inter-os-bios.img"
    x86_dbg = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img"
    aarch64_prod = ROOT / "target" / "kernel-aarch64.img"
    aarch64_dbg = ROOT / "target" / "verify" / "e2e_acceptance" / "kernel-aarch64-debugcp.img"
    assert x86_prod != x86_dbg
    assert aarch64_prod != aarch64_dbg
    # The debug-cp names announce themselves as debug (they cannot be mistaken for
    # a production artifact by a reader of the path alone).
    assert "debugcp" in aarch64_dbg.name or "tls-dev" in x86_dbg.name


def test_ci_guard_marker_set_matches_regression_markers():
    """The release CI guard (tools/check_release_image_debug_markers.py) must scan
    for the SAME markers this suite proves absent from production. If the two drift
    apart, release CI could accept a debug-enabled image this suite would reject (or
    the guard's non-vacuity proof would no longer describe what it scans)."""
    import importlib.util

    guard = ROOT / "tools" / "check_release_image_debug_markers.py"
    assert guard.is_file(), "tools/check_release_image_debug_markers.py not found"
    spec = importlib.util.spec_from_file_location("release_image_guard", guard)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    guard_markers = {m.decode("ascii") for m in mod.DEBUG_CONTROL_PLANE_MARKERS}
    assert guard_markers == set(COMMON_DEBUG_MARKERS), (
        "the CI guard's marker set diverged from COMMON_DEBUG_MARKERS: "
        f"guard-only={sorted(guard_markers - set(COMMON_DEBUG_MARKERS))}, "
        f"test-only={sorted(set(COMMON_DEBUG_MARKERS) - guard_markers)}. "
        "Keep them in sync so release CI rejects exactly what the regression test "
        "proves absent from production."
    )


def test_provenance_sidecars_record_debug_control_plane():
    """Where a provenance sidecar exists, it records the feature truthfully: a
    production image's sidecar says debug_control_plane=false and the x86 debug-cp
    image's sidecar says true with the feature listed. This is what makes a debug
    artifact distinguishable from a production one by its own record, not only by
    its path."""
    prod_x86 = ROOT / "target" / "inter-os-bios.img.provenance.json"
    dbg_x86 = ROOT / "target" / "verify" / "e2e_acceptance" / "inter-os-bios-tls-dev.img.provenance.json"
    prod_aarch64 = ROOT / "target" / "kernel-aarch64.img.provenance.json"

    if prod_x86.is_file():
        manifest = json.loads(prod_x86.read_text(encoding="utf-8"))
        build = manifest.get("build", {})
        assert build.get("debug_control_plane") is False, (
            "the x86 production image's provenance sidecar claims debug_control_plane=true"
        )
        assert FEATURE not in build.get("features", []), (
            "the x86 production image's sidecar lists debug-control-plane as a feature"
        )
    if prod_aarch64.is_file():
        manifest = json.loads(prod_aarch64.read_text(encoding="utf-8"))
        build = manifest.get("build", {})
        assert build.get("debug_control_plane") is False, (
            "the AArch64 production image's provenance sidecar claims debug_control_plane=true"
        )
    if dbg_x86.is_file():
        manifest = json.loads(dbg_x86.read_text(encoding="utf-8"))
        build = manifest.get("build", {})
        assert build.get("debug_control_plane") is True, (
            "the x86 debug-cp image's sidecar does not record debug_control_plane=true"
        )
        assert FEATURE in build.get("features", []), (
            "the x86 debug-cp image's sidecar does not list debug-control-plane"
        )