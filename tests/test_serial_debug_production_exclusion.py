# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Production-exclusion contract for the unauthenticated serial debug control plane.

Finding C5 / A5-01 / A5-05: `service_serial_commands()` dispatches every complete
COM1 line with no CapHandle and no caller identity. A handful of verbs mutate
authentication / lock / kill-switch state, fabricate battery telemetry, or read
and write arbitrary guest paths. The same channel also carries device-wide trust
and fault mutations: RAPP_TRUST mints a publisher trust root, TLS_TRUST_BEGIN /
CHUNK / COMMIT / REVOKE and the single-line TLS_TRUST install or withdraw TLS trust
anchors, PANIC_POLICY SET changes the panic response, and TRIGGER_KERNEL_PANIC
forces a kernel panic. Those verbs must be COMPILED OUT of every default
(production / demo) image behind the `debug-control-plane` cargo feature, which is
OFF by default and has no runtime re-enable switch. The read-only observers
(TLS_TRUST_LIST, PANIC_POLICY GET) and the synthetic-labelled SENSOR_INJECT stay.

This suite is a real production-build inspection, in three layers:

  1. Source contract -- the feature is default-off, each dangerous verb handler is
     `#[cfg(feature = "debug-control-plane")]`-gated, the fabricated "biometric
     match verified" wording is gone, the boot path no longer claims a fake
     dm-verity attestation, and the build only enables the feature on an explicit,
     loud opt-in. These checks always run and always pass on a correct tree.

  2. Binary contract -- when a release kernel ELF is available, the dangerous verb
     strings (and the fabricated claims) must be ABSENT from its bytes, and the
     kept read-only diagnostics must be PRESENT. If no binary is present the check
     SKIPS with a loud message; a skip is never a pass.

The companion Rust unit tests in kernel/src/serial.rs prove the runtime behaviour:
`production_build_refuses_debug_control_plane` and
`production_build_refuses_trust_and_panic_mutations` (default build) assert the
verbs change no state (anchor count, trusted-key set, panic policy) and emit no
handler reply, while `debug_control_plane_injections_work_when_enabled` and
`debug_control_plane_trust_and_panic_mutations_work` (feature build) preserve the
positive coverage with honest, simulation-labelled output.
"""

from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]
CARGO_TOML = ROOT / "kernel" / "Cargo.toml"
SERIAL_RS = ROOT / "kernel" / "src" / "serial.rs"
MAIN_RS = ROOT / "kernel" / "src" / "main.rs"
INTEROS_PY = ROOT / "tools" / "interos.py"

FEATURE = "debug-control-plane"
CFG_GATE = '#[cfg(feature = "debug-control-plane")]'

# Verbs that mutate authentication/lock/kill-switch state, fabricate telemetry, or
# read/write arbitrary guest paths. Each must be compiled out of a default build.
GATED_VERBS = (
    "FINGERPRINT_INJECT",
    "BATTERY_SET",
    "KILLSWITCH_TOGGLE",
    "READ_FILE",
    "WRITE_FILE",
)

# Reply format strings emitted ONLY by the gated debug handlers. These are the
# load-bearing binary exclusion proof: the release optimizer folds the
# `eq_ignore_ascii_case("VERB")` comparison literals into code, so a bare verb string
# (KILLSWITCH_TOGGLE, READ_FILE, WRITE_FILE, ...) is absent even in a feature-on build
# and scanning for it is vacuous. The reply strings survive in .rodata and appear only
# when the handler is compiled in. Verified comparatively: every marker below is
# PRESENT in a feature-on release ELF and ABSENT in the default one.
DEBUG_REPLY_MARKERS = (
    "[FINGERPRINT_INJECT]",
    "[BATTERY_SET]",
    "[KILLSWITCH]",
    "[FILE_READ]",
    "[FILE_WRITE]",
    "[STUDIO_FS_READ]",
    "[STUDIO_FS]",
    "[APK_HOST] FAULT_INJECTED",
)

# The release kernel ELF the build mirrors into the workspace target dir, plus the
# cargo target-dir mirror tools/interos.py writes when CARGO_TARGET_DIR is unset.
BINARY_CANDIDATES = (
    ROOT / "target" / "x86_64-unknown-none" / "release" / "kernel",
    ROOT / "kernel" / "target" / "x86_64-unknown-none" / "release" / "kernel",
)

# Residual attack surface: device-wide trust and fault mutations reachable from the
# same unauthenticated console. Each handler is `#[cfg(feature = ...)]`-gated. This
# tuple drives the SOURCE gate check (the verb literal is present in serial.rs). It
# is NOT used for a binary verb-string absence scan: the release optimizer folds those
# comparison literals into code, so they are absent even in a feature-on build and
# such a scan would be vacuous. The binary exclusion proof is TLS_MUTATION_MARKERS
# (the reply strings) below. The bare `TLS_TRUST` install verb shares the ANCHOR reply
# marker with COMMIT, so its exclusion is covered there and its source gate is checked
# separately.
RESIDUAL_GATED_VERBS = (
    "RAPP_TRUST",
    "TRIGGER_KERNEL_PANIC",
    "TLS_TRUST_BEGIN",
    "TLS_TRUST_CHUNK",
    "TLS_TRUST_COMMIT",
    "TLS_TRUST_REVOKE",
    "APK_FAULT",
    "STUDIO_FS_LIST",
    "STUDIO_FS_READ",
    "STUDIO_FS_BEGIN",
    "STUDIO_FS_CHUNK",
    "STUDIO_FS_COMMIT",
    "STUDIO_FS_DELETE_FILE",
    "STUDIO_FS_MKDIR",
    "RAPP_STAGE",
    "RAPP_STAGE_CHUNK",
    "RAPP_STAGE_COMMIT",
)

CFG_NOT_GATE = '#[cfg(not(feature = "debug-control-plane"))]'

# Reply markers emitted ONLY by the gated mutating handlers. Their absence from a
# production binary proves the mutation paths (including the bare TLS_TRUST install,
# which shares the ANCHOR marker with COMMIT) were compiled out -- not merely that
# the verb string is gone.
TLS_MUTATION_MARKERS = (
    "[TLS_TRUST] ANCHOR position=",
    "[TLS_TRUST] REVOKED position=",
    "[TLS_TRUST] READY bytes=",
    "[TLS_TRUST] CHUNK offset=",
    "[RAPP_HOST] TRUSTED",
    "Controlled diagnostic fault",
    "[PANIC_POLICY] updated=",
)

# Reply markers emitted ONLY by the gated supply-chain staging handlers. Their
# presence in a production ELF would prove the host can still place a package
# into /packages without an install decision; their absence is the proof.
RAPPS_STAGE_REFUSAL_MARKERS = (
    "[RAPP_STAGE] REJECT production staging requires the debug-control-plane feature",
    "[RAPP_STAGE] REJECT production chunk upload requires the debug-control-plane feature",
    "[RAPP_STAGE] REJECT production stage commit requires the debug-control-plane feature",
)

# Success replies that must not survive into a production image: staging is a
# debug-control-plane supply path, not a production feature.
RAPPS_STAGE_SUCCESS_MARKERS = (
    "[RAPP_STAGE] STAGED",
)

# Read-only diagnostics and the synthetic-labelled sensor injection that MUST stay
# in a production binary: Device Studio and the runtime suites depend on them.
# NOTE: presence is pinned on the REPLY format strings, not the verb literals -- the
# release optimizer does not emit every `eq_ignore_ascii_case("VERB")` literal as a
# contiguous string (e.g. "TLS_TRUST_LIST" is folded away), but each handler's reply
# marker survives. "[TLS_TRUST] anchors=" is emitted only by the TLS_TRUST_LIST
# handler (boot's report_at_boot prints "anchor(s)", not "anchors="), so it is the
# definitive proof that the read-only listing is compiled in.
KEPT_DIAGNOSTIC_MARKERS = (
    "[TLS_TRUST] anchors=",
    "SENSOR_INJECT",
    "synthetic=true",
    "[PANIC_POLICY] current=",
    "[PANIC_POLICY] err=REFUSED",
)


def _features_block(text: str) -> str:
    """The body of the [features] table in kernel/Cargo.toml."""
    match = re.search(r"^\[features\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert match, "kernel/Cargo.toml has no [features] table"
    return match.group(1)


def _handler_gate_line(lines, verb: str) -> str:
    """The nearest non-comment line above a verb's `if` handler.

    That line must be the cfg gate. Walking back over comments/blank lines means
    the explanatory comment block above each gate does not hide a missing gate.
    """
    needle = f'if verb.eq_ignore_ascii_case("{verb}")'
    for i, line in enumerate(lines):
        if needle in line:
            j = i - 1
            while j >= 0:
                stripped = lines[j].strip()
                if stripped == "" or stripped.startswith("//"):
                    j -= 1
                    continue
                break
            assert j >= 0, f"no attribute line above the {verb} handler"
            return lines[j].strip()
    raise AssertionError(f"handler for verb {verb!r} not found in serial.rs")


def _gate_lines_for_verb(lines, verb: str):
    """Every attribute line that guards a handler mentioning `verb`.

    The power verbs are dispatched as pairs ("SHUTDOWN" or "POWEROFF"), so the
    handler line is not found by a whole-line match on one literal.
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
    assert gates, f"handler for verb {verb!r} not found in serial.rs"
    return gates


def test_feature_is_default_off():
    text = CARGO_TOML.read_text(encoding="utf-8")
    block = _features_block(text)
    # The feature must be declared ...
    assert re.search(rf"^\s*{re.escape(FEATURE)}\s*=", block, re.M), (
        f"{FEATURE} feature is not declared in kernel/Cargo.toml [features]"
    )
    # ... and must NOT be in the default set.
    default = re.search(r"^\s*default\s*=\s*\[(.*?)\]", block, re.M | re.S)
    assert default, "kernel/Cargo.toml [features] has no explicit `default = [...]`"
    assert FEATURE not in default.group(1), (
        f"{FEATURE} is enabled by default; production images would ship the "
        "unauthenticated debug control plane"
    )


def test_dangerous_verbs_are_cfg_gated_in_source():
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    for verb in GATED_VERBS:
        gate = _handler_gate_line(lines, verb)
        assert gate == CFG_GATE, (
            f"{verb} handler is not compiled out of production builds: the line "
            f"above it is {gate!r}, expected {CFG_GATE!r}"
        )


def test_fabricated_biometric_verification_wording_removed():
    text = SERIAL_RS.read_text(encoding="utf-8")
    # Scope to production code: the #[cfg(test)] module legitimately mentions the
    # phrase in order to assert its absence, so only the handler region is checked.
    prod = text.split("mod tests {", 1)[0]
    assert "biometric match verified" not in prod, (
        "serial.rs still claims a fabricated 'biometric match verified'; an "
        "injection consults no matcher and must be labelled a simulation"
    )
    # Even the dev-build injection must label itself simulated.
    assert "SIMULATED PASS" in prod and "no biometric matcher consulted" in prod, (
        "FINGERPRINT_INJECT dev-build reply is not labelled as a simulated injection"
    )


def test_boot_does_not_claim_fake_dmverity_attestation():
    text = MAIN_RS.read_text(encoding="utf-8")
    # Finding H12: the old line implied the device's storage was attested.
    assert "Merkle integrity attestation: VALIDATED" not in text, (
        "main.rs still prints a fabricated dm-verity boot attestation (VALIDATED)"
    )
    assert "Dm-verity verified system partition block" not in text, (
        "main.rs still hashes a hardcoded 'verified system partition' literal"
    )
    # The primitive self-test must be labelled synthetic, and the boot output must
    # plainly state that no real verified-boot measurement exists.
    assert "primitive self-test" in text and "synthetic block" in text, (
        "Merkle check is not labelled as a primitive self-test on a synthetic block"
    )
    assert "Verified boot: NOT IMPLEMENTED" in text, (
        "boot output does not plainly state that no verified-boot measurement of "
        "the real system partition exists"
    )


def test_build_wiring_requires_explicit_loud_opt_in():
    text = INTEROS_PY.read_text(encoding="utf-8")
    assert "INTEROS_DEBUG_CONTROL_PLANE" in text, (
        "tools/interos.py has no explicit INTEROS_DEBUG_CONTROL_PLANE opt-in"
    )
    # The feature is appended to the cargo command, never baked into the base list.
    assert re.search(
        r'cargo_build\s*\+=\s*\[\s*"--features"\s*,\s*"debug-control-plane"\s*\]', text
    ), "tools/interos.py does not append --features debug-control-plane via cargo_build +="
    base = re.search(r"cargo_build\s*=\s*\[(.*?)\]", text, re.S)
    assert base, "could not locate the base cargo_build list in tools/interos.py"
    assert "debug-control-plane" not in base.group(1), (
        "the base kernel build command enables debug-control-plane unconditionally"
    )
    # The append is guarded by the opt-in branch, and the default path says DISABLED.
    guard = text.find('if debug_control_plane in (')
    append = text.find('cargo_build += ["--features", "debug-control-plane"]')
    assert guard != -1 and append != -1 and guard < append, (
        "the --features append is not guarded by the INTEROS_DEBUG_CONTROL_PLANE opt-in"
    )
    assert "DISABLED (production default" in text, (
        "the default build does not announce that the debug control plane is disabled"
    )


def test_production_release_binary_excludes_debug_verbs():
    binary = next((p for p in BINARY_CANDIDATES if p.is_file()), None)
    if binary is None:
        pytest.skip(
            "LOUD SKIP (NOT A PASS): no release kernel binary at "
            "target/x86_64-unknown-none/release/kernel (or the kernel/target mirror). "
            "Build a default production image (e.g. `python tools/interos.py build demo`, "
            "feature OFF) and re-run to prove the debug-control-plane verb strings are "
            "absent from the shipped ELF."
        )
    data = binary.read_bytes()
    present = [v for v in GATED_VERBS if v.encode("ascii") in data]
    assert not present, (
        f"production release kernel {binary} still contains debug-control-plane verb "
        f"strings {present}. The image was built WITH the feature enabled, or it "
        f"predates the fix. Rebuild with the feature OFF (the default) and re-run."
    )
    # The verb-string scan above is only partially meaningful: the optimizer folds
    # KILLSWITCH_TOGGLE/READ_FILE/WRITE_FILE comparison literals into code, so they
    # are absent even in a feature-on build. The reply format strings are the
    # non-vacuous proof -- they survive in .rodata only when the handler is compiled
    # in. Scan them so this exclusion cannot pass on a debug image.
    present_markers = [m for m in DEBUG_REPLY_MARKERS if m.encode("ascii") in data]
    assert not present_markers, (
        f"production release kernel {binary} still contains debug-handler reply markers "
        f"{present_markers}. The handlers were not compiled out (feature ON or stale "
        f"image). Rebuild with the feature OFF (the default) and re-run."
    )
    # The fabricated claims must not survive into the production image either.
    assert b"biometric match verified" not in data, (
        "production kernel still contains the fabricated 'biometric match verified' string"
    )
    assert b"Merkle integrity attestation: VALIDATED" not in data, (
        "production kernel still contains the fabricated dm-verity VALIDATED attestation"
    )


def test_residual_trust_and_panic_verbs_are_cfg_gated_in_source():
    """RAPP_TRUST, TRIGGER_KERNEL_PANIC and the TLS mutating verbs (including the
    bare single-line TLS_TRUST install) must each sit behind the feature gate."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    for verb in RESIDUAL_GATED_VERBS + ("TLS_TRUST",):
        gate = _handler_gate_line(lines, verb)
        assert gate == CFG_GATE, (
            f"{verb} handler is not compiled out of production builds: the line "
            f"above it is {gate!r}, expected {CFG_GATE!r}"
        )


def test_rapp_stage_supply_is_cfg_gated_in_source():
    """RAPP_STAGE is the supply half of the Agent Store: it writes a signed
    package into the kernel-owned /packages namespace without any install
    decision. It is as gated as RAPP_COMMIT and RAPP_UNINSTALL, and a
    production image must refuse it by name rather than silently ignore it."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    for verb in ("RAPP_STAGE", "RAPP_STAGE_CHUNK", "RAPP_STAGE_COMMIT"):
        gates = _gate_lines_for_verb(lines, verb)
        assert CFG_GATE in gates, (
            f"{verb} has no #[cfg(feature = \"debug-control-plane\")] arm"
        )
        assert CFG_NOT_GATE in gates, (
            f"{verb} has no production refusal arm: a default image would still "
            f"accept a staged package from the unauthenticated COM1 line"
        )
    text = SERIAL_RS.read_text(encoding="utf-8")
    prod = text.split("mod tests {", 1)[0]
    for marker in RAPPS_STAGE_REFUSAL_MARKERS:
        assert marker in prod, (
            f"the RAPP_STAGE production refusal does not contain {marker!r}: "
            f"the guest would have to guess why the verb was refused"
        )


def test_panic_policy_set_is_gated_and_get_is_kept():
    """PANIC_POLICY is a mixed verb: GET is a read-only diagnostic that stays in
    every build, SET mutates the panic response and must be compiled out. The gate
    is on the `Some("SET")` match arm, not on the verb `if`, so this checks the arms
    directly rather than using _handler_gate_line."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    start = next(
        (i for i, l in enumerate(lines)
         if 'if verb.eq_ignore_ascii_case("PANIC_POLICY")' in l),
        None,
    )
    assert start is not None, "PANIC_POLICY handler not found in serial.rs"
    block = lines[start:start + 45]

    def nearest_attr_above(idx):
        j = idx - 1
        while j >= 0:
            s = block[j].strip()
            if s == "" or s.startswith("//"):
                j -= 1
                continue
            break
        return block[j].strip() if j >= 0 else ""

    set_arms = [i for i, l in enumerate(block) if 'Some("SET") =>' in l]
    assert len(set_arms) == 2, (
        f"expected one debug SET arm and one production refusal arm, found {len(set_arms)}"
    )
    attrs = {nearest_attr_above(i) for i in set_arms}
    assert CFG_GATE in attrs, (
        "PANIC_POLICY SET has no #[cfg(feature = \"debug-control-plane\")] arm"
    )
    assert CFG_NOT_GATE in attrs, (
        "PANIC_POLICY SET has no #[cfg(not(feature = \"debug-control-plane\"))] "
        "production refusal arm"
    )
    # The production refusal must name the state it measured against, not "unsupported".
    text = "\n".join(block)
    assert "[PANIC_POLICY] err=REFUSED" in text and "fixed at HALT" in text, (
        "PANIC_POLICY production refusal does not name the fixed HALT state"
    )
    # GET must remain ungated.
    get_arm = next((i for i, l in enumerate(block) if 'Some("GET") | None =>' in l), None)
    assert get_arm is not None, "PANIC_POLICY GET arm not found"
    assert nearest_attr_above(get_arm) not in (CFG_GATE, CFG_NOT_GATE), (
        "PANIC_POLICY GET (read-only diagnostic) was feature-gated; it must stay available"
    )


def test_tls_trust_chunk_echo_suppression_is_debug_only():
    """The bulk-echo clause that names TLS_TRUST_CHUNK must itself be compiled out
    of production, or the verb string would survive in the binary even with the
    handler gated."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    idx = next(
        (i for i, l in enumerate(lines)
         if 'bulk |= first_verb.is_some_and' in l and 'TLS_TRUST_CHUNK' in l),
        None,
    )
    assert idx is not None, "TLS_TRUST_CHUNK bulk-echo clause not found in serial.rs"
    window = "\n".join(lines[max(0, idx - 3):idx])
    assert CFG_GATE in window, (
        "the TLS_TRUST_CHUNK echo-suppression clause is not behind the feature gate; "
        "the verb string would leak into a production binary"
    )


def test_sensor_inject_reply_labels_synthetic_in_source():
    """SENSOR_INJECT stays available (Device Studio orientation testing) but its
    reply must label the values synthetic and report hardware presence honestly."""
    text = SERIAL_RS.read_text(encoding="utf-8")
    prod = text.split("mod tests {", 1)[0]
    assert "[SENSOR_INJECT] synthetic=true hardware_present=" in prod, (
        "SENSOR_INJECT reply does not label its values synthetic with a hardware_present flag"
    )


def test_production_release_binary_excludes_trust_and_panic_mutations():
    binary = next((p for p in BINARY_CANDIDATES if p.is_file()), None)
    if binary is None:
        pytest.skip(
            "LOUD SKIP (NOT A PASS): no release kernel binary at "
            "target/x86_64-unknown-none/release/kernel (or the kernel/target mirror). "
            "Build a default production image (feature OFF) and re-run to prove the "
            "trust/panic mutation reply markers are absent from the shipped ELF."
        )
    data = binary.read_bytes()
    # The verb-comparison literals (RAPP_TRUST, TLS_TRUST_BEGIN, TRIGGER_KERNEL_PANIC,
    # ...) are folded into code by the release optimizer and are absent even in a
    # feature-on build, so a verb-string scan would be vacuous. The reply format
    # strings survive in .rodata and are emitted only by the gated mutating handlers;
    # their absence is the load-bearing proof. Verified comparatively: every marker
    # below is PRESENT in a feature-on release ELF and ABSENT in the default one.
    present_markers = [m for m in TLS_MUTATION_MARKERS if m.encode("ascii") in data]
    assert not present_markers, (
        f"production release kernel {binary} still contains gated mutation reply markers "
        f"{present_markers}. The mutating handlers (including the bare TLS_TRUST install "
        f"and PANIC_POLICY SET) were not compiled out. Rebuild with the feature OFF."
    )


def test_production_release_binary_excludes_rapp_stage_supply():
    binary = next((p for p in BINARY_CANDIDATES if p.is_file()), None)
    if binary is None:
        pytest.skip(
            "LOUD SKIP (NOT A PASS): no release kernel binary at "
            "target/x86_64-unknown-none/release/kernel (or the kernel/target mirror). "
            "Build a default production image (feature OFF) and re-run to prove the "
            "RAPP_STAGE supply path is absent from the shipped ELF."
        )
    data = binary.read_bytes()
    missing_refusals = [m for m in RAPPS_STAGE_REFUSAL_MARKERS if m.encode("ascii") not in data]
    assert not missing_refusals, (
        f"production release kernel {binary} is missing the RAPP_STAGE refusal "
        f"markers {missing_refusals}. The refusal must name the feature it needs."
    )
    leaked = [m for m in RAPPS_STAGE_SUCCESS_MARKERS if m.encode("ascii") in data]
    assert not leaked, (
        f"production release kernel {binary} still contains the RAPP_STAGE success "
        f"markers {leaked}. The host supply path was not compiled out. Rebuild "
        f"with the feature OFF."
    )


def test_production_release_binary_keeps_readonly_diagnostics():
    binary = next((p for p in BINARY_CANDIDATES if p.is_file()), None)
    if binary is None:
        pytest.skip(
            "LOUD SKIP (NOT A PASS): no release kernel binary available. Build a default "
            "production image (feature OFF) and re-run to prove the read-only diagnostics "
            "and the synthetic-labelled sensor injection survive into the shipped ELF."
        )
    data = binary.read_bytes()
    missing = [m for m in KEPT_DIAGNOSTIC_MARKERS if m.encode("ascii") not in data]
    assert not missing, (
        f"production release kernel {binary} is missing kept diagnostic markers {missing}. "
        f"The gate over-reached and removed read-only diagnostics (TLS_TRUST_LIST, "
        f"PANIC_POLICY GET) or the synthetic-labelled sensor injection that Device Studio and "
        f"the runtime suites depend on."
    )


# The console's power control is the sharpest edge on the unauthenticated COM1
# line: REBOOT/RESET ends the running session as an uncontrolled restart, and
# SHUTDOWN/POWEROFF turns the device off. Both are development verbs behind the
# same feature as the other unauthenticated mutations, and a production image
# has to refuse them BY NAME rather than pretend the verb does not exist.
POWER_CONTROL_VERBS = ("SHUTDOWN", "POWEROFF", "REBOOT", "RESET")

# The reply strings the gated power handlers emit. Their presence in a
# production ELF would prove that an unauthenticated console line can still
# reset or power off the device.
POWER_CONTROL_ACK_MARKERS = (
    "[SYSTEM] System reboot requested via COM1 serial.",
    "[SYSTEM] Clean shutdown requested via COM1 serial.",
)

# The production refusal strings: a refusal that names the feature it needs is
# the honest answer, and it must survive into the shipped image.
POWER_CONTROL_REFUSAL_MARKERS = (
    "production reboot control requires the debug-control-plane feature",
    "production power control requires the debug-control-plane feature",
)


def test_console_power_control_is_cfg_gated_in_source():
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    for verb in POWER_CONTROL_VERBS:
        gates = _gate_lines_for_verb(lines, verb)
        assert CFG_GATE in gates, (
            f"{verb} has no #[cfg(feature = \"debug-control-plane\")] arm: an "
            f"unauthenticated console line could end the device's session"
        )
        assert CFG_NOT_GATE in gates, (
            f"{verb} has no #[cfg(not(feature = \"debug-control-plane\"))] production "
            f"refusal arm: a production image would ignore the verb silently"
        )


def test_console_power_control_refusal_names_the_feature():
    text = SERIAL_RS.read_text(encoding="utf-8")
    prod = text.split("mod tests {", 1)[0]
    for marker in POWER_CONTROL_REFUSAL_MARKERS:
        assert marker in prod, (
            f"the production power-control refusal does not contain {marker!r}: the "
            f"guest would have to guess why the verb was refused"
        )


def test_production_release_binary_excludes_console_power_control():
    binary = next((p for p in BINARY_CANDIDATES if p.is_file()), None)
    if binary is None:
        pytest.skip(
            "LOUD SKIP (NOT A PASS): no release kernel binary at "
            "target/x86_64-unknown-none/release/kernel (or the kernel/target mirror). "
            "Build a default production image (e.g. `python tools/interos.py build demo`, "
            "feature OFF) and re-run to prove the console power verbs are absent from "
            "the shipped ELF."
        )
    data = binary.read_bytes()
    present = [m for m in POWER_CONTROL_ACK_MARKERS if m.encode("ascii") in data]
    assert not present, (
        f"production release kernel {binary} still contains the console power-control "
        f"reply markers {present}. An unauthenticated COM1 line can still reset or "
        f"power off the device. Rebuild with the feature OFF and re-run."
    )
    missing = [m for m in POWER_CONTROL_REFUSAL_MARKERS if m.encode("ascii") not in data]
    assert not missing, (
        f"production release kernel {binary} is missing the power-control refusal "
        f"markers {missing}. The refusal has to name the feature it needs."
    )


def test_legacy_commit_and_uninstall_are_cfg_gated_in_source():
    """RAPP_COMMIT installed straight from the console, bypassing staging and
    the person's decision, and RAPP_UNINSTALL was an unauthenticated
    destructive verb. Both need a debug arm and a production refusal arm that
    names the feature it requires."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    for verb in ("RAPP_COMMIT", "RAPP_UNINSTALL"):
        gates = _gate_lines_for_verb(lines, verb)
        assert CFG_GATE in gates, (
            f"{verb} has no #[cfg(feature = \"debug-control-plane\")] arm"
        )
        assert CFG_NOT_GATE in gates, (
            f"{verb} has no production refusal arm: a default image would "
            f"still install/uninstall from the unauthenticated COM1 line"
        )
    text = SERIAL_RS.read_text(encoding="utf-8")
    prod = text.split("mod tests {", 1)[0]
    assert "production install control requires the debug-control-plane feature" in prod, (
        "the RAPP_COMMIT production refusal does not name the feature it needs"
    )
    assert "production uninstall control requires the debug-control-plane feature" in prod, (
        "the RAPP_UNINSTALL production refusal does not name the feature it needs"
    )


def test_apk_stage_vfs_is_cfg_gated_in_source():
    """WHY: APK_STAGE_VFS stages an arbitrary guest VFS path into the candidate
    artifact store over COM1 and must remain compiled out of production images
    behind `debug-control-plane`, with every discard path referencing a valid
    `CandidateOwner` variant."""
    lines = SERIAL_RS.read_text(encoding="utf-8").splitlines()
    gates = _gate_lines_for_verb(lines, "APK_STAGE_VFS")
    assert CFG_GATE in gates, (
        'APK_STAGE_VFS has no #[cfg(feature = "debug-control-plane")] arm'
    )
    source = SERIAL_RS.read_text(encoding="utf-8")
    assert "CandidateOwner::Platform" not in source, (
        "kernel/src/serial.rs references nonexistent CandidateOwner::Platform"
    )


# ---------------------------------------------------------------------------
# The capability-gated TLS provisioning path: present in EVERY build (it is
# the production provisioning door the unauthenticated console must not be),
# gated on an explicit capability, and carrying its own reply markers so the
# console's gated mutation markers stay meaningful.
# ---------------------------------------------------------------------------

SYSCALL_RS = ROOT / "kernel" / "src" / "syscall" / "mod.rs"
CAPABILITY_RS = ROOT / "kernel" / "src" / "capability" / "mod.rs"


def _strip_comments(source: str) -> str:
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def test_provisioning_syscalls_exist_in_every_build_and_are_capability_gated():
    """The production provisioning door is the capability, not the console.

    WHY this is present-in-every-build and not gated: the anchor store's console
    verbs are compiled out of production images because COM1 carries no
    CapHandle -- which left a production device with no provisioning path at
    all. The sanctioned production path is the syscall pair
    `sys_tls_trust_provision_install` / `sys_tls_trust_provision_revoke`, and
    they must exist in a default build (a production image that lacked them
    could never provision an anchor) while refusing every caller that does not
    hold `CapabilityType::TlsTrustProvision`. Zero ambient authority: the gate
    is an explicit kernel-minted capability, never the unauthenticated console.
    """
    syscall_src = _strip_comments(SYSCALL_RS.read_text(encoding="utf-8"))
    for fn in ("sys_tls_trust_provision_install", "sys_tls_trust_provision_revoke"):
        assert f"pub fn {fn}(" in syscall_src, (
            f"{fn} is missing: a production image has no capability-gated path "
            "to provision a TLS trust anchor"
        )
        body = syscall_src.split(f"pub fn {fn}(", 1)[1].split("\n}", 1)[0]
        assert "authorize_tls_trust_provision()" in body, (
            f"{fn} does not consult the provisioning gate"
        )
    gate = syscall_src.split("fn authorize_tls_trust_provision(", 1)[1].split("\n}", 1)[0]
    assert "CapabilityType::TlsTrustProvision" in gate, (
        "the provisioning gate is not the provisioning capability"
    )
    assert "Rights::WRITE" in gate, (
        "provisioning an anchor is a write; the gate asks for something wider"
    )
    # The capability itself is kernel-mint-only: above the whole manifest
    # ladder, so a signed container can never ask for it.
    capability_src = _strip_comments(CAPABILITY_RS.read_text(encoding="utf-8"))
    assert "TlsTrustProvision => 45" in capability_src, (
        "TlsTrustProvision no longer serialises to raw id 45"
    )
    rapp_src = _strip_comments(
        (ROOT / "kernel" / "src" / "package" / "rapp.rs").read_text(encoding="utf-8"))
    contig = re.search(
        r"pub const RAPP_CONTIGUOUS_CAPABILITY_ID_MAX:\s*u16\s*=\s*(\d+)\s*;", rapp_src)
    assert contig and int(contig.group(1)) < 45, (
        "the manifest ladder reaches the provisioning authority"
    )


def test_provisioning_replies_do_not_void_the_console_marker_exclusion():
    """The provisioning path carries its own markers, not the console's.

    WHY: `test_production_release_binary_excludes_trust_and_panic_mutations`
    proves the unauthenticated console's TLS mutation handlers were compiled out
    of a production binary by the ABSENCE of "[TLS_TRUST] ANCHOR position=" and
    friends. The capability-gated provisioning syscalls are present in that same
    production binary, so if they emitted those markers the absence proof would
    be void -- the markers would survive via the sanctioned path. The
    provisioning replies therefore open with "[TLS_TRUST_PROV]", and the source
    is pinned here so a future edit cannot quietly reuse the console's markers.
    """
    syscall_src = _strip_comments(SYSCALL_RS.read_text(encoding="utf-8"))
    for fn in ("sys_tls_trust_provision_install", "sys_tls_trust_provision_revoke"):
        body = syscall_src.split(f"pub fn {fn}(", 1)[1].split("\n}", 1)[0]
        assert "[TLS_TRUST_PROV]" in body, (
            f"{fn} does not carry its own reply marker"
        )
        for gated in ("[TLS_TRUST] ANCHOR position=", "[TLS_TRUST] REVOKED position=",
                      "[TLS_TRUST] READY bytes=", "[TLS_TRUST] CHUNK offset="):
            assert gated not in body, (
                f"{fn} emits the console's gated mutation marker {gated!r}, which "
                "would void the production-exclusion proof for the console verbs"
            )
