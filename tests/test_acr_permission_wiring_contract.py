# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""ACR Permission Wiring & Real-Caller Component Routing Contract.

WHAT THIS FILE IS (evidence class: SOURCE CONTRACT):
This suite reads the production source text and pins that the ACR-03
(permission wiring) and ACR-04 (real-caller identity routing) invariants are
ENCODED in it. It does not execute APKs and proves nothing about runtime
behavior by itself. The runtime side is proven by the crate host suites
(`cargo test -p interos-android-format`, `-p interos-acr`,
`-p interos-system-service` -- the attested/unattested audit equivalence, the
registry refusal, the frame round-trip and the Layer-2 re-check all have host
cases) and, when they are dispatched, by the QEMU journeys.

The invariants it pins as encoded in source:
1. ACR-03: the production child derives its grants from the SAME audit core
   the coordinator used at registration -- attested by the kernel-bound code
   digest -- and binds them BEFORE the storage context, so untrusted bytecode
   observes the sandboxed identity from instruction 0. A non-Approved audit
   refuses launch (child) and refuses registration (acrd).
2. ACR-03: the coordinator's registry holds what the audit GRANTED, never the
   attacker-DECLARED manifest requests.
3. ACR-04: frame-dispatched component routes carry the real, kernel-attested
   caller and never construct ComponentCaller::System; the target validates
   the frame strictly and re-checks `exported` from its own parsed manifest.
4. The permission allowlist and the forbidden ambient list exist in exactly
   one function each -- one audit core, both ends of the launch path, one
   decision.
"""

from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]

# The platform's permission allowlist and forbidden ambient list, as the
# platform itself spells them. The contract counts these strings over the
# PRODUCTION text of the format crate only: test fixtures and assertions
# legitimately repeat the very strings a container is judged by.
ALLOWLISTED_PERMISSIONS = [
    "android.permission.INTERNET",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.CALL_PHONE",
]

FORBIDDEN_AMBIENT_PERMISSIONS = [
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.DEVICE_POWER",
    "android.permission.MASTER_CLEAR",
]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def lib_production() -> str:
    """The system-service source before its first test module.

    WHY split here: the in-crate test suites construct frames and speak the
    wire format in their own literals, so counts over the whole file would
    measure the tests, not the daemon.
    """
    source = read_source("userspace/system-service/src/lib.rs")
    marker = "mod tests {"
    assert marker in source
    return source[: source.index(marker)]


def fn_body(source: str, signature: str) -> str:
    """The text of one function, from its signature to the next top-level fn."""
    start = source.index(signature)
    rest = source[start + len(signature):]
    for terminator in ("\npub fn ", "\nfn ", "\nstruct ", "\nenum ", "\nimpl "):
        idx = rest.find(terminator)
        if idx != -1:
            return source[start:start + len(signature) + idx]
    return source[start:]


# ---------------------------------------------------------------------------
# ACR-03: the child's grants come from the same audit core, bound before the
# storage context.
# ---------------------------------------------------------------------------


def test_child_binds_audit_grants_before_the_storage_context():
    production = lib_production()
    runtime = production[production.index("pub fn run_acr_app_runtime()"):]

    # WHY this ordering is the invariant: onCreate/onStart/onResume execute
    # untrusted app bytecode, and `bind_storage_context` is where the
    # sandboxed identity (grants, private directory, caller context) is fixed.
    # The audit's grants must be bound BEFORE that point, so the bytecode
    # observes the sandboxed identity from instruction 0 -- the child path's
    # equivalent of the host launch path's grant-before-lifecycle ordering.
    audit_pos = runtime.index("audit_permissions_with_attestation(")
    grant_pos = runtime.index("inst.grant_permissions(audit_granted_permissions);")
    bind_pos = runtime.index("inst.bind_storage_context();")
    assert audit_pos < grant_pos < bind_pos

    # WHY the attestation argument is the kernel-bound digest: the child's
    # parse skips signing-block re-verification by design; the proof that the
    # audited manifest is the manifest of the verified bytes is the digest
    # match against the kernel identity, performed steps earlier.
    assert "computed_digest != self_id.code_digest" in runtime

    # A non-Approved audit refuses launch with an honest log, mirroring the
    # host path's AuditRejected refusal.
    assert "Failed(AuditRejected)" in runtime
    assert "permission audit refused the kernel-verified artifact" in runtime


def test_registration_audits_before_the_kernel_commit_and_refuses_non_approved():
    production = lib_production()

    # WHY before the kernel commit: a candidate the platform's audit refuses
    # must leave no registration behind. The audit is a refusal point at
    # registration, not a cleanup point after it.
    audit_pos = production.index("apk.audit_and_create_container(0)")
    commit_pos = production.index("std::package_register_apk_ext(")
    assert audit_pos < commit_pos

    # WHY the ordinary audit here: the INST arm parses with the full
    # signing-block verification, so `is_signed` is real and the unmodified
    # registration audit runs -- the attested variant is the child's tool.
    assert "REJECT candidate APK permission audit" in production


def test_coordinator_registry_holds_grants_not_declarations():
    source = read_source("userspace/system-service/src/lib.rs")
    production = lib_production()

    # ACR-03: the registration site no longer clones the attacker-declared
    # manifest requests into the registry...
    assert "apk.manifest.permissions.clone()" not in production
    assert "manifest.permissions" not in production
    # ...it registers the audit's granted set, derived from the same audit
    # core the child mirrors.
    assert "permission_profile.granted_permissions" in production
    # The registry field is named for what it holds, and the old
    # declaration-shaped name is gone from the whole file.
    assert "pub granted_permissions: alloc::vec::Vec<alloc::string::String>," in production
    assert "uses_permissions" not in source
    # The route authorization consults grants, never declarations.
    assert "caller_app.granted_permissions.iter().any(|p| p == perm)" in production


# ---------------------------------------------------------------------------
# ACR-04: real-caller identity routing.
# ---------------------------------------------------------------------------


def test_frame_dispatched_routes_never_claim_system_identity():
    production = lib_production()
    dispatch = fn_body(production, "pub fn dispatch_acr_component_command")

    # WHY System is absent from the frame-dispatched path: system authority
    # is something the platform claims about itself on platform-originated
    # routes; a frame can never assert it. The sender check at the child
    # authenticates acrd as the MESSENGER -- the caller's real identity is
    # the frame's, not the messenger's.
    assert "ComponentCaller::System" not in dispatch

    # The caller is the instance's own task or an external package, selected
    # by kernel-attested task id equality...
    assert "frame.task_id == runtime_task_id" in dispatch
    assert "ComponentCaller::App(runtime_pid)" in dispatch
    assert "ComponentCaller::ExternalPackage {" in dispatch

    # ...and the frame is parsed and strictly validated BEFORE the instance
    # is touched, so a malformed frame refuses with no side effect. The
    # parser is bound to the requested command magic, so a frame from a
    # different component kind cannot be read as this command.
    assert "parse_acr_child_component_frame_expected(magic, payload)?" in dispatch

    # WHY the attribution record exists: "who started my service" becomes a
    # real answer -- the target logs the kernel-attested caller beside the
    # outcome.
    assert "component attribution:" in dispatch


def test_child_frame_carries_the_caller_and_is_strictly_validated():
    production = lib_production()

    # The wire format is versioned and carries the caller block.
    assert "const ACR_CHILD_FRAME_VERSION: u8 = 1;" in production
    assert "caller_package: &str," in production
    assert "caller_task_id: u64," in production
    # The builder is defined once and called from the COMP arm only.
    assert production.count("build_acr_child_component_frame(") == 2
    # The coordinator stamps the frame from the kernel-attested sender
    # identity of the routing request...
    assert "task_identity_query(sender)" in production
    assert "caller_id.task_id," in production
    # ...and a sender with no package identity is refused honestly rather
    # than stamped with a fabricated name.
    assert "carries no package identity" in production

    # The target validates strictly: the version it speaks, the magic it
    # was asked for, bounded lengths, the platform's own package rule, UTF-8,
    # and a non-zero caller task id.
    parser = fn_body(production, "fn parse_acr_child_component_frame_expected")
    assert "ACR_CHILD_FRAME_VERSION" in parser
    assert "actual_magic != magic" in parser
    assert "magic_mismatch" in parser
    assert "is_valid_package_name(package)" in parser
    assert "task_id == 0" in parser
    assert "malformed_caller_frame" in parser
    assert "unsupported_frame_version" in parser
    assert "invalid_caller_package" in parser


def test_external_package_caller_faces_the_targets_own_declaration():
    source = read_source("crates/interos-acr/src/manager.rs")
    marker = "#[cfg(test)]"
    assert marker in source
    production = source[: source.index(marker)]

    # The variant carries the caller's real identity...
    assert "ExternalPackage { package: String, task_id: u64 }," in production
    # ...and Layer 2 re-checks the target's OWN declaration: a buggy or
    # compromised frame cannot force a non-exported component.
    authorize = fn_body(production, "fn authorize_component_caller")
    assert "ComponentCaller::ExternalPackage { .. }" in authorize
    assert "ComponentNotExported" in authorize
    # WHY the trust model is stated at the decision: the caller's grants are
    # Layer 1's responsibility -- acrd is the platform's permission registry,
    # kernel-registered and is_system, its registry deriving only from
    # kernel-verified artifacts (the same trust class Android places in
    # system-server).
    assert "Layer 1" in authorize


# ---------------------------------------------------------------------------
# One audit core: the allowlist and the forbidden list exist in exactly one
# function, and both audit entry points run the same gates.
# ---------------------------------------------------------------------------


def test_permission_allowlist_exists_in_exactly_one_function():
    source = read_source("crates/interos-android-format/src/apk.rs")
    marker = "#[cfg(test)]"
    assert marker in source
    production = source[: source.index(marker)]

    # WHY exactly one occurrence each: the allowlist is the platform's
    # decision about what a manifest declaration may become. A second copy
    # anywhere -- another function, another entry point -- is a divergence
    # path, and the two ends of one launch must not disagree.
    for perm in ALLOWLISTED_PERMISSIONS:
        assert production.count(perm) == 1, (
            f"{perm} must exist in exactly one function of the production "
            f"source, found {production.count(perm)}"
        )
    for perm in FORBIDDEN_AMBIENT_PERMISSIONS:
        assert production.count(perm) == 1, (
            f"{perm} must exist in exactly one function of the production "
            f"source, found {production.count(perm)}"
        )

    # The shared functions exist, and BOTH audit entry points delegate to
    # the one audit core -- the unattested registration/host path and the
    # attested child path are two doors into one decision.
    assert "fn forbidden_ambient_permission(" in production
    assert "fn map_allowlisted_permissions(" in production
    assert production.count("fn run_permission_audit(") == 1
    assert "self.run_permission_audit(false)" in production
    assert "self.run_permission_audit(true)" in production
    assert "pub fn audit_and_create_container(" in production
    assert "pub fn audit_permissions_with_attestation(" in production


def test_attested_audit_is_bound_to_the_kernel_verified_digest():
    source = read_source("crates/interos-android-format/src/apk.rs")
    marker = "#[cfg(test)]"
    assert marker in source
    production = source[: source.index(marker)]

    # WHY the digest parameter is not decorative: it is the caller's proof
    # that the audited bytes are the kernel-verified ones. The audit echoes
    # it into its result, so an honest log of a granted launch can name the
    # exact kernel-bound artifact the grants were derived from.
    assert "kernel_verified_digest: &[u8; 32]" in production
    assert "attested_code_digest: *kernel_verified_digest" in production
    assert "pub struct PermissionAudit" in production
    # WHY the attestation is a check and not a label: the audit must recompute
    # the digest over the bytes it audits and refuse a digest bound to other
    # bytes before the signature gate is satisfied.
    assert "Sha256::digest(artifact)" in production
    assert "computed != *kernel_verified_digest" in production
    assert "ApkError::DigestMismatch" in production
    # The attestation satisfies ONLY the signature gate; every other gate
    # runs through the same core.
    assert "!self.is_signed && !kernel_attestation_proved_signature" in production
