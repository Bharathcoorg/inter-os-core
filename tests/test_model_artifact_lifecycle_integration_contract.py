# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Contract for the system-service half of the model-artifact lifecycle.

The kernel owns the durable publication transaction. These cases prove that the
storage service reaches it only through staging and the lifecycle ABI, that the
inference service binds trust to one descriptor-bound generation, and that the
Agent Manager does not turn an install or uninstall acknowledgement into an
optimistic lifecycle state.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "userspace" / "system-service" / "src"
LIFECYCLE = SERVICE / "artifact_lifecycle.rs"
LIB = SERVICE / "lib.rs"
MODEL_OPS = SERVICE / "model_ops.rs"
BACKEND = SERVICE / "backend.rs"
AGENT_LIB = ROOT / "apps" / "agent_manager" / "src" / "lib.rs"
AGENT_MAIN = ROOT / "apps" / "agent_manager" / "src" / "main.rs"
AGENT_REGISTRY = ROOT / "apps" / "agent_manager" / "src" / "registry.rs"


def read(path: Path) -> str:
    assert path.is_file(), f"{path} is missing"
    return path.read_text(encoding="utf-8")


def function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace:index]
    raise AssertionError(f"unbalanced braces after {signature!r}")


def test_storage_publishes_staged_bytes_through_the_kernel_lifecycle_abi():
    lifecycle = read(LIFECYCLE)
    publish = function_body(lifecycle, "pub fn publish_source(")
    assert "staging_path_for(" in publish
    assert "stage_source(source_path, staging_path)" in publish
    stage = function_body(lifecycle, "fn stage_source(")
    assert "std::fs_open(staging_path, std::FS_READ | std::FS_WRITE)" in stage
    assert "std::fs_fsync(candidate_fd)" in stage
    assert "std::ArtifactReplaceRequest::new(" in publish
    assert "old_generation" in publish and "old_payload_id" in publish
    assert "std::fs_artifact_replace(&request)" in publish
    assert "std::fs_artifact_identity(candidate_fd)" in publish

    # The final path is never written as an ordinary file. The only ordinary
    # write in this flow is to the private staging candidate.
    assert "fs_open(target_path, std::FS_WRITE)" not in publish
    assert "fs_open(staging_path, std::FS_WRITE)" not in publish


def test_storage_removal_revokes_the_descriptor_bound_publication():
    lifecycle = read(LIFECYCLE)
    remove = function_body(lifecycle, "pub fn remove_target(")
    assert "std::fs_open(target_path, std::FS_READ)" in remove
    assert "std::fs_artifact_identity(fd)" in remove
    assert "std::ArtifactRemoveRequest::new(fd, generation, payload_id)" in remove
    assert "std::fs_artifact_remove(&request)" in remove
    assert "std::fs_unlink(target_path)" not in remove
    assert "file_not_found(error)" in remove
    assert "ArtifactError::Io" in remove


def test_named_installs_verify_the_catalogue_identity_before_publication():
    lib = read(LIB)
    install = function_body(lib, "pub fn install_catalogue_model(")
    assert "entry.size_bytes" in install
    assert "entry.digest" in install
    assert "publish_catalogue_candidate(entry, path)" in install
    assert "gguf::MODEL_SOURCE_TREES" in install
    assert "std::fs_write(" not in install
    assert "std::fs_unlink(" not in install

    candidate = function_body(lib, "fn publish_catalogue_candidate(")
    assert "artifact_lifecycle::publish_source(" in candidate
    assert "Some(entry.size_bytes)" in candidate
    assert "Some(entry.digest)" in candidate


def test_storage_handles_named_publication_and_revocation_requests():
    lib = read(LIB)
    run_storage = function_body(lib, "pub fn run_storage(")
    assert "std::ai::MSG_TYPE_MODEL_INSTALL" in run_storage
    assert "install_catalogue_model(&request[..len])" in run_storage
    assert "std::ai::MSG_TYPE_MODEL_UNINSTALL" in run_storage
    assert "remove_catalogue_model(&request[..len])" in run_storage
    assert "std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender)" in run_storage
    assert "artifact_lifecycle::cleanup_staging()" in run_storage
    assert "publish_model_registry();" in run_storage
    assert "std::service_heartbeat(3)" in run_storage


def test_inference_trust_names_one_kernel_publication_generation():
    """WHY the pins follow the code's shape: the device-side identity check
    was extracted from `verified_open_model` into
    `open_descriptor_matches_expected` so the run gate and the restart-restore
    path share one verification of the same facts. Every property the pins
    guarded -- the descriptor's identity measurement, the generation binding,
    the digest and size comparisons, the stat comparison and the write-bit
    refusal -- is pinned at its new home in the helper, and the caller is
    pinned to delegate to it and to re-validate the registry after the device
    check, so the extraction can neither drop a check nor be re-inlined with
    a weaker copy.
    """
    lib = read(LIB)
    trust = function_body(lib, "fn trust_current_published_artifact(")
    assert "std::fs_artifact_identity(fd)" in trust
    assert "identity.status != std::ARTIFACT_STATUS_PUBLISHED" in trust
    assert "registry.provision_artifact(" in trust
    assert "identity.generation" in trust
    assert "identity.generation != generation" in trust
    assert "registry.mark_trusted(path)" in trust

    # The device check the run gate and the restore path share. WHY each
    # comparison is pinned: together they are the whole claim that trust
    # names one immutable kernel publication -- status, generation, size and
    # digest bound to the descriptor, the stat agreeing with the kernel's
    # record, and a writable file refused.
    helper = function_body(lib, "fn open_descriptor_matches_expected(")
    assert "std::fs_artifact_identity(fd)" in helper
    assert "identity.status != std::ARTIFACT_STATUS_PUBLISHED" in helper
    assert "identity.generation != expected_generation" in helper
    assert "identity.generation == 0" in helper
    assert "identity.size != expected_size" in helper
    assert "identity.payload_id != expected_digest" in helper
    assert "stat.inode != identity.inode" in helper
    assert "stat.size != identity.size" in helper
    assert "(stat.mode & 0o222) != 0" in helper
    assert "stat.sha256 != [0; 32] && stat.sha256 != identity.payload_id" in helper
    # WHY the legacy path is pinned too: a generation-zero record still has
    # to match the bytes it reads through the descriptor.
    assert "measure_open_model_file(path, fd)?" in helper
    assert "observed != (expected_size, expected_digest)" in helper
    # WHY the helper is registry-free: the restore path holds its expected
    # identity in the ledger, not the registry; a helper that consulted the
    # registry could not serve both callers.
    assert "PROVISIONED_MODELS" not in helper

    # The caller keeps the registry lifecycle: lookup before the device
    # check, delegation to the shared helper, and re-validation after it so
    # a revocation landing mid-check withdraws the decision.
    verified = function_body(lib, "fn verified_open_model(")
    assert "registry.is_trusted(path)" in verified
    assert "registry.expected_identity_for(path)?" in verified
    assert "open_descriptor_matches_expected(path, fd, expected)?" in verified
    assert (
        "!registry.is_trusted(path) || registry.expected_identity_for(path) != Some(expected)"
        in verified
    )

    # WHY the restore path is pinned here: it passes the same device check a
    # fresh grant passes -- that sharing is the reason the extraction exists,
    # and a restore that grew its own weaker copy would silently reopen the
    # gate.
    restore = function_body(lib, "fn revalidate_trust_record(")
    assert "open_descriptor_matches_expected(path, fd, record.expected_identity())" in restore


def test_the_storage_services_trust_reports_never_allocate():
    """WHY this case: the storage service holds no heap capability.

    The kernel grants `MemoryHeap` to the inference and search services alone
    (the crate root's global-allocator comment names every daemon that holds
    no heap), and a daemon with no mapping hands the allocator a null block:
    an allocating log line in the storage service's context does not fail
    quietly, it aborts the daemon. That is what killed storaged on the
    device's first recorded trust decision -- the ledger line was written,
    and the `format!` line reporting it took the daemon down before the line
    could be logged, so the record survived on the disk while the report and
    the service did not. The two trust-ledger functions that run in the
    storage service's context may therefore format nothing; their reports go
    through the stack-buffer logger the ledger section defines. The restore
    path runs in the inference service, which does hold a heap, and is not
    bound by this case.
    """
    lib = read(LIB)
    for signature in ("fn record_model_trust_request(", "fn forget_model_trust_record("):
        body = function_body(lib, signature)
        assert "format!" not in body, (
            f"{signature} formats a log line; the storage service holds no heap "
            "capability, so an allocation in its context aborts the daemon"
        )
        assert "alloc::" not in body, (
            f"{signature} reaches for the allocating crate; the storage service "
            "holds no heap capability"
        )

    # WHY the macro itself is pinned: the functions above are only as
    # allocation-free as the reporter they route through. The macro must render
    # through the fixed stack window (`LogLine` + `core::fmt`) and hand the
    # result to the console -- it may not format into the heap itself, nor
    # reach for the allocating crate, or the guarantee above is an illusion.
    # WHY `format_args!` does not trip the `format!` pin: `format_args!` builds
    # its argument list on the stack and never allocates; the substring
    # "format!(" does not occur within "format_args!(".
    macro_start = lib.index("macro_rules! log_storaged_trust")
    macro = function_body(lib[macro_start:], "macro_rules! log_storaged_trust")
    assert "LogLine::<320>::new()" in macro
    assert "core::fmt::write" in macro
    assert "std::log(line.as_str())" in macro
    assert "format!(" not in macro
    assert "alloc::" not in macro


def test_embedding_runs_use_the_verified_descriptor():
    lib = read(LIB)
    run = function_body(lib, "pub(crate) fn run_installed_embedding_with_fd(")
    assert "verified_open_model(path, fd)" in run
    assert "weights::ModelFileDescriptor { fd }" in run

    backend = read(BACKEND)
    native = backend[backend.index("impl InferenceBackend for NativeGgufBackend") :]
    embed = function_body(native, "fn embed(")
    assert "std::fs_artifact_identity(fd)" in embed
    assert "artifact_still_admitted(" in embed
    assert "run_installed_embedding_with_fd(source_path, fd" in embed

    # WHY the rule is checked where it is written: a per-call check that
    # wildcards the generation lets a later publication inherit an earlier
    # trust decision, and a check that cannot run is not a check.
    admitted = function_body(backend, "pub fn artifact_still_admitted(")
    assert "identity.generation == model.artifact_generation" in admitted
    assert "identity.generation != 0" in admitted
    assert "None => model.artifact_generation == 0" in admitted


def test_every_model_read_is_bound_to_the_generation_it_was_admitted_for():
    backend = read(BACKEND)
    native = backend[backend.index("impl InferenceBackend for NativeGgufBackend") :]
    for signature in ("fn generate(", "fn embed("):
        body = function_body(native, signature)
        assert "artifact_still_admitted(" in body, f"{signature} does not re-check the identity"
        assert "model.artifact_generation == 0 ||" not in body, (
            f"{signature} treats an unbound generation as a match for any generation"
        )


def test_the_trust_gate_rechecks_a_publication_a_legacy_record_never_covered():
    lib = read(LIB)
    gate = function_body(lib, "pub fn model_trust_refusal(")
    assert "artifact_lifecycle::observe_published(source)" in gate
    assert "generation != 0" in gate
    assert "revoke_model_trust(source)" in gate


def test_the_registry_reader_does_not_leak_a_descriptor_on_a_read_error():
    catalogue = read(ROOT / "userspace" / "system-service" / "src" / "catalogue.rs")
    reader = function_body(catalogue, "pub fn registry_state_for(")
    close = reader.index("std::fs_close(fd)")
    read_at = reader.index("std::fs_read(fd")
    assert close > read_at, "the reader returns before it closes the descriptor"
    assert "std::fs_read(fd, &mut buf).ok()?" not in reader, (
        "a read error returns with the descriptor still open"
    )


def test_replacement_and_revocation_invalidate_runtime_state():
    lib = read(LIB)
    invalidate = function_body(lib, "pub(crate) fn invalidate_model_runtime(")
    assert "invalidate_resident_model_cache()" in invalidate
    assert "backend.active_model_by_path(path)" in invalidate
    assert "unload_model_everywhere(handle)" in invalidate

    revoke = function_body(lib, "pub fn revoke_model_trust(")
    assert "invalidate_model_runtime(source)" in revoke

    backend = read(BACKEND)
    loaded = function_body(backend, "pub fn active_model_by_path(")
    assert "artifact_generation" in loaded
    assert "pub fn bind_active_model_generation(" in backend


def test_named_install_waits_for_publication_and_registry_observation():
    model_ops = read(MODEL_OPS)
    install = function_body(model_ops, "fn install(")
    assert "std::ai::SERVICE_STORAGE_TASK_ID" in install
    assert "std::ai::MSG_TYPE_MODEL_INSTALL" in install
    assert "wait_for_publication(path, entry.size_bytes, entry.digest, after_generation)" in install
    assert "wait_for_registry_state(" in install
    assert "(entry.size_bytes, entry.digest, published.generation)" in install

    uninstall = function_body(model_ops, "fn uninstall(")
    assert "std::ai::SERVICE_STORAGE_TASK_ID" in uninstall
    assert "reclaim_uninstalled_model(path)" in uninstall
    assert "revoke_model_trust" not in uninstall


def test_a_replacement_request_cannot_accept_its_pre_request_generation():
    lib = read(LIB)
    install = function_body(lib, "fn install_model_file(")
    assert "let before = artifact_lifecycle::observe_published" in install
    assert "let after_generation" in install
    assert "model_ops::publication_satisfies" in install
    assert "(identity.size, identity.payload_id, identity.generation)" in install

    model_ops = read(MODEL_OPS)
    wait = function_body(model_ops, "fn wait_for_publication(")
    assert "after_generation" in wait
    assert "publication_satisfies" in wait
    helper = function_body(model_ops, "pub(crate) fn publication_satisfies(")
    assert "identity.generation > previous" in helper


def test_agent_manager_reads_the_complete_publication_registry_record():
    registry = read(AGENT_REGISTRY)
    catalogue = read(ROOT / "userspace" / "system-service" / "src" / "catalogue.rs")
    assert "pub const MAX_RECORD_BYTES: usize = 8192;" in registry
    assert "pub const MAX_STATE_BYTES: usize = 8192;" in catalogue
    # WHY the reader holds as many models as the catalogue can name: a reader
    # narrower than the publisher would omit a model the device really holds.
    assert "pub const MAX_MODELS: usize = 32;" in registry
    assert "pub const MAX_MODELS: usize = 32;" in catalogue
    # WHY a record that still does not fit is refused and not cut: a list that
    # holds fewer models than the device has makes the screen's absence claim
    # false.
    parse = function_body(registry, "pub fn parse(bytes: &[u8]) -> Self")
    assert "registry.status = RegistryStatus::Refused;" in parse
    assert "if registry.count >= MAX_MODELS {" in parse


def test_agent_manager_provider_state_requires_a_kernel_publication():
    agent = read(AGENT_LIB)
    manifest = read(ROOT / "apps" / "agent_manager" / "manifest.json")
    assert '"CAP_IPC_RECEIVE"' in manifest
    assert '"CAP_AI_RESOURCE_DISCOVERY"' in manifest
    assert "pub struct PublishedModelState" in agent
    assert "PublishedModelState::from_registry(&registry::ModelRegistry::measure())" in agent
    assert "install_state_from_publication(" in agent
    # WHY this case: an active package is the platform's own software, and a
    # badge that said "installed" because of it would claim model bytes the
    # device does not hold.
    for provider in ("EmbeddingGemma2", "LocalGenerative"):
        body = function_body(agent, f"impl Provider for {provider} {{")
        state = function_body(body, "fn install_state(&self, device: &DeviceState) -> InstallState")
        assert "install_state_from_publication(" in state
        assert "return InstallState::Installed;" not in state.split("install_state_from_publication(")[0], (
            f"{provider} claims an installed model before the publication was consulted"
        )
    assert "device.models.has_embedding_weights" not in function_body(
        agent, "impl Provider for EmbeddingGemma2"
    )
    assert "device.models.has_generative_weights" not in function_body(
        agent, "impl Provider for LocalGenerative"
    )
    main = read(AGENT_MAIN)
    assert (
        "self.device.models.publication = PublishedModelState::from_registry(&self.registry);"
        in main
    )
    assert main.index("if app.step_model_command()") < main.index("else if !handled")
    assert "pending_model_command" in main
    startup = function_body(main, "pub fn new() -> Self")
    assert startup.index("app.step_model_command()") < startup.index(
        "app.agent_tools = ["
    )
    assert startup.index("app.agent_tools = [") < startup.index(
        "app.dispatch_pending_model_command()"
    )


def _optimistic_agent_manager_faults(registry: str) -> list:
    apply = function_body(registry, "pub fn apply_verb_outcome(")
    lifecycle_arm = apply[
        apply.index("Verb::Install | crate::model_client::Verb::Uninstall") : apply.index(
            "crate::model_client::Verb::Load"
        )
    ]
    faults = []
    if "RegistryState::Installed" in lifecycle_arm:
        faults.append("install optimistically marks the model installed")
    if "RegistryState::Absent" in lifecycle_arm:
        faults.append("uninstall optimistically marks the model absent")
    return faults


def test_agent_manager_does_not_optimistically_mutate_publication_state():
    registry = read(AGENT_REGISTRY)
    assert _optimistic_agent_manager_faults(registry) == []
    apply = function_body(registry, "pub fn apply_verb_outcome(")
    lifecycle_arm = apply[
        apply.index("Verb::Install | crate::model_client::Verb::Uninstall") : apply.index(
            "crate::model_client::Verb::Load"
        )
    ]
    assert "ModelResidency::Unknown" in lifecycle_arm


def test_the_contract_detects_optimistic_agent_manager_state():
    registry = read(AGENT_REGISTRY)
    mutated = registry.replace(
        "self.residency[idx] = ModelResidency::Unknown;",
        "self.models[idx].state = RegistryState::Installed;\n"
        "                self.residency[idx] = ModelResidency::Unknown;",
        1,
    )
    assert mutated != registry, "the Agent Manager lifecycle arm moved; this fixture is stale"
    faults = _optimistic_agent_manager_faults(mutated)
    assert faults, "the optimistic Agent Manager mutation was not detected"


def test_a_guest_acceptance_test_proves_the_publication_survives_a_reboot():
    """WHY this case: a publication the kernel does not restore is not durable.

    The acceptance test asks the device for the model's state across three
    boots of the same writable data disk, and the runner keeps it out of the
    contract gate because it needs a live guest.
    """
    test_path = ROOT / "tests" / "qemu" / "test_model_publication_reboot.py"
    test = read(test_path)
    assert "MODEL UNINSTALL" in test
    assert "the publication did not survive the reboot" in test
    assert "the revocation did not survive the reboot" in test
    # The disk is written, not snapshotted: a snapshot would prove nothing
    # about what the next boot reads.
    assert "snapshot=on" in test
    assert '"-drive", f"format=raw,file={DATA},if=none,id=datad' in test
    # Each boot keeps its own console log: a shared log would already hold the
    # launcher's marker, and the command would be sent while the guest booted.
    assert "self.lines = []" in test
    runner = read(ROOT / "tests" / "run_all_contracts.py")
    assert '"tests/qemu/test_model_publication_reboot.py"' in runner


def test_the_local_model_slot_is_removed_through_the_lifecycle_abi():
    """WHY this case: the kernel refuses an ordinary unlink of a model
    artifact path, because a published model's name belongs to its
    publication. A removal that unlinks the file would fail on the device
    while reading as a removal in the source.
    """
    lib = read(LIB)
    remove = function_body(lib, "pub fn remove_local_model(")
    assert "artifact_lifecycle::remove_target(gguf::PATH_LOCAL_MODEL_DATA)" in remove
    assert "std::fs_unlink(" not in remove

    # The storage service answers the platform's own name for the slot, and
    # the request cannot name a path.
    run_storage = function_body(lib, "pub fn run_storage(")
    assert "std::ai::MODEL_LOCAL_SLOT_ID" in run_storage
    assert "remove_local_model()" in run_storage


def test_the_inference_service_routes_the_local_slot_removal_to_the_storage_service():
    """WHY this case: the inference service holds no filesystem write
    authority, so it asks the storage service and then measures the result.
    """
    model_ops = read(MODEL_OPS)
    local = function_body(model_ops, "fn uninstall_local_slot(")
    assert "std::ai::SERVICE_STORAGE_TASK_ID" in local
    assert "std::fs_stat(path, &mut stat_buf)" in local
    assert "reclaim_uninstalled_model(path)" in local
    # WHY the registry is not consulted: the record names the catalogue's
    # models, and the local slot is not one of them.
    assert "wait_for_registry_state" not in local

    uninstall = function_body(model_ops, "fn uninstall(")
    assert "names_local_slot(payload)" in uninstall


def test_the_agent_manager_asks_the_platform_instead_of_unlinking_a_model_file():
    """WHY this case: the app holds no model-artifact lifecycle authority, and
    the kernel refuses an ordinary unlink of a model artifact path anyway.
    """
    agent = read(AGENT_LIB)
    remove = function_body(agent, "pub fn transact_package_remove")
    assert "PackageRemoveOutcome::ModelWeightsOnDevice" in remove
    assert "std::fs_unlink(" not in remove

    main = read(AGENT_MAIN)
    remove_selected = function_body(main, "pub fn remove_selected(&mut self)")
    assert "std::fs_unlink(" not in remove_selected
    assert "Verb::Uninstall" in remove_selected
    assert "interos_std::ai::MODEL_LOCAL_SLOT_ID" in remove_selected
