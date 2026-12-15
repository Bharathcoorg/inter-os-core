#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Static contract tests for the PID1-owned InterOS service lifecycle.

These checks complement QEMU/build validation by preventing accidental drift
between the kernel lifecycle ABI, userspace SDK, and service-manager ownership
model.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def ci_workflow_text() -> str:
    """Return the CI workflow definition.

    The workflow is currently paused by renaming it to `ci.yml.disabled`, which
    keeps the definition in the repository so this contract can still verify
    that the Ring-3 service build and the QEMU crash-recovery validation remain
    gated, without registering a workflow that would consume CI minutes.
    """
    for name in ("ci.yml", "ci.yml.disabled"):
        candidate = ROOT / ".github/workflows" / name
        if candidate.exists():
            return candidate.read_text(encoding="utf-8", errors="replace")
    raise AssertionError("CI workflow definition is missing from .github/workflows")


CI_WORKFLOW = ci_workflow_text()
KERNEL_SYSCALL = ROOT / "kernel/src/syscall/mod.rs"
SDK = ROOT / "sdk/rust/interos-std/src/lib.rs"
SERVICES = ROOT / "kernel/src/services.rs"
PID1 = ROOT / "userspace/init/src/main.rs"
SCHED = ROOT / "kernel/src/task/scheduler.rs"
SERVICE_ABI = ROOT / "kernel/src/service_abi.rs"


def must(text: str, needle: str, label: str) -> None:
    assert needle in text, f"missing {label}: {needle}"


def main() -> None:
    system_service = (ROOT / "userspace/system-service/src/lib.rs").read_text(encoding="utf-8")
    storaged = (ROOT / "userspace/system-service/src/bin/storaged.rs").read_text(encoding="utf-8")
    user_task = (ROOT / "kernel/src/task/user.rs").read_text(encoding="utf-8")
    must(system_service, "pub fn run_storage() -> !", "Userspace storage service entry")
    must(system_service, 'std::service_heartbeat(3)', "storaged lifecycle heartbeat")
    assert 'std::fs_open("/data/audit.log", std::FS_WRITE)' in system_service or 'std::fs_open(4, "/data/audit.log", std::FS_WRITE)' in system_service, "storaged filesystem capability usage"
    assert "std::fs_write(fd," in system_service or "std::fs_write(4, fd" in system_service, "storaged userspace filesystem write"
    must(system_service, "std::fs_close(fd)", "storaged descriptor lifecycle")
    must(storaged, "interos_system_service::run_storage()", "storaged uses dedicated storage manager")
    services = SERVICES.read_text(encoding="utf-8")
    must(services, "ServiceId::Storage => {", "storaged capability policy")
    must(services, "CapabilityType::FileSystemRead", "storaged read capability")
    must(services, "CapabilityType::FileSystemWrite", "storaged write capability")

    # The update daemon joined the always-on set, and a daemon that joins it must
    # heartbeat: the supervisor marks a service `Failed` after
    # HEARTBEAT_TIMEOUT_TICKS of silence, PID 1's retry then answers "failed
    # service requires recovery" for a failed record that still owns a task, and
    # nothing in the service manager reaches the recovery arm. A live process the
    # platform reports as dead is the outcome this pins against.
    update_agent = (ROOT / "userspace/update-agent/src/lib.rs").read_text(encoding="utf-8")
    images = (ROOT / "kernel/src/task/images.rs").read_text(encoding="utf-8")
    must(images, '17 => UserImage { name: "updated"', "updated embedded service image slot")
    must(update_agent, "pub const SERVICE_UPDATE: u8 = 17;", "updated service slot matches the kernel's")
    must(update_agent, "ios::service_heartbeat(SERVICE_UPDATE)", "updated lifecycle heartbeat")
    must(system_service, "pub fn run_update_agent() -> !", "updated daemon entry")
    must(system_service, "update_agent::run_service()", "updated daemon delegates to the one implementation")

    syscall = KERNEL_SYSCALL.read_text(encoding="utf-8")
    sdk = SDK.read_text(encoding="utf-8")
    pid1 = PID1.read_text(encoding="utf-8")
    sched = SCHED.read_text(encoding="utf-8")

    # Kernel and SDK lifecycle ABI must stay numerically aligned.
    for name, number in (
        ("ServiceList", 81),
        ("SettingsGet", 82),
        ("SettingsSet", 83),
        ("StorageQuery", 84),
        ("FsList", 85),
        ("ServiceStart", 86),
        ("ServiceStop", 87),
        ("ServiceRecoverFailed", 88),
    ):
        must(syscall, f"{name} = {number}", f"kernel {name}")
        must(sdk, f"{name} = {number}", f"SDK {name}")

    # PID1 is the only startup owner; kernel init must only register definitions.
    must(services, "PID 1 controls startup.", "kernel startup ownership")
    must(services, "spawn_userspace_service(id as u8, parent_id)",
         "PID1-owned Ring-3 service process spawn")
    must((ROOT / "kernel/src/task/user.rs").read_text(encoding="utf-8"), "pub fn spawn_userspace_service",
         "userspace service process launcher")
    must(pid1, "std::service_start(service_id)", "PID1 service startup ABI")
    must(pid1, "std::service_recover_failed(service_id)", "PID1 recovery ABI")

    # Service-manager authority is object-scoped, not an ambient SystemControl
    # right. PID1 must hold the dedicated manager object capability and the
    # syscall gate must verify that exact object before lifecycle operations.
    must(syscall, "task.cap_table.authorize_object(CapabilityType::SystemControl, Rights::INVOKE, SERVICE_MANAGER_OBJECT)",
         "object-scoped service-manager authorization")
    user_task = (ROOT / "kernel/src/task/user.rs").read_text(encoding="utf-8")
    must(user_task, "cap_type: CapabilityType::SystemControl,", "PID1 manager capability type")
    must(user_task, "object_id: crate::syscall::SERVICE_MANAGER_OBJECT,", "PID1 manager object binding")
    must(user_task, 'expect("PID1 SystemControl capability")', "PID1 manager capability installation")

    # Service isolation and lifecycle state transitions are explicit.
    must(user_task, "CapabilityType::IpcReceive", "service IPC receive capability")
    must(services, "state: ServiceState::Starting", "starting state")
    must(services, "state: ServiceState::Failed", "failed state")
    must(services, "SERVICE_RETRY_AFTER[idx].store",
         "restart backoff reservation")
    # WHY both reaping calls are pinned and not one: the failed-service record
    # still owns its task, and both the stop path and the recovery path have to
    # reap it before the slot can be started again. The needle names the
    # variables the code uses, because a needle written against a variable that
    # was renamed drifts silently -- this one did, when the stop path started
    # carrying `record.task` instead of a local `task`.
    must(services, "scheduler.reap_child(parent_id, record.task)",
         "service stop child reaping")
    must(services, 'scheduler.reap_child(parent_id, record.task).map_err(|_| "failed service reaping failed")',
         "recovery child reaping")
    must(services, 'record.state == ServiceState::Failed && record.task != TaskId(0)',
         "failed worker cannot be started twice")
    must(services, "task.parent_id != parent_id",
         "service stop parent ownership")
    must(services, 'return Err("service is not owned by caller")',
         "cross-parent service stop rejection")
    assert "static SERVICE_LIFECYCLE_LOCK: crate::sync::Mutex<()>" in services or "static SERVICE_LIFECYCLE_LOCK: spin::Mutex<()>" in services, "serialized lifecycle transition lock"
    # WHY try_lock spellings below: a blocking lock in syscall context deadlocks
    # permanently on this uniprocessor port (syscalls run with IF masked by
    # IA32_FMASK, so a preempted holder can never release). Observed live: a
    # service heartbeat spun forever on SERVICE_RECORDS with RFLAGS.IF=0 while
    # QEMU sat at 101% CPU. Serialization is preserved — contention backs off
    # with an honest busy error instead of wedging the guest.
    must(services, "SERVICE_LIFECYCLE_LOCK.try_lock()",
         "lifecycle lock acquisition")
    must(services, "fn start_locked(id: ServiceId, parent_id: TaskId)",
         "non-recursive locked start helper")
    must(services, "start_locked(id, parent_id)",
         "recovery uses locked start helper")

    # Service capability matrix: each worker gets only the narrow authority
    # required for its current kernel-hosted boundary. Privileged hardware
    # services must not inherit unrelated process, storage, network, or control
    # powers while their dedicated ABIs are still being designed.
    for forbidden in (
        "CapabilityType::ProcessKill",
        "CapabilityType::ProcessSpawn",
    ):
        must(services, f"// forbidden:{forbidden}", f"capability isolation marker {forbidden}")
    must(services, "NetworkSend/NetworkReceive are reserved for netd's explicit data-plane policy.", "network capability policy marker")

    for marker in (
        "ServiceId::Display =>",
        "ServiceId::Storage =>",
        "ServiceId::Network =>",
        "ServiceId::Power =>",
        "ServiceId::Modem =>",
        "ServiceId::Audio =>",
        "ServiceId::Camera =>",
        "ServiceId::Sensor =>",
    ):
        must(services, marker, f"service capability policy {marker}")
    must(services, "CapabilityType::FrameBufferDirect", "display capability policy")
    must(services, "CapabilityType::FileSystemWrite", "storage write capability")
    must(services, "CapabilityType::NetworkSend", "network send capability")
    must(services, "SERVICE_POWER_CONTROL_OBJECT", "power scoped capability")
    must(services, "SERVICE_TELEPHONY_CONTROL_OBJECT", "modem scoped capability")
    must(services, "SERVICE_AUDIO_CONTROL_OBJECT", "audio scoped capability")
    must(services, "SERVICE_CAMERA_CONTROL_OBJECT", "camera scoped capability")
    must(services, "SERVICE_SENSOR_CONTROL_OBJECT", "sensor scoped capability")

    # Executable contract: PID1 must exercise the complete deterministic
    # lifecycle smoke sequence used by the QEMU vertical slice.
    must(pid1, "start_declared_services(&service_buf[..len])",
         "complete system-service bootstrap set")
    must(pid1, "match std::service_stop(11)", "PID1 service stop exercise")
    must(pid1, "std::service_start(11)", "PID1 service restart exercise")
    must(pid1, "[PID1] Service stop lifecycle contract exercised.",
         "PID1 successful stop evidence")
    must(pid1, "[PID1] Service restart lifecycle contract exercised.",
         "PID1 successful restart evidence")
    must(pid1, "std::service_list(&mut service_buf)",
         "PID1 service registry observation")
    must(pid1, "std::service_recover_failed(service_id)",
         "PID1 explicit recovery request")

    # PID1 must prove that the complete service set is running after bootstrap,
    # rather than only proving that one start syscall returned successfully.
    must(pid1, "registry_has_all_running_services(&service_buf[..len])",
         "PID1 full service bootstrap validation")
    must(pid1, "[PID1] All system services running after bootstrap.",
         "PID1 complete service bootstrap evidence")
    must(pid1, 'abi_bytes != b"1" || state != b"running"',
         "PID1 rejects non-running/invalid ABI registry entries")
    must(pid1, "fn declared_service_ids", "registry-driven service discovery")


    # Process and capability architecture must be userspace-owned and isolated.
    must(services, "heartbeat_for_task", "service heartbeat ownership check")
    must((ROOT / "kernel/src/task/user.rs").read_text(encoding="utf-8"), "CapabilityType::SystemControl", "PID1-only manager authority remains distinct")
    must(CI_WORKFLOW, "userspace/system-service/Cargo.toml", "Ring-3 service build gate")

    # Trusted userspace service ABI is explicit, versioned, and bounded.
    service_abi = (ROOT / "sdk/rust/interos-std/src/service.rs").read_text(encoding="utf-8")
    must(service_abi, 'MAGIC: [u8; 4] = *b"ISVC"', "service ABI magic")
    must(service_abi, "VERSION: u16 = 1", "service ABI version")
    must(service_abi, "pub enum Op", "service ABI operation enum")
    must(service_abi, "Register = 1", "service register operation")
    must(service_abi, "Heartbeat = 2", "service heartbeat operation")
    must(service_abi, "pub fn encode", "service ABI encoder")
    must(service_abi, "pub payload_len: u16", "service ABI payload width")
    must(services, "ServiceDescriptor", "service capability policy")
    must(sdk, "pub fn service_package_verify", "signed service package SDK ABI")

    # Signed service packages must use the RAPP verifier and the narrow
    # service namespace/capability policy before executing them.
    must(syscall, "ServicePackageVerify = 89", "service package verification syscall number")
    must(syscall, "sys_service_package_verify", "service package verification kernel ABI")
    must(syscall, "sys_service_package_launch", "verified service package launch handoff")
    must(services, "spawn_verified_rapp_process", "verified RAPP Ring-3 execution handoff")
    must(syscall, "launch_verified_package", "verified package launch enters service lifecycle registry")
    must(services, "pub fn launch_verified_package", "authoritative verified service lifecycle launcher")
    must(services, "record.state == ServiceState::Running && record.task != TaskId(0)", "verified launch duplicate-instance guard")
    must(services, 'return Err("running service is not owned by caller")', "verified launch parent ownership guard")
    must(services, "state: ServiceState::Starting", "verified launch starting transition")
    must(services, "state: ServiceState::Failed", "verified launch failure transition")
    must(services, "SERVICE_HEARTBEATS[id as usize].store", "verified launch heartbeat initialization")
    must(sdk, "ServicePackageLaunch = 91", "userspace verified service package launch ABI")
    must(sdk, "pub fn service_package_launch", "userspace verified service package launcher")
    must(syscall, 'path.starts_with("/packages/")', "service package path boundary")
    must(syscall, 'path.ends_with(".rapp")', "service package format boundary")
    must(syscall, "sys_verify_package(cap_slot, path)", "service package signed RAPP verification")
    must(syscall, "service_id_from_package_id", "trusted service package namespace")
    must(syscall, "service_capability_allowed", "service package capability policy")
    # Trusted service namespaces are package-level policy and are validated by package tests;\n    # this lifecycle contract validates the fixed wire ABI instead.
    must(sdk, "pub mod service;", "userspace trusted service ABI module")
    must(sdk, "ServicePackageVerify = 89", "userspace signed service package ABI")
    must(sdk, "ServiceHeartbeat = 90", "userspace service heartbeat ABI")
    must(sdk, "pub fn service_heartbeat", "userspace heartbeat SDK")
    must((ROOT / "userspace/system-service/src/lib.rs").read_text(encoding="utf-8"), "ci-fault-injection", "service crash fault-injection test hook")
    must(CI_WORKFLOW, "--features ci-fault-injection", "QEMU crash-recovery validation mode")

    # Supervisor must inspect scheduler state before mutating the registry
    # (order preserved; acquisitions are non-blocking per the note above).
    must(services, "SCHEDULER.try_lock()", "supervisor scheduler lock")
    must(services, "SERVICE_RECORDS.try_lock()",
         "supervisor registry update")
    must(sched, "tcb.parent_id = parent_id;", "scheduler parent assignment")

    # Scheduler ownership/reaping invariants: children are explicitly
    # attached to PID1, dead parents' live children are reparented, and reaping
    # requires both the expected parent and a terminal child state.
    must(sched, "if task.id != task_id && task.parent_id == task_id",
         "child reparenting scan")
    must(sched, "task.parent_id = TaskId(0);",
         "orphan reparenting to primordial init")
    must(sched, "&& task.parent_id == parent_id",
         "parent-scoped reaping")
    must(sched, "matches!(task.state, TaskState::Zombie | TaskState::Terminated)",
         "terminal-state reaping gate")
    must(sched, 'return Err("task cannot be terminated by lifecycle manager")',
         "protected current/kernel task termination")

    # Lifecycle termination must not recurse into the service registry while
    # scheduler lock is held; this is a lock-order invariant.
    must(sched, "Do not update the service registry while holding the scheduler lock.",
         "scheduler/service lock-order guard")

    # Force-stop lifecycle synchronous cleanup and resource leak prevention:
    must(syscall, "reap_child(parent, child_id)", "sys_app_stop child reaping")
    must(syscall, "crate::task::scheduler::run_deferred_cleanup()", "sys_app_stop synchronous deferred cleanup")
    must(sched, "crate::drivers::input::cleanup_task(entry.id)", "lifecycle input queue cleanup")
    must(sched, "crate::gui::BUFFER_MANAGER.lock().release_owned_by(entry.id.0)", "lifecycle display buffer cleanup")

    print("service lifecycle contract: PASS")


if __name__ == "__main__":
    main()


def test_pid1_does_not_duplicate_the_kernel_service_set():
    pid1 = PID1.read_text(encoding="utf-8")
    assert "const SERVICES: [u8; 11]" not in pid1
    assert "for service_id in 1u8..=11u8" not in pid1
    assert "seen == 0x07ff" not in pid1


def _fn_body(source: str, signature: str) -> str:
    """Return one function body, so a rule about a function cannot be met by another."""
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise AssertionError(f"unbalanced body for {signature}")


def _latch_defects(heartbeat: str) -> list:
    defects = []
    if "record.task != task_id" not in heartbeat:
        defects.append("a heartbeat from a task other than the recorded worker is accepted")
    if "record.state != ServiceState::Running" in heartbeat:
        defects.append("a Failed record refuses its own live worker forever")
    if "worker_is_live(task_id)" not in heartbeat:
        defects.append("revival does not require the recorded task still to live")
    if "state: ServiceState::Running" not in heartbeat:
        defects.append("a live worker's heartbeat does not restore Running")
    return defects


def test_a_service_latched_failed_can_still_speak_for_itself():
    """Supervision marks a heartbeat-stale record Failed, so the worker itself has
    to be able to prove it is still alive -- or a busy stretch at boot reports a
    working service as failed forever, and every reader that gates on the registry
    stops asking it. Observed live: inference answered IPC while the registry read
    "failed", and the app refused to send a prompt."""
    services = SERVICES.read_text(encoding="utf-8")
    heartbeat = _fn_body(services, "pub fn heartbeat_for_task")
    assert _latch_defects(heartbeat) == []
    # A worker that truly died cannot send a heartbeat, so PID 1's recovery of the
    # dead remains the only way a service is replaced.
    recover = _fn_body(services, "pub fn recover_failed")
    assert 'Err("failed service task is not terminal")' in recover, \
        "recovery still refuses to replace a live task"


def test_the_contract_can_fail():
    heartbeat = _fn_body(SERVICES.read_text(encoding="utf-8"), "pub fn heartbeat_for_task")
    # WHY the revival is faulted by rewriting the state it writes rather than by
    # deleting the block: the block's shape is the implementation's business, but
    # the rule it carries -- a live worker's report restores Running -- is not.
    # A synthetic that hunts for today's formatting stops faulting the rule the
    # moment the code is written another way, which is the moment the rule
    # stops being checked.
    re_latched = heartbeat.replace(
        "if record.state == ServiceState::Failed && !worker_is_live(task_id) {",
        "if record.state != ServiceState::Running {",
    ).replace(
        "Some(ServiceRecord { id, task: task_id, state: ServiceState::Running, generation: record.generation })",
        "Some(ServiceRecord { id, task: task_id, state: ServiceState::Failed, generation: record.generation })",
    )
    assert _latch_defects(heartbeat) == []
    assert _latch_defects(re_latched), "a heartbeat rule that re-latches a Failed record was accepted"

def test_boot_recovery_is_durable_and_health_confirmation_is_wired():
    recovery = (ROOT / "kernel/src/recovery.rs").read_text(encoding="utf-8")
    services = SERVICES.read_text(encoding="utf-8")
    for token in ("pub durable: bool", "RecoveryError", "fn commit_transition", "persistent::commit_kind", "RecoveryError::Storage", "RecoveryError::CorruptRecord", "RecoveryError::NotDurable"):
        assert token in recovery
    assert "let all_critical_running" in services
    assert "recovery.confirm_boot()" in services
