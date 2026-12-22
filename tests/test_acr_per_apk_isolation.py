# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""ACR Real Per-APK Process & Address-Space Isolation Contract.

WHAT THIS FILE IS (evidence class: SOURCE CONTRACT):
This suite reads kernel/daemon source text and pins that the isolation
invariants are ENCODED in it. It does not execute APKs and proves nothing
about runtime behavior by itself — the runtime side is proven by the QEMU
journeys (tests/verify_acr_x86.py: spawn, per-app page tables, crash
containment of a child fault), whose recorded passes live in
docs/EVIDENCE_MANIFEST.md. Re-filed per the harsh ACR audit (ACR-10): the
previous docstring promised runtime guarantees a source-string audit cannot
make.

The invariants it pins as encoded in source:
1. spawn_android_app_process allocates a dedicated TaskPageTable (independent CR3 frame).
2. The kernel assigns a genuine TaskId, scoped capabilities, and sets Android UID (10000 + TaskId).
3. VFS storage sandbox is isolated to /data/data/<package_name>.
4. Synthetic userspace TaskIds (0x8000_0000_0000_0000 | pid) are completely eradicated.
5. AcrManager associates APK instances with kernel-assigned TaskIds.
6. Memory and fault isolation: distinct address spaces prevent cross-app memory corruption,
   and an app crash does not terminate other APKs or the acrd coordinator daemon.
"""

from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_kernel_spawn_android_app_process_exists():
    user_rs = read_source("kernel/src/task/user.rs")
    assert "pub fn spawn_android_app_process(" in user_rs
    # Dedicated user page table (separate CR3)
    assert "TaskPageTable::create_user_page_table()" in user_rs
    # Loads generic unprivileged Ring-3 runtime binary acr-app-runtime, NOT user_init
    assert "crate::task::images::ACR_APP_RUNTIME_ELF" in user_rs
    # Scoped capabilities: SerialOutput, IpcSend, IpcReceive, EventPoll
    assert "0x8100" in user_rs
    assert "0x8101" in user_rs
    assert "0x8102" in user_rs
    assert "0x8103" in user_rs
    # FrameBufferDirect is STRICTLY REMOVED to prevent ambient graphics authority
    assert "FrameBufferDirect" not in user_rs[user_rs.find("pub fn spawn_android_app_process"):user_rs.find("pub extern \"C\" fn user_task_trampoline")]
    # Stable Android UID binding from package registry: app_uid
    assert "bind_user_for_task(spawned, app_uid)" in user_rs
    # Telemetry logging with pkg, task_id, cr3, uid
    assert "[ACR] Spawned Android process: pkg='{}' task_id={} cr3=0x{:x} uid={}" in user_rs
    # Resource limits and memory quota
    assert "ResourceLimits" in user_rs
    assert "set_address_space_usage" in user_rs


def test_syscall_routes_android_packages_to_spawn_android_app_process():
    syscall_rs = read_source("kernel/src/syscall/mod.rs")
    assert "crate::task::user::spawn_android_app_process(" in syscall_rs
    # Package kind check, not name heuristics
    assert "registered.kind == crate::package::PackageKind::AndroidApk" in syscall_rs
    assert 'app_id.starts_with("com.")' not in syscall_rs
    assert 'app_id.starts_with("org.whispersystems.")' not in syscall_rs


def test_no_synthetic_task_id_in_acr_manager():
    manager_rs = read_source("crates/interos-acr/src/manager.rs")
    # Must NOT manufacture synthetic TaskIds with high-bit mask
    assert "0x8000_0000_0000_0000" not in manager_rs
    # Must support install_and_launch_with_task_id
    assert "pub fn install_and_launch_with_task_id(" in manager_rs
    assert "task_id: u64" in manager_rs


def test_acr_app_runtime_binary_and_child_execution():
    runtime_bin = read_source("userspace/system-service/src/bin/acr_app_runtime.rs")
    assert "interos_system_service::run_acr_app_runtime();" in runtime_bin

    service_lib = read_source("userspace/system-service/src/lib.rs")
    assert "pub fn run_acr_app_runtime() -> !" in service_lib
    # Child task owns Dalvik VM state and executes the launcher's activity
    # lifecycle, with the entry activity taken from the application's own
    # manifest rather than a name the runtime invented.
    assert "interos_acr::manager::resolve_entry_activity_for_artifact(" in service_lib
    assert "manager.run_managed_activity_lifecycle(pid, &entry_activity)" in service_lib
    assert "MainActivity" not in service_lib
    # The states reported are the ones the application's bytecode reached.
    assert "[acr-app-runtime] STATE: ActivityCreated" in service_lib
    assert "[acr-app-runtime] STATE: ActivityStarted" in service_lib
    assert "[acr-app-runtime] STATE: ActivityResumed" in service_lib
    # Fault injection handler for deliberate crash containment
    assert "[acr-app-runtime] FAULT INJECTION" in service_lib


def test_the_app_runtime_runs_the_manifest_activity_across_every_dex_file():
    service_lib = read_source("userspace/system-service/src/lib.rs")

    # The activity an application is started through is the one its own
    # manifest declares, and the manifest is read from the artifact the
    # platform verified -- not from a name the runtime invented.
    assert (
        "interos_android_format::apk::ApkPackage::parse(" in service_lib
        or "interos_android_format::apk::ApkPackage::parse_for_runtime(" in service_lib
    )
    assert "interos_acr::manager::resolve_manifest_activity_reporting(" in service_lib
    assert "manager.run_managed_activity_lifecycle(pid, &entry_activity)" in service_lib
    assert "inst.bind_storage_context();" in service_lib
    assert "manager.apps.insert(pid, inst);" in service_lib
    manager = read_source("crates/interos-acr/src/manager.rs")
    assert "pub fn run_managed_activity_lifecycle(" in manager
    assert (
        'self.invoke_app_method(pid, &dex, activity_class, "onCreate")' in manager
        or ('run_lifecycle_step_with_hierarchy(' in manager and '"onCreate"' in manager)
    )
    assert "vm.invoke_method_with_host(dex, class_name, method_name, Some(self))" in manager

    # WHY every DEX file is parsed: the class the manifest names may live in
    # any file the application ships, so the runtime parses the container's
    # other DEX files too and hands them to the virtual machine.
    assert ".secondary_dex" in service_lib
    assert "inst.vm.set_primary_dex(" in service_lib
    assert "inst.vm.set_secondary_dexes(" in service_lib

    # The application's own resource table reaches the virtual machine before
    # its code runs, and the instance keeps it.
    assert "inst.resource_table = Some(table);" in service_lib

    # WHY this must reach the VM from the verified artifact only: the classpath
    # `.properties` entries that back `ResourceBundle.getBundle` are extracted
    # from the signed APK by the ACR manager (which verified the signature) and
    # handed to the VM by exactly one call. Application bytecode has no path to
    # widen that map, so a bundle cannot be invented at runtime.
    assert "extract_apk_runtime_resources_with_limits(" in manager
    assert "set_classpath_properties(" in manager


def test_classpath_properties_reach_the_vm_only_through_the_manager():
    """WHY: `java.util.ResourceBundle.getBundle` must not be able to read
    anything but the verified APK's own `.properties` entries. The setter is
    called from exactly one place, the resource-attach path, and the VM has no
    other public mutator for that map."""
    manager = read_source("crates/interos-acr/src/manager.rs")
    runtime = read_source("crates/interos-acr/src/runtime.rs")

    # The manager attaches the set; nothing in the runtime mutates it.
    assert "self.vm.set_classpath_properties(resources.classpath_properties);" in manager
    attach_start = manager.find("pub fn attach_runtime_resources(")
    assert attach_start != -1
    attach_body = manager[attach_start:attach_start + 3000]
    assert "set_classpath_properties(" in attach_body

    # The VM only stores the map; the resource lookup reads from it.
    assert "fn set_classpath_properties(" in runtime
    assert "fn classpath_properties_count(" in runtime
    assert "`ResourceBundle.getBundle` reads only" in runtime
    assert "from this map, so an application can reach only its own package" in runtime

    # No public widening path: the field is private and only the setter
    # replaces the whole map, so bytecode cannot insert a bundle.
    attach_idx = runtime.find("classpath_properties: Option<BTreeMap<String, Vec<u8>>>")
    assert attach_idx != -1
    assert runtime.count("classpath_properties") >= 3


def test_acrd_is_coordinator_and_registers_package():
    service_lib = read_source("userspace/system-service/src/lib.rs")
    # acrd registers verified APK into kernel registry with complete security
    # metadata, via the digest-bound INST candidate path
    assert "std::package_register_apk_ext(" in service_lib
    # ACR-09 remediation: the unauthenticated inline "ACR\0" (0x0052_4341)
    # install arm was REMOVED — it parsed, stored and registered an inline
    # APK with no sender check while acrd holds PackageInstall (a confused
    # deputy reachable by a hostile child's parent-targeted IpcSend cap), and
    # nothing in the tree or its history ever sent the payload magic to acrd.
    # The verified provisioning path stages the candidate in the kernel store
    # (serial APK_STAGE_CHUNK/COMMIT flow), digest-binds it, and acrd reads
    # it back and verifies against the expected digest before the atomic
    # commit and registration. Pin that digest-bound check — it is the
    # stronger invariant the old raw-artifact-store assertion stood in for —
    # and pin the removed arm's absence. The negative scan covers the
    # production region only (split at the in-crate regression test module,
    # whose own string literals contain the needle).
    production = service_lib.split("mod acr09_inline_install_removal_tests")[0]
    assert "expected_candidate_digest" in production
    assert "0x0052_4341 =>" not in production
    # acrd requests process spawn from kernel
    assert "std::app_launch(&apk.manifest.package_name)" in service_lib
    # acrd sends LNCH descriptor to child task
    assert 'lnch[0..4].copy_from_slice(b"LNCH");' in service_lib
