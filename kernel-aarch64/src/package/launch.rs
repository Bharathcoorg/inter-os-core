// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 package launch integration (Step 5 of the cross-arch parity plan).
//!
//! Steps 2-4 gave the device durable package state: the blob store (journal
//! kind 5) holds the signed container, the registry (kind 1) holds the record,
//! and the capability-41 lifecycle is the only way in. An Active record was
//! the launch authority — but nothing resolved one into a running task. This
//! module is that resolution, mirroring the x86 `launch_registered_package`
//! semantics decision for decision:
//!
//! 1. the registry record is resolved and must be **Active** (any other state
//!    or no record is [`PackageError::FileNotFound`] — a Staged or RolledBack
//!    record is not launchable, exactly as on x86);
//! 2. the revocation state is **re-read at launch**: a package or a publisher
//!    key revoked after the installation is refused here, so a revocation
//!    takes effect on the next launch rather than only on the next install;
//! 3. launch is **single-instance per device**: a live task already named
//!    after the package returns its id (and raises its surfaces) instead of
//!    spawning a second copy;
//! 4. the stored blob is read through the blob store's **verified read**
//!    (`read_all_verified`: the store's own digest of the whole container) and
//!    re-parsed with the Step 3 verifier — the container's payload digest and
//!    Ed25519 signature are re-checked at launch, not trusted from install
//!    time;
//! 5. the parsed manifest is **bound to the registry record** by package id,
//!    version, signer identity and payload digest (the x86
//!    `rapp_blob_matches_registry` contract): a cap-41 holder that wrote a
//!    blob for an id/version it did not sign cannot launch through the record;
//! 6. the payload bytes are loaded as a **real AArch64 ELF** by
//!    [`crate::elf::load_elf`] — the same loader the embedded-image launch
//!    path uses — and the task is spawned with the payload in its own isolated
//!    address space. A payload that is not a loadable ELF is refused
//!    [`PackageError::PayloadNotExecutable`] (ENOEXEC); the bytes are
//!    authentic but this device cannot execute them.
//!
//! ## The task name binds the uninstall live-task check
//!
//! The lifecycle's uninstall refuses while a task named `pkg_id` (or
//! `app_pkg_id`) is live. The launch path names the spawned task **exactly
//! `pkg_id`**, interned into a bounded static pool
//! ([`intern_package_name`], mirroring the x86 `intern_package_name` pattern:
//! deduplicated, `Box::leak`-bounded, no rewriting). WHY a refusal and not the
//! x86 overflow fallback label: every successfully launched task's name must
//! bind the live-task check, and a fallback name would silently break that
//! binding — the pool is bounded at [`MAX_INTERNED_PACKAGE_NAMES`] entries
//! (≤ ~2.1 KiB of leaked name storage) and a launch beyond it is refused
//! [`PackageError::NamePoolExhausted`] instead. The id grammar caps ids at 32
//! bytes, and interning is only reached after a registry match, so the pool
//! bound is the only growth vector and it is closed.
//!
//! ## Capability posture: derived from the launch-time verified manifest
//!
//! x86 derives the child's capabilities from the verified manifest
//! (`capabilities_from_rapp_with_trust`). This architecture does the same,
//! through [`capabilities_from_verified_manifest`]: the manifest parsed and
//! re-verified at steps 4-6 above (container digest, Ed25519 signature,
//! registry binding) is the ONLY input — untrusted bytes are never re-parsed
//! separately, and no trust-store state beyond what launch already re-checks
//! is consulted. The derivation is an explicit allowlist
//! ([`manifest_cap_mapping`]): an id is granted only when this architecture's
//! `CapabilityType` enum carries the x86 type of the SAME NAME at that raw
//! id, at exactly the rights the x86 derivation assigns (untargeted, like
//! every built-in ladder grant). Everything else a manifest declares is
//! DROPPED fail-closed and logged, never guessed:
//!
//! * consent-gated ids 4/7/8 (camera/microphone/location): x86 refuses them
//!   without system platform trust, and this architecture's raw 7/8 are
//!   `ProcessSpawn`/`ProcessKill` — mapping them through `from_raw` would
//!   repeat exactly the bug the x86 derivation documents it fixed;
//! * platform-publisher-gated ids 11/12/13/14/18/22/27/41
//!   ([`rapp::requires_platform_publisher`]): the launch path has no
//!   platform-trust distinction to consult (the manifest carries a raw key,
//!   not a publisher identity), so granting them would widen authority beyond
//!   what launch verifies — fail-closed exclusion;
//! * IPC ids 5/6: the arch enforcement rights differ from the x86 derivation
//!   rights (this kernel's `SYS_IPC_SEND` gate authorises `IpcSend`/`INVOKE`,
//!   x86 grants `WRITE` scoped to the parent), so one manifest id would mean
//!   different authority on each arch — excluded, not guessed;
//! * ids with no arch equivalent at all (15/16 shared-memory, 19..=23
//!   service-object control, 25/26/28 differently-named types, 40).
//!
//! The `SYS_LOG` syscall (3) is gated on the derived `SerialOutput`/`WRITE`
//! (x86 `sys_log` parity — `syscall.rs`): a package that declares id 1 logs,
//! a package that declares nothing is refused -EACCES before a single user
//! byte is read. The boot self-test's denial case proves the refusal on a
//! real launched task. Capability 41 is minted to no application by this
//! path; the launch surface's caller gate (the `SYS_APP_LAUNCH` arm's
//! `SystemResource`/`ProcessSpawn` check — this architecture's adaptation of
//! the x86 launcher/service-manager requirement) stands in front of it.
//!
//! ## What the boot self-test proves (and what it deliberately does not)
//!
//! [`boot_selftest`] stages a candidate whose payload is a **real AArch64 ELF**
//! (the same minimal static template the 50-cycle process-lifecycle test in
//! `main.rs` uses — the embedded app binaries are event-loop daemons that do
//! not exit, so the minimal ELF is the only payload that can honestly execute
//! and exit cleanly inside a boot self-test), installs it through the REAL
//! capability-41 lifecycle, launches it through [`launch_registered_package`],
//! observes the task spawn, proves uninstall is refused EBUSY **while the task
//! is live** (binding the live-task check to the launch name), drives the task
//! through EL0 so the payload's own instructions execute (SYS_GET_TASK_ID,
//! then SYS_EXIT), reaps it with zero frame/task residue, proves the uninstall
//! succeeds after exit, and leaves the device exactly as found (pre-test
//! registry image re-committed, the pre-test trust/CRL images re-committed and
//! the in-memory trust store re-restored from them so the RAM-only test root
//! and its withdrawal leave no durable trace a later owner trust verb could
//! commit, trust root withdrawn, candidate file removed, blob store
//! round-tripped by the install/uninstall pair).
//!
//! WHAT IT DELIBERATELY DOES NOT DO: it does not stage through a host-side
//! supply path (the `.rapp` candidate is staged through the VFS like the
//! lifecycle self-test's; the real supply path — host-side package staging
//! verbs — is out of this step's scope), it does not drive the launch through
//! user-memory syscall plumbing (the arm's gate is probed uncredentialed; the
//! name-read plumbing is the arm's existing, already-exercised code), and it
//! does not claim scheduler-driven execution: the task is driven synchronously
//! exactly as the established 50-cycle process-lifecycle test drives its
//! children, because the boot self-test runs before the service loop that
//! would schedule it.
//!
//! ## The trust-leak this self-test closes (Step 5b)
//!
//! The grant is RAM-only but the store is not: the in-memory withdrawal removes
//! the key from the revocation list while it stays in `trusted_keys` (revocation
//! does not remove a granted root), and the owner-facing `RAPP_TRUST` verb
//! commits the WHOLE in-memory trust store. A verb fired after this self-test's
//! grant would therefore make the publicly-known self-test seed a durable root,
//! restored as a trusted publisher root on the next boot — a backdoor-shaped
//! state from a self-test key. So the self-test snapshots the pre-self-test
//! kind-3 (trust roots) and kind-2 (CRL) images at once and re-commits and
//! re-restores them at EVERY exit (all early returns and the final path), the
//! same pairing the RISC-V launch self-test uses (see
//! `kernel-riscv64/src/package/launch.rs`). The in-memory withdrawal is kept;
//! the image restore is what closes the leak.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use interos_kernel_core::package::store::PACKAGE_BLOB_STORE;

use crate::capability::{CapabilityTable, CapabilityType, Rights};
use crate::package::lifecycle::{
    self, uninstall_package, PackageError, CANDIDATE_DIR,
};
use crate::package::rapp::{self, RappArch, RevocationReason};
use crate::package::registry::{PackageState, PACKAGE_REGISTRY};
use crate::task::{SCHEDULER, TaskState};

/// Maximum number of distinct package names interned for task naming.
///
/// WHY 64: the registry caps live records at 32 and single-instance launch
/// means at most 32 concurrently-named tasks; 64 gives headroom for in-boot
/// uninstall/reinstall churn while bounding the leaked name storage at
/// 64 * 33 bytes (~2.1 KiB). x86 interns up to 128 with a fallback label on
/// overflow; this architecture refuses instead (see the module documentation —
/// a fallback name would break the live-task binding this step guarantees).
const MAX_INTERNED_PACKAGE_NAMES: usize = 64;

/// The bounded intern pool: leaked `&'static str` names, deduplicated by
/// equality, never rewritten. WHY leaked and bounded: `TaskControlBlock.name`
/// is a `&'static str`, so a dynamically named task needs storage that
/// outlives the launching call; the pool bound is the only growth vector and
/// exhaustion is a named refusal, not an unbounded leak.
static INTERNED_PACKAGE_NAMES: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// Interns `package_id` as the task name for a launched package task.
///
/// Only reached after a registry match, so the id has passed the storage
/// grammar (1..=32 UTF-8 bytes) and is valid to leak as-is. An id already in
/// the pool returns the existing name (dedup); a full pool is a named refusal.
fn intern_package_name(package_id: &str) -> Result<&'static str, PackageError> {
    let mut pool = INTERNED_PACKAGE_NAMES.lock();
    if let Some(&existing) = pool.iter().find(|&&name| name == package_id) {
        return Ok(existing);
    }
    if pool.len() >= MAX_INTERNED_PACKAGE_NAMES {
        return Err(PackageError::NamePoolExhausted);
    }
    let leaked: &'static str = Box::leak(String::from(package_id).into_boxed_str());
    pool.push(leaked);
    Ok(leaked)
}

/// The explicit RAPP-manifest-id -> AArch64-capability allowlist.
///
/// WHY an allowlist and WHY exactly these ids: a manifest id is granted only
/// when this architecture's [`CapabilityType`] enum carries the x86 type of
/// the SAME NAME at that raw id, and the rights mirror the x86 derivation
/// (`kernel/src/task/user.rs`, `capabilities_from_rapp_with_trust`) exactly —
/// never wider, never narrower. Every other declarable id
/// (`1..=32` plus `{40, 41, 42}`, the parser's ladder) is dropped
/// fail-closed by [`capabilities_from_verified_manifest`]; the module
/// documentation lists the exclusion classes and their reasons. The rights
/// bit values are identical across the two capability spaces (READ = 1<<0,
/// WRITE = 1<<1, INVOKE = 1<<5), so the mirror is exact.
///
/// | id | x86 type (rights)                | x86 derivation line |
/// |----|----------------------------------|---------------------|
/// |  1 | SerialOutput (WRITE)             | kernel/src/task/user.rs:835 |
/// |  2 | FrameBufferDirect (WRITE)        | kernel/src/task/user.rs:836 |
/// |  3 | TimerTickRead (READ)             | kernel/src/task/user.rs:837 |
/// |  9 | FileSystemRead (READ)            | kernel/src/task/user.rs:856 |
/// | 10 | FileSystemWrite (WRITE)          | kernel/src/task/user.rs:857 |
/// | 17 | EventPoll (READ \| INVOKE)       | kernel/src/task/user.rs:868 |
/// | 24 | RealtimeClockRead (READ)         | kernel/src/task/user.rs:875 |
/// | 29 | MemoryHeap (READ \| WRITE)       | kernel/src/task/user.rs:887 |
/// | 30 | ProcessThreads (INVOKE)          | kernel/src/task/user.rs:889 |
/// | 31 | InferenceService (READ \| INVOKE)| kernel/src/task/user.rs:909 |
/// | 32 | SearchService (READ \| INVOKE)   | kernel/src/task/user.rs:912 |
/// | 42 | SurfaceCreate (WRITE)            | kernel/src/task/user.rs:925 |
fn manifest_cap_mapping(id: u16) -> Option<(CapabilityType, Rights)> {
    match id {
        1 => Some((CapabilityType::SerialOutput, Rights::WRITE)),
        2 => Some((CapabilityType::FrameBufferDirect, Rights::WRITE)),
        3 => Some((CapabilityType::TimerTickRead, Rights::READ)),
        9 => Some((CapabilityType::FileSystemRead, Rights::READ)),
        10 => Some((CapabilityType::FileSystemWrite, Rights::WRITE)),
        17 => Some((CapabilityType::EventPoll, Rights::READ | Rights::INVOKE)),
        24 => Some((CapabilityType::RealtimeClockRead, Rights::READ)),
        29 => Some((CapabilityType::MemoryHeap, Rights::READ | Rights::WRITE)),
        30 => Some((CapabilityType::ProcessThreads, Rights::INVOKE)),
        31 => Some((CapabilityType::InferenceService, Rights::READ | Rights::INVOKE)),
        32 => Some((CapabilityType::SearchService, Rights::READ | Rights::INVOKE)),
        42 => Some((CapabilityType::SurfaceCreate, Rights::WRITE)),
        _ => None,
    }
}

/// Derives the launched task's capability table from the launch-time
/// VERIFIED manifest — the same manifest steps 4-6 re-verified (container
/// digest, Ed25519 signature) and bound to the registry record. The manifest
/// is the only input: no bytes are re-parsed, and no trust-store state beyond
/// what launch already re-checks is consulted.
///
/// Fail-closed rules:
/// * only [`manifest_cap_mapping`] ids are granted, at exactly the x86
///   derivation rights, untargeted (the same shape every built-in ladder
///   grant uses);
/// * every other declared id is DROPPED and the distinct dropped ids are
///   logged once, loudly — never guessed into a neighbouring type;
/// * a declaration set too large for one table ([`MAX_CAPS`]) refuses the
///   spawn ([`PackageError::TaskSpawnRefused`], the spawn-resource refusal —
///   x86 answers its table-full case by refusing the spawn too), never a
///   truncated grant set: a package either runs with its full derived
///   authority or not at all.
fn capabilities_from_verified_manifest(
    manifest: &rapp::RappManifest,
) -> Result<CapabilityTable, PackageError> {
    let mut caps = CapabilityTable::new();
    let mut dropped: Vec<u16> = Vec::new();
    for &id in &manifest.capabilities {
        match manifest_cap_mapping(id) {
            Some((cap_type, rights)) => {
                if caps.mint(cap_type, rights, None).is_err() {
                    crate::kprintln!(
                        "[PACKAGE] launch refused: the manifest of '{}' declares more mappable capabilities than one table holds ({}); the spawn is refused fail-closed, never with a truncated grant set.",
                        manifest.package_id,
                        crate::capability::MAX_CAPS
                    );
                    return Err(PackageError::TaskSpawnRefused);
                }
            }
            None => {
                // WHY deduplicated and bounded: the parser admits up to 1024
                // declarations but only 35 distinct declarable ids, so the
                // distinct-drop set is small; the bound keeps the log line
                // bounded even if the parser ladder ever widens.
                if !dropped.contains(&id) && dropped.len() < 64 {
                    dropped.push(id);
                }
            }
        }
    }
    if !manifest.capabilities.is_empty() {
        crate::kprintln!(
            "[PACKAGE] launch: '{}' derives {} of {} declared manifest capabilities through the allowlist (x86-parity rights); unmapped ids dropped fail-closed (never guessed): {:?}.",
            manifest.package_id,
            caps.entries.len(),
            manifest.capabilities.len(),
            dropped
        );
    }
    Ok(caps)
}

/// Launches the package the durable registry holds for `pkg_id`.
///
/// The kernel's own authority path, mirroring x86's `launch_registered_package`
/// decision for decision (see the module documentation for the full chain).
/// The caller gate is NOT re-checked here: on x86 the `sys_app_launch` arm
/// holds the launcher/service-manager gate and this function trusts it, and on
/// this architecture the `SYS_APP_LAUNCH` arm's `SystemResource`/`ProcessSpawn`
/// gate stands in front of this call. `parent_id` is the spawning task's id;
/// it becomes the child's `parent_id`, which is what binds the child for
/// reaping.
pub fn launch_registered_package(pkg_id: &str, parent_id: u32) -> Result<u32, PackageError> {
    // 1. The persistent registry is the launch authority. A blob or a caller's
    //    knowledge of an id is not executable authority.
    let registered = PACKAGE_REGISTRY.lock().find_snapshot(pkg_id);
    let registered = match registered {
        Some(entry) if entry.state == PackageState::Active => entry,
        // No record, or a record that is not Active: not launchable. WHY the
        // same error for both: x86 answers FileNotFound for a missing record
        // and for a non-Active one; the caller learns nothing it should not.
        _ => return Err(PackageError::FileNotFound),
    };

    // 2. The revocation state is re-read at launch. A package or a publisher
    //    revoked after the installation is refused here, so the revocation
    //    takes effect on the next launch rather than only on the next install.
    {
        let trust = rapp::PACKAGE_TRUST.lock();
        if trust.is_package_revoked(pkg_id) {
            crate::kprintln!(
                "[PACKAGE] launch refused: package '{}' is on the revocation list.",
                pkg_id
            );
            return Err(PackageError::PermissionDenied);
        }
        if trust.is_key_revoked(&registered.signer_identity) {
            crate::kprintln!(
                "[PACKAGE] launch refused: the publisher of '{}' is revoked.",
                pkg_id
            );
            return Err(PackageError::PermissionDenied);
        }
    }

    // 3. Single-instance per device: a live task already named after the
    //    package IS the package running; raise its surfaces and return it
    //    instead of spawning a second copy (the x86 contract).
    {
        let sched = SCHEDULER.lock();
        let existing = sched.tasks.iter().find(|task| {
            task.name == pkg_id
                && matches!(
                    task.state,
                    TaskState::Ready | TaskState::Running | TaskState::Blocked
                )
        });
        if let Some(existing) = existing {
            let existing_id = existing.id;
            drop(sched);
            let _ = crate::display::SURFACE_MANAGER
                .lock()
                .raise_surfaces_for_task(existing_id);
            return Ok(existing_id);
        }
    }

    // 4. The stored blob, read through the store's verified read: the store's
    //    own digest of the whole stored container is re-checked here.
    let blob = PACKAGE_BLOB_STORE.lock().get(pkg_id).cloned();
    let blob_bytes = match blob {
        Some(blob) => match blob.read_all_verified() {
            Ok(bytes) => bytes,
            Err(()) => {
                crate::kprintln!(
                    "[PACKAGE] launch refused (integrity): the stored payload of '{}' is unreadable or its container digest mismatches.",
                    pkg_id
                );
                return Err(PackageError::IntegrityViolation);
            }
        },
        // WHY IntegrityViolation and not FileNotFound: the record says Active
        // but the payload is gone — a registry/store state contradiction (the
        // lifecycle's own rollback log calls this ghost state), not a merely
        // missing file.
        None => {
            crate::kprintln!(
                "[PACKAGE] launch refused (integrity): the registry record for '{}' is Active but no payload is stored.",
                pkg_id
            );
            return Err(PackageError::IntegrityViolation);
        }
    };

    // 5. Re-verify the container with the Step 3 verifier: payload digest,
    //    Ed25519 signature, revocation and trust are all re-checked at launch,
    //    not trusted from install time.
    let manifest = match rapp::parse_rapp(&blob_bytes) {
        Ok(manifest) => manifest,
        Err(err) => {
            crate::kprintln!(
                "[PACKAGE] launch refused (integrity): the stored container of '{}' failed re-verification ({}).",
                pkg_id,
                err.reason_token()
            );
            return Err(PackageError::IntegrityViolation);
        }
    };

    // 6. Bind the verified manifest to the registry record (the x86
    //    `rapp_blob_matches_registry` contract): id, version, signer identity
    //    and payload digest must all agree with the record. A cap-41 holder
    //    that wrote a blob for an id/version it did not sign fails here.
    if manifest.package_id != registered.package_id
        || manifest.version != registered.version
        || manifest.publisher_key != registered.signer_identity
        || manifest.payload_digest != registered.code_digest
        || manifest.payload_len == 0
    {
        crate::kprintln!(
            "[PACKAGE] launch refused (authenticity/integrity): the stored blob does not match the registry record for '{}'.",
            pkg_id
        );
        return Err(PackageError::IntegrityViolation);
    }

    // 7. The device arch gate, re-applied at launch (the record was arch-gated
    //    at install; a swapped container cannot reach here past step 6, but
    //    the gate is the device check and it stands at every entry).
    if !rapp::arch_matches_device(manifest.arch) {
        return Err(PackageError::UnsupportedArch);
    }

    // 8. The payload bytes, bounds-checked.
    let payload_end = manifest
        .payload_offset
        .checked_add(manifest.payload_len)
        .ok_or(PackageError::InvalidArguments)?;
    if payload_end > blob_bytes.len() {
        return Err(PackageError::IntegrityViolation);
    }
    let payload = &blob_bytes[manifest.payload_offset..payload_end];

    // 9. Load the payload as a real AArch64 ELF — the same loader the
    //    embedded-image launch path uses. The bytes are authentic (steps 4-6)
    //    but authenticity is not executability: a payload that is not a
    //    loadable ELF is refused by name (ENOEXEC), never faked into a task.
    let loaded = match crate::elf::load_elf(payload) {
        Ok(loaded) => loaded,
        Err(reason) => {
            crate::kprintln!(
                "[PACKAGE] launch refused: the stored payload of '{}' is not a loadable AArch64 ELF ({}).",
                pkg_id,
                reason
            );
            return Err(PackageError::PayloadNotExecutable);
        }
    };

    // 10. The task name binds the uninstall live-task check: exactly the
    //     package id, from the bounded intern pool.
    let task_name = intern_package_name(pkg_id)?;

    // 11. The capability posture: derived from the VERIFIED manifest above
    //     (steps 4-6 re-verified it and bound it to the registry record).
    //     The allowlist mints only ids with a provable arch equivalent at
    //     x86-parity rights; every other declared id is dropped fail-closed
    //     and logged. See `manifest_cap_mapping` and the module documentation.
    let caps = capabilities_from_verified_manifest(&manifest)?;

    // 12. Spawn. The child runs the payload's own instructions in the isolated
    //     address space the loader built; the parent binding is what lets the
    //     caller reap it.
    let tid = {
        let mut sched = SCHEDULER.lock();
        sched.spawn_user_process(
            parent_id,
            task_name,
            loaded.entry_point,
            loaded.stack_top,
            Some(loaded.address_space),
            caps,
        )
    };
    if tid == 0 {
        crate::kprintln!(
            "[PACKAGE] launch refused: the scheduler refused to spawn the task for '{}' (task table, PID or IPC budget exhausted).",
            pkg_id
        );
        return Err(PackageError::TaskSpawnRefused);
    }

    // 13. Nudge the other CPUs to pick the new task up (the same nudge the
    //     embedded-image launch arm sends; a no-op when no other CPU runs).
    let self_bit = 1u32 << crate::task::current_cpu_logical_id();
    crate::gic::broadcast_sgi_to_mask(0, 0xFFu32 & !self_bit);

    crate::kprintln!(
        "[PACKAGE] launched '{}' as Task {} (verified blob payload loaded as an AArch64 ELF; task name bound to the package id).",
        pkg_id,
        tid
    );
    Ok(tid)
}

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

/// The launch self-test package id. A self-test-scoped identifier: its version
/// floor (if any residue survived) can only ever bound re-installation of this
/// exact fake id, never a real package.
const SELFTEST_PKG: &str = "org.interos.selftest.launch";
/// WHY a fixed seed, and WHY a distinct one from the parser (0x5E), lifecycle
/// (0x61) and durability (0x62) self-tests: the self-test must be reproducible
/// on every boot and every machine, and the seed is not a device root of trust
/// (see `rapp::build_signed_test_package_v2`). A distinct key keeps this
/// proof independent of the others' trust state.
const SELFTEST_SEED: u8 = 0x63;
/// The publisher identity recorded with the self-test root.
const SELFTEST_PUBLISHER: &str = "launch-selftest-publisher";

/// The minimal static AArch64 ELF payload: the SAME template as the
/// 50-cycle process-lifecycle test's `TEST_PROC_AARCH64_ELF` in `main.rs`
/// (duplicated deliberately — a self-contained evidence module, and no
/// cross-module refactor of a pinned test): a 4 KiB ET_EXEC, EM_AARCH64,
/// single RX PT_LOAD at 0x40_0000, entry 0x40_0078, whose instructions are
/// `mov x8, #7; svc #0` (SYS_GET_TASK_ID), `mov x8, #2; mov x0, #0; svc #0`
/// (SYS_EXIT, code 0), then `b .`. WHY this payload and not an embedded app
/// binary: the app binaries are event-loop daemons that do not exit, so the
/// minimal ELF is the only real payload that can honestly execute AND exit
/// cleanly inside a boot self-test. The bytes are a real build product of the
/// kernel image (cargo-compiled static), exactly as the 50-cycle test's.
static SELFTEST_PAYLOAD_ELF: [u8; 4096] = {
    let mut b = [0u8; 4096];
    b[0] = 0x7f;
    b[1] = 0x45;
    b[2] = 0x4c;
    b[3] = 0x46;
    b[4] = 0x02;
    b[5] = 0x01;
    b[6] = 0x01;
    b[16] = 0x02; // ET_EXEC
    b[18] = 0xb7; // EM_AARCH64
    b[20] = 0x01;
    b[24] = 0x78; // e_entry = 0x40_0078
    b[26] = 0x40;
    b[32] = 0x40; // e_phoff = 64
    b[52] = 0x40; // e_ehsize = 64
    b[54] = 0x38; // e_phentsize = 56
    b[56] = 0x01; // e_phnum = 1
    b[58] = 0x40;
    b[64] = 0x01; // PT_LOAD
    b[68] = 0x05; // PF_R | PF_X
    b[82] = 0x40; // p_vaddr = 0x40_0000
    b[90] = 0x40;
    b[97] = 0x10; // p_filesz = 0x1000
    b[105] = 0x10; // p_memsz = 0x1000
    b[113] = 0x10; // p_align = 0x1000
    // Code at file offset 120 (0x78) == vaddr 0x40_0078.
    b[120] = 0xe8;
    b[122] = 0x80;
    b[123] = 0xd2; // mov x8, #7 (SYS_GET_TASK_ID)
    b[124] = 0x01;
    b[127] = 0xd4; // svc #0
    b[128] = 0x48;
    b[130] = 0x80;
    b[131] = 0xd2; // mov x8, #2 (SYS_EXIT)
    b[134] = 0x80;
    b[135] = 0xd2; // mov x0, #0 (exit code 0)
    b[136] = 0x01;
    b[139] = 0xd4; // svc #0
    b[143] = 0x14; // b .
    b
};

/// Writes one little-endian 32-bit word into the payload image (const-context
/// helper for the denial-probe template below; the pinned `SELFTEST_PAYLOAD_ELF`
/// above keeps its original byte-at-a-time style untouched).
const fn put32_le(b: &mut [u8; 4096], off: usize, v: u32) {
    b[off] = v as u8;
    b[off + 1] = (v >> 8) as u8;
    b[off + 2] = (v >> 16) as u8;
    b[off + 3] = (v >> 24) as u8;
}

/// The SYS_LOG denial-probe package id: distinct from [`SELFTEST_PKG`] so the
/// two install/launch cycles cannot interfere through the registry or the
/// anti-rollback floor.
const DENY_PKG: &str = "org.interos.selftest.logdeny";

/// The denial-probe payload: the SAME ELF geometry as [`SELFTEST_PAYLOAD_ELF`]
/// (4 KiB ET_EXEC, EM_AARCH64, single RX PT_LOAD at 0x40_0000, entry
/// 0x40_0078), but its instructions OBSERVE the SYS_LOG gate instead of
/// exiting unconditionally:
///
/// ```text
/// 0x400078: mov  x8, #3          ; SYS_LOG
/// 0x40007C: mov  x0, #0          ; cap slot — the gate authorises by type
/// 0x400080: ldr  x1, [pc, #48]   ; message pointer from the pool at 0x4000B0
/// 0x400084: mov  x2, #6          ; length
/// 0x400088: svc  #0
/// 0x40008C: cmn  x0, #13         ; Z=1 only when the syscall returned -13
/// 0x400090: b.eq +12             ; -> the denial-confirmed exit (code 0)
/// 0x400094: mov  x0, #99         ; the log was ADMITTED: gate regression
/// 0x400098: b    +8              ; -> the shared exit
/// 0x40009C: mov  x0, #0          ; denial confirmed: exit code 0
/// 0x4000A0: mov  x8, #2          ; shared exit: SYS_EXIT
/// 0x4000A4: svc  #0
/// 0x4000A8: b    .
/// ```
///
/// The literal pool at offset 176 holds 0x40_00C8; the message "LOGDEN" sits
/// at offset 200 (vaddr 0x40_00C8) inside the same RX segment. WHY this is an
/// honest observable: the package declares NO capabilities, so its derived
/// table is empty and the gate must refuse -EACCES BEFORE a single user byte
/// is validated or read; only the payload's own branch can turn that -13 into
/// exit code 0. A gate regression (log admitted) returns 0, prints "LOGDEN"
/// on the serial line, and the payload exits 99 — both outcomes are visible
/// in the boot log, and neither can be produced by anything but the payload's
/// own instructions.
static DENY_PAYLOAD_ELF: [u8; 4096] = {
    let mut b = [0u8; 4096];
    b[0] = 0x7f;
    b[1] = 0x45;
    b[2] = 0x4c;
    b[3] = 0x46;
    b[4] = 0x02;
    b[5] = 0x01;
    b[6] = 0x01;
    b[16] = 0x02; // ET_EXEC
    b[18] = 0xb7; // EM_AARCH64
    b[20] = 0x01;
    b[24] = 0x78; // e_entry = 0x40_0078
    b[26] = 0x40;
    b[32] = 0x40; // e_phoff = 64
    b[52] = 0x40; // e_ehsize = 64
    b[54] = 0x38; // e_phentsize = 56
    b[56] = 0x01; // e_phnum = 1
    b[58] = 0x40;
    b[64] = 0x01; // PT_LOAD
    b[68] = 0x05; // PF_R | PF_X
    b[82] = 0x40; // p_vaddr = 0x40_0000
    b[90] = 0x40;
    b[97] = 0x10; // p_filesz = 0x1000
    b[105] = 0x10; // p_memsz = 0x1000
    b[113] = 0x10; // p_align = 0x1000
    // Code at file offset 120 (0x78) == vaddr 0x40_0078.
    put32_le(&mut b, 120, 0xD280_0068); // mov  x8, #3   (SYS_LOG)
    put32_le(&mut b, 124, 0xD280_0000); // mov  x0, #0   (cap slot; gate is by type)
    put32_le(&mut b, 128, 0x5800_0181); // ldr  x1, [pc, #48]  -> pool at 0x40_00B0
    put32_le(&mut b, 132, 0xD280_00C2); // mov  x2, #6   (message length)
    put32_le(&mut b, 136, 0xD400_0001); // svc  #0
    put32_le(&mut b, 140, 0xB100_341F); // cmn  x0, #13 (Z=1 only when x0 == -13)
    put32_le(&mut b, 144, 0x5400_0060); // b.eq +12      -> 0x40_009C (denial exit)
    put32_le(&mut b, 148, 0xD280_0C60); // mov  x0, #99  (log admitted: regression)
    put32_le(&mut b, 152, 0x1400_0002); // b    +8       -> 0x40_00A0 (shared exit)
    put32_le(&mut b, 156, 0xD280_0000); // mov  x0, #0   (denial confirmed)
    put32_le(&mut b, 160, 0xD280_0048); // mov  x8, #2   (SYS_EXIT)
    put32_le(&mut b, 164, 0xD400_0001); // svc  #0
    put32_le(&mut b, 168, 0x1400_0000); // b    .
    // Literal pool at offset 176: the message pointer 0x40_00C8.
    put32_le(&mut b, 176, 0x0040_00C8);
    put32_le(&mut b, 180, 0x0000_0000);
    // Message at offset 200 (vaddr 0x40_00C8), 6 bytes — printed ONLY on a
    // gate regression (the denial path reads no user byte).
    b[200] = b'L';
    b[201] = b'O';
    b[202] = b'G';
    b[203] = b'D';
    b[204] = b'E';
    b[205] = b'N';
    b
};

/// Boot self-test signal lines for the package launch integration (Step 5).
///
/// WHAT THIS PROVES, in the launch chain's order:
///
/// * the launch syscall arm refuses an uncredentialed caller (the boot context
///   holds no `SystemResource`/`ProcessSpawn` authority — zero ambient
///   authority), before any name is read;
/// * a launch of an id the registry holds no record for is refused
///   (FileNotFound) — knowing an id is not launch authority;
/// * a candidate whose payload is a real AArch64 ELF installs through the REAL
///   capability-41 lifecycle (the same transaction the lifecycle self-test
///   proves) and is Active with its payload in the blob store;
/// * [`launch_registered_package`] resolves the Active record, re-verifies the
///   stored blob (container digest, payload digest, Ed25519 signature, signer
///   binding to the record), loads the ELF payload and spawns a task whose
///   name is the package id — and the spawn is OBSERVED in the scheduler
///   (state Ready, name == package id), not claimed;
/// * uninstall of the package is refused **EBUSY while the launched task is
///   live** — the live-task check binds to the launch name;
/// * the task is then driven through EL0 (the established 50-cycle
///   process-lifecycle discipline: the boot self-test runs before the service
///   loop that would schedule it), so the payload's OWN instructions execute —
///   SYS_GET_TASK_ID (observed via the kernel's EL0 task-id capture, which
///   must equal the spawned task's id) and SYS_EXIT with code 0 — and the task
///   is reaped with zero frame/task residue;
/// * uninstall succeeds after the task exited (record and payload removed), so
///   the EBUSY refusal was stateful, not permanent;
/// * relaunch of the uninstalled id is refused (no Active record) — uninstall
///   removed the launch authority;
/// * the SYS_LOG gate denies a launched task whose manifest declares NO
///   capabilities: the denial-probe payload's own branch observes the -13
///   (-EACCES) refusal and exits 0 (the x86-parity `sys_log` gate, proven on
///   a real launched task, deny-before-copy);
/// * the device is left exactly as this boot found it: the pre-self-test
///   registry image is re-committed and the in-memory registry re-restored
///   from it, the pre-self-test trust/CRL images are re-committed and the
///   in-memory trust store re-restored from them (so the RAM-only test root
///   and its withdrawal leave no durable trace a later owner trust verb could
///   commit), the self-test trust root is withdrawn for the rest of the boot
///   (RAM-only), the candidate file is removed from the in-RAM VFS, and the
///   blob store's content is unchanged by the put/remove pair.
///
/// WHAT IT DELIBERATELY DOES NOT DO: it does not claim scheduler-driven
/// execution (the task is driven synchronously, exactly as the 50-cycle test
/// drives its children), it does not stage through a host-side supply path
/// (the candidate is staged through the VFS like the lifecycle self-test's),
/// and it leaves no self-test record, floor, payload, trust root or revocation
/// on the device.
pub fn boot_selftest() {
    crate::kprintln!("--- [Testing AArch64 package launch integration: verified Active record to running task] ---");

    // Case 0: the launch syscall arm itself. The boot context holds no
    // SystemResource/ProcessSpawn authority (no application is minted either),
    // so the arm must refuse before any name is read — the same
    // uncredentialed-caller probe the lifecycle and OTA arms run.
    let denied = crate::syscall::sys_dispatch(
        crate::syscall::SYS_APP_LAUNCH,
        0,      // a0 = name pointer (never read: the gate refuses first)
        0x1000, // a1 = a name pointer no boot caller owns
        16,     // a2 = name length
        0,      // a3 = unused
        0,      // a4 = unused
    );
    if denied == -13 {
        crate::kprintln!(
            "[OK] package launch: the launch syscall arm refuses an uncredentialed caller (-13) before any name is read."
        );
    } else {
        crate::kprintln!(
            "[WARN] package launch: the launch syscall arm regressed — an uncredentialed caller was answered with {}.",
            denied
        );
    }

    // A device whose registry image could not be read latches durable writes
    // off; the launch proof cannot run against it and must not try.
    if PACKAGE_REGISTRY.lock().is_media_unreadable() {
        crate::kprintln!(
            "[WARN] package launch: the registry image on this device is unreadable (latched at boot); the launch self-test is skipped and no durable write is attempted."
        );
        return;
    }

    // Case 1: an id the registry holds no record for is not launchable —
    // knowing an id is not authority. Refused before any blob is read.
    match launch_registered_package("org.interos.selftest.nosuchrecord", 1) {
        Err(PackageError::FileNotFound) => crate::kprintln!(
            "[OK] package launch: a launch of an id with no registry record is refused (file_not_found) — the registry is the launch authority."
        ),
        other => crate::kprintln!(
            "[WARN] package launch: the unknown-record refusal regressed ({:?}).",
            other.err()
        ),
    }

    // Snapshot the durable registry image so the whole self-test can run
    // against the real journal and still leave the device as found.
    let previous_image = lifecycle::snapshot_registry_image();
    // Snapshot the durable trust images (kind 3 roots, kind 2 CRL) for the same
    // reason, and for a second reason specific to this self-test: its trust
    // grant is RAM-only but stays in the store's `trusted_keys` (the in-memory
    // withdrawal revokes the key without removing it from `trusted_keys`), and
    // an owner trust verb commits the WHOLE in-memory store. Restoring the
    // pre-test images at every exit below wipes the test root from memory and
    // disk, so no later owner verb can make it durable — the leak this pairing
    // closes (the same discipline the RISC-V launch self-test uses).
    let (previous_trust, previous_crl) = lifecycle::snapshot_trust_images();

    // The owner-installed trust root for the self-test publisher (in memory,
    // this boot only; withdrawn at the end).
    let secret = [SELFTEST_SEED; 32];
    let pub_key = crate::crypto::ed25519_public_key(&secret);
    if rapp::PACKAGE_TRUST
        .lock()
        .grant_trust_root(pub_key, SELFTEST_PUBLISHER)
        .is_err()
    {
        crate::kprintln!("[WARN] package launch: could not install the self-test trust root; the launch cases cannot run.");
        lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
        return;
    }

    // The package-manager capability table the install transaction requires —
    // the same fabricated-table discipline as the lifecycle self-test: the
    // boot self-test is the only caller that exists before the package/update
    // service does, and the authority under test is the gate, not who holds it.
    // WHY expect: a fabricated gate table with this single grant can never
    // reach MAX_CAPS; a refusal here is a kernel bug and must fail loud.
    let mut manager = CapabilityTable::new();
    manager
        .mint(CapabilityType::PackageInstall, Rights::WRITE, None)
        .expect("fabricated gate table cannot reach MAX_CAPS");

    // Case 2: stage and install a candidate whose payload is a REAL AArch64
    // ELF, through the real lifecycle (the same transaction the lifecycle
    // self-test proves decision for decision).
    let candidate_path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, SELFTEST_PKG);
    let caps_plain: [u16; 1] = [1];
    let pkg = rapp::build_signed_test_package_v2(
        SELFTEST_PKG,
        RappArch::Aarch64,
        &caps_plain,
        &SELFTEST_PAYLOAD_ELF,
        SELFTEST_SEED,
    );
    if crate::vfs::GLOBAL_VFS
        .lock()
        .create_file(&candidate_path, &pkg, false)
        .is_err()
    {
        crate::kprintln!("[WARN] package launch: could not stage the self-test candidate in the VFS.");
        withdraw_selftest_root(pub_key);
        lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
        lifecycle::restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
        return;
    }
    if lifecycle::install_package_candidate(&manager, SELFTEST_PKG, true).is_err() {
        crate::kprintln!(
            "[WARN] package launch: the install path regressed — a correctly signed, trusted, matching-arch v2 package with a real ELF payload was refused; the launch cases cannot run."
        );
        withdraw_selftest_root(pub_key);
        lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
        lifecycle::restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
        // WHY expect: a fabricated cleanup table with this single grant can
        // never reach MAX_CAPS; a refusal here is a kernel bug.
        let mut cleanup = CapabilityTable::new();
        cleanup
            .mint(CapabilityType::FileSystemWrite, Rights::WRITE, None)
            .expect("fabricated cleanup table cannot reach MAX_CAPS");
        let _ = crate::vfs::GLOBAL_VFS.lock().unlink(&candidate_path, &cleanup);
        return;
    }
    {
        let mut out = [0u8; 512];
        let n = PACKAGE_REGISTRY.lock().render_registry(&mut out);
        let listed = core::str::from_utf8(&out[..n])
            .map(|s| {
                s.contains(&alloc::format!("{}|", SELFTEST_PKG)) && s.contains("|active|")
            })
            .unwrap_or(false);
        let payload_stored = PACKAGE_BLOB_STORE.lock().get(SELFTEST_PKG).is_some();
        if listed && payload_stored {
            crate::kprintln!(
                "[TEST] package launch: a signed v2 package with a real AArch64 ELF payload installed through the real lifecycle (Active, payload in the blob store)."
            );
        } else {
            crate::kprintln!(
                "[WARN] package launch: the install succeeded but the registry listing or the stored payload disagrees (listed={}, payload={}).",
                listed,
                payload_stored
            );
        }
    }

    // Baselines for the zero-residue proof at the end of the run.
    let baseline_frames = crate::mmu::active_allocated_frames();
    let baseline_tasks = SCHEDULER.lock().tasks.len();

    // Case 3: launch. The Active record resolves, the blob is re-verified,
    // the ELF loads and the task spawns named after the package id.
    let tid = match launch_registered_package(SELFTEST_PKG, 1) {
        Ok(tid) => tid,
        Err(err) => {
            crate::kprintln!(
                "[WARN] package launch: the launch path regressed — an Active record with a verified real-ELF payload was refused ({}).",
                err.reason_token()
            );
            withdraw_selftest_root(pub_key);
            lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
            lifecycle::restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
            cleanup_candidate(&candidate_path);
            return;
        }
    };
    if tid == 0 {
        crate::kprintln!("[WARN] package launch: the launch path regressed — the spawn returned no task id.");
        withdraw_selftest_root(pub_key);
        lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
        lifecycle::restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
        cleanup_candidate(&candidate_path);
        return;
    }

    // Observe the spawn: the task is live in the scheduler, named exactly the
    // package id, in the Ready state (it has not been driven yet).
    let spawned_observed = {
        let sched = SCHEDULER.lock();
        sched.tasks.iter().any(|task| {
            task.id == tid && task.name == SELFTEST_PKG && task.state == TaskState::Ready
        })
    };
    if spawned_observed {
        crate::kprintln!(
            "[OK] package launch: the spawned task is observed in the scheduler (Task {}, name == package id, state Ready) — the spawn is observed, not claimed.",
            tid
        );
    } else {
        crate::kprintln!(
            "[WARN] package launch: the launch returned Task {} but no task with that id, the package-id name and the Ready state is observable.",
            tid
        );
    }

    // Case 4: the live-task binding. Uninstall while the launched task is
    // live must be refused EBUSY — this is the proof that the launch name
    // binds the lifecycle's live-task check.
    match uninstall_package(&manager, SELFTEST_PKG, true) {
        Err(PackageError::PackageBusy) => crate::kprintln!(
            "[OK] package launch: uninstall of '{}' refused with EBUSY (-16) while the launched task is live — the live-task check binds to the launch name.",
            SELFTEST_PKG
        ),
        other => crate::kprintln!(
            "[WARN] package launch: the live-task uninstall binding regressed ({:?}).",
            other.err()
        ),
    }

    // Case 5: drive the task through EL0 so the payload's OWN instructions
    // execute, then reap it. The established 50-cycle process-lifecycle
    // discipline (main.rs): switch to the child's address space, mark it
    // Running, enter EL0 — the payload executes SYS_GET_TASK_ID (the kernel's
    // EL0 capture must record THIS task's id) and then SYS_EXIT(0), which
    // traps to EL1, marks the task Terminated and returns to this kernel
    // context.
    let child = {
        let mut sched = SCHEDULER.lock();
        match sched.tasks.iter().position(|t| t.id == tid) {
            Some(pos) => {
                let ttbr0 = sched.tasks[pos]
                    .address_space
                    .as_ref()
                    .map(|a| a.ttbr0)
                    .unwrap_or(0);
                let entry = sched.tasks[pos].user_entry;
                let stack_top = sched.tasks[pos].user_stack_top;
                sched.tasks[pos].state = TaskState::Running;
                sched.current_task_idx = pos;
                (ttbr0, entry, stack_top)
            }
            None => {
                crate::kprintln!("[WARN] package launch: the launched Task {} vanished before execution.", tid);
                (0, 0, 0)
            }
        }
    };
    let (child_ttbr0, child_entry, child_stack) = child;
    if child_ttbr0 != 0 {
        crate::mmu::ArmMmu::switch_to_task(child_ttbr0);
        unsafe {
            crate::user::IN_LIFECYCLE_TEST = true;
            crate::user::enter_user_mode(child_entry, child_stack);
        }
        crate::mmu::ArmMmu::switch_to_kernel();
        {
            let mut sched = SCHEDULER.lock();
            if let Some(pos) = sched.tasks.iter().position(|t| t.id == 1) {
                sched.current_task_idx = pos;
            }
        }
        unsafe {
            crate::user::IN_LIFECYCLE_TEST = false;
        }

        // The payload's first instruction pair was SYS_GET_TASK_ID; the
        // kernel's EL0 capture must have recorded THIS task's id — proof the
        // payload's own code ran, not merely that a task existed.
        let captured_tid = unsafe { crate::user::EL0_TASK_ID_CAPTURED };
        let reaped = crate::task::reap_task_locksafe(1, false, tid);
        match reaped {
            Ok(code) if code == 0 && captured_tid == tid as u64 => {
                crate::kprintln!(
                    "[TEST] package launch: the launched payload executed in EL0 (SYS_GET_TASK_ID captured Task {}, SYS_EXIT recorded exit code 0) and the task was reaped cleanly.",
                    tid
                );
            }
            Ok(code) => crate::kprintln!(
                "[WARN] package launch: the reaped exit code ({}) or the EL0 task-id capture ({}) disagrees with the launched task ({}).",
                code,
                captured_tid,
                tid
            ),
            Err(err) => crate::kprintln!(
                "[WARN] package launch: reaping the launched task failed ({}).",
                err
            ),
        }

        // Zero-residue proof: the reaped task's frames and TCB are gone.
        let frames_now = crate::mmu::active_allocated_frames();
        let tasks_now = SCHEDULER.lock().tasks.len();
        if frames_now == baseline_frames && tasks_now == baseline_tasks {
            crate::kprintln!(
                "[OK] package launch: zero frame/task residue after the launch-exit-reap cycle (frames and task count back to baseline)."
            );
        } else {
            crate::kprintln!(
                "[WARN] package launch: residue after the launch-exit-reap cycle (frames {} vs baseline {}, tasks {} vs baseline {}).",
                frames_now,
                baseline_frames,
                tasks_now,
                baseline_tasks
            );
        }
    }

    // Case 6: uninstall after exit succeeds — the EBUSY refusal was stateful,
    // not permanent.
    match uninstall_package(&manager, SELFTEST_PKG, true) {
        Ok(()) => {
            let gone = PACKAGE_REGISTRY.lock().find(SELFTEST_PKG).is_none();
            let blob_gone = PACKAGE_BLOB_STORE.lock().get(SELFTEST_PKG).is_none();
            if gone && blob_gone {
                crate::kprintln!(
                    "[OK] package launch: uninstall succeeded after the task exited (record and payload removed) — the live-task refusal was stateful."
                );
            } else {
                crate::kprintln!(
                    "[WARN] package launch: the post-exit uninstall left residue (record_gone={}, blob_gone={}).",
                    gone,
                    blob_gone
                );
            }
        }
        Err(err) => crate::kprintln!(
            "[WARN] package launch: the post-exit uninstall regressed ({}).",
            err.reason_token()
        ),
    }

    // Case 7: relaunch of the uninstalled id is refused — uninstall removed
    // the launch authority (the anti-rollback floor separately bounds any
    // re-install of this id at versions below the uninstalled one).
    match launch_registered_package(SELFTEST_PKG, 1) {
        Err(PackageError::FileNotFound) => crate::kprintln!(
            "[OK] package launch: relaunch of the uninstalled id is refused (file_not_found) — uninstall removed the launch authority."
        ),
        other => crate::kprintln!(
            "[WARN] package launch: the post-uninstall relaunch refusal regressed ({:?}).",
            other.err()
        ),
    }

    // Case 8: the SYS_LOG gate denial probe. A package whose manifest declares
    // NO capabilities derives an EMPTY table; its payload attempts SYS_LOG and
    // encodes the result in its exit code: exit 0 means the payload's OWN
    // branch observed the -13 (-EACCES) refusal — the x86-parity gate works,
    // deny-before-copy (no user byte was read); exit 99 means the log was
    // ADMITTED (gate regression — the payload's "LOGDEN" message would also
    // appear on the serial line). The admitted-with-cap half of the gate is
    // proven journey-side: the usercopy and fault-contention journeys launch
    // caps=(1,) payloads whose SYS_LOG canaries must return 0.
    let deny_candidate_path = alloc::format!("{}/{}.rapp", CANDIDATE_DIR, DENY_PKG);
    let caps_none: [u16; 0] = [];
    let deny_pkg = rapp::build_signed_test_package_v2(
        DENY_PKG,
        RappArch::Aarch64,
        &caps_none,
        &DENY_PAYLOAD_ELF,
        SELFTEST_SEED,
    );
    if crate::vfs::GLOBAL_VFS
        .lock()
        .create_file(&deny_candidate_path, &deny_pkg, false)
        .is_err()
    {
        crate::kprintln!(
            "[WARN] package launch: could not stage the SYS_LOG denial candidate in the VFS; the denial probe did not run."
        );
    } else if lifecycle::install_package_candidate(&manager, DENY_PKG, true).is_err() {
        crate::kprintln!(
            "[WARN] package launch: the install path regressed — a correctly signed, trusted, matching-arch v2 package declaring zero capabilities was refused; the denial probe did not run."
        );
        cleanup_candidate(&deny_candidate_path);
    } else {
        match launch_registered_package(DENY_PKG, 1) {
            Ok(deny_tid) => {
                // Drive the task through EL0 exactly as Case 5 drives its
                // task (the established synchronous lifecycle discipline),
                // then reap it.
                let deny_child = {
                    let mut sched = SCHEDULER.lock();
                    match sched.tasks.iter().position(|t| t.id == deny_tid) {
                        Some(pos) => {
                            let ttbr0 = sched.tasks[pos]
                                .address_space
                                .as_ref()
                                .map(|a| a.ttbr0)
                                .unwrap_or(0);
                            let entry = sched.tasks[pos].user_entry;
                            let stack_top = sched.tasks[pos].user_stack_top;
                            sched.tasks[pos].state = TaskState::Running;
                            sched.current_task_idx = pos;
                            (ttbr0, entry, stack_top)
                        }
                        None => {
                            crate::kprintln!(
                                "[WARN] package launch: the denial-probe Task {} vanished before execution.",
                                deny_tid
                            );
                            (0, 0, 0)
                        }
                    }
                };
                let (deny_ttbr0, deny_entry, deny_stack) = deny_child;
                if deny_ttbr0 != 0 {
                    crate::mmu::ArmMmu::switch_to_task(deny_ttbr0);
                    unsafe {
                        crate::user::IN_LIFECYCLE_TEST = true;
                        crate::user::enter_user_mode(deny_entry, deny_stack);
                    }
                    crate::mmu::ArmMmu::switch_to_kernel();
                    {
                        let mut sched = SCHEDULER.lock();
                        if let Some(pos) = sched.tasks.iter().position(|t| t.id == 1) {
                            sched.current_task_idx = pos;
                        }
                    }
                    unsafe {
                        crate::user::IN_LIFECYCLE_TEST = false;
                    }

                    let reaped = crate::task::reap_task_locksafe(1, false, deny_tid);
                    match reaped {
                        Ok(code) if code == 0 => crate::kprintln!(
                            "[OK] package launch: the SYS_LOG gate denied a launched task whose manifest declared no capabilities — the payload's own branch observed the -13 (-EACCES) refusal and exited 0; the denial ran before any user byte was read."
                        ),
                        Ok(code) if code == 99 => crate::kprintln!(
                            "[WARN] package launch: the SYS_LOG gate regressed — a launched task with NO declared capabilities was allowed to log (the payload exited 99; its 'LOGDEN' message is on the serial line)."
                        ),
                        Ok(code) => crate::kprintln!(
                            "[WARN] package launch: the SYS_LOG denial probe ended with an unexpected exit code ({}).",
                            code
                        ),
                        Err(err) => crate::kprintln!(
                            "[WARN] package launch: reaping the denial-probe task failed ({}).",
                            err
                        ),
                    }

                    // Zero-residue proof for the denial cycle as well: the
                    // reaped task's frames and TCB are gone.
                    let frames_now = crate::mmu::active_allocated_frames();
                    let tasks_now = SCHEDULER.lock().tasks.len();
                    if frames_now == baseline_frames && tasks_now == baseline_tasks {
                        crate::kprintln!(
                            "[OK] package launch: zero frame/task residue after the SYS_LOG denial cycle (frames and task count back to baseline)."
                        );
                    } else {
                        crate::kprintln!(
                            "[WARN] package launch: residue after the SYS_LOG denial cycle (frames {} vs baseline {}, tasks {} vs baseline {}).",
                            frames_now,
                            baseline_frames,
                            tasks_now,
                            baseline_tasks
                        );
                    }
                }

                // Leave the device as found: remove the denial record and
                // payload (the task has exited).
                match uninstall_package(&manager, DENY_PKG, true) {
                    Ok(()) => crate::kprintln!(
                        "[OK] package launch: the SYS_LOG denial package was uninstalled after the probe — no record or payload residue."
                    ),
                    Err(err) => crate::kprintln!(
                        "[WARN] package launch: the SYS_LOG denial package uninstall regressed ({}).",
                        err.reason_token()
                    ),
                }
            }
            Err(err) => crate::kprintln!(
                "[WARN] package launch: the launch path regressed — a zero-capability Active record with a real ELF payload was refused ({}); the denial probe did not run.",
                err.reason_token()
            ),
        }
        cleanup_candidate(&deny_candidate_path);
    }

    // Leave the device exactly as this boot found it.
    withdraw_selftest_root(pub_key);
    crate::kprintln!(
        "[OK] package launch: the self-test trust root is withdrawn for the rest of this boot (RAM-only; a reboot withdraws it regardless)."
    );
    lifecycle::restore_registry_image(previous_image.as_deref(), "launch");
    // Leave the trust state exactly as this boot found it: the pre-test images
    // replace anything this self-test's grant/withdrawal pair left in the
    // store, in memory and on the journal, so no later owner trust verb (which
    // commits the WHOLE in-memory store) can carry the fixed test seed.
    lifecycle::restore_trust_images(previous_trust.as_deref(), previous_crl.as_deref());
    // WHY no blob-store restore line: the install/uninstall pair round-trips
    // the store's content (the self-test payload is put, then removed), so the
    // in-memory store and the newest kind-5 image agree with the state this
    // boot started with — the same discipline the lifecycle self-test states.
    cleanup_candidate(&candidate_path);
    crate::kprintln!(
        "[OK] package launch: the pre-self-test registry image is restored; the launch self-test leaves no durable trace on the device."
    );
    crate::kprintln!(
        "[OK] package launch: the pre-self-test trust and CRL images are restored; the launch self-test leaves no durable trust trace on the device."
    );
}

/// Withdraws the self-test publisher root by revoking it in memory: revocation
/// always wins over a granted root, so the key can never be trusted again this
/// boot. WHY the in-memory `place_key_on_crl` and not the journalled
/// `revoke_key`: the root was granted in memory (RAM-only, dies at reboot), and
/// a durable revocation of the fixed test seed would refuse this self-test's
/// own grant on every subsequent boot. Same discipline as the lifecycle
/// self-test's withdrawal.
fn withdraw_selftest_root(key: [u8; 32]) {
    let _ = rapp::PACKAGE_TRUST.lock().place_key_on_crl(
        &key,
        RevocationReason::KeyCompromised,
        0,
        "launch-selftest",
    );
}

/// Removes the transient candidate file from the in-RAM VFS.
fn cleanup_candidate(path: &str) {
    // WHY expect: a fabricated cleanup table with this single grant can never
    // reach MAX_CAPS; a refusal here is a kernel bug and must fail loud.
    let mut cleanup = CapabilityTable::new();
    cleanup
        .mint(CapabilityType::FileSystemWrite, Rights::WRITE, None)
        .expect("fabricated cleanup table cannot reach MAX_CAPS");
    let _ = crate::vfs::GLOBAL_VFS.lock().unlink(path, &cleanup);
}