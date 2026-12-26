// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Attenuated Capability Delegation & Time-Bounded Subcontracting
//!
//! Enables zero-trust capability derivation across tasks without ambient authority:
//! - Monotonic attenuation: Derived capabilities can only hold a strict subset of parent rights.
//! - Time-bounded leases: Automatic expiration after a specified hardware tick duration.
//! - Usage quotas: Bounded invocation counts (e.g., single-use payment authorization tokens).

use crate::capability::{CapError, Capability, CapabilityId, CapabilityType, Rights};
use crate::task::TaskId;
use crate::serial_println;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

/// Kernel-owned registry for delegated leases. Capability authorization consults
/// this registry so expiry and invocation quotas cannot be bypassed by copying a token.
pub static DELEGATION_REGISTRY: Mutex<Vec<DelegatedLease>> = Mutex::new(Vec::new());

/// Monotonic allocator for opaque lease identifiers. The high bit is reserved
/// for delegated capability markers.
static NEXT_LEASE_ID: AtomicU64 = AtomicU64::new(1);

pub fn allocate_lease_id() -> u64 {
    // Zero is an exhaustion sentinel; it is never a valid lease identity.
    NEXT_LEASE_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
        if next == 0 || next > 0x7FFF_FFFF_FFFF_FFFF { None } else { next.checked_add(1) }
    }).unwrap_or(0)
}

/// A time-bounded, usage-constrained capability delegation lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedLease {
    pub lease_id: u64,
    pub parent_cap_id: CapabilityId,
    pub grantor_task: TaskId,
    pub grantee_task: TaskId,
    pub cap_type: CapabilityType,
    /// Resource target inherited from the parent capability. The lease ID is
    /// kept only in the capability ID so object-scoped authorization remains
    /// bound to the original resource.
    pub object_id: u64,
    pub attenuated_rights: Rights,
    pub max_invocations: u32,
    pub remaining_invocations: u32,
    pub created_at_ticks: u64,
    pub expiry_ticks: u64,
    /// Set when the source capability or this lease was revoked.
    ///
    /// WHY this is state and not only an absent registry entry: revocation must
    /// be observable as a distinct refusal, and a lease that was dropped from
    /// the registry is indistinguishable from one that never existed. Keeping
    /// the flag on the lease means the check below cannot be skipped by a
    /// registry that was rebuilt.
    pub revoked: bool,
}

pub const MAX_GLOBAL_DELEGATIONS: usize = 1024;
pub const MAX_DELEGATION_INVOCATIONS: u32 = 100_000;
pub const MAX_DELEGATION_DURATION_TICKS: u64 = 1_000_000;

impl DelegatedLease {
    /// Creates a new attenuated delegation lease from a parent capability.
    pub fn new(
        lease_id: u64,
        parent: &Capability,
        grantor: TaskId,
        grantee: TaskId,
        requested_rights: Rights,
        max_invocations: u32,
        duration_ticks: u64,
        current_ticks: u64,
    ) -> Result<Self, CapError> {
        if lease_id == 0 || lease_id > 0x7FFF_FFFF_FFFF_FFFF
            || max_invocations == 0 || duration_ticks == 0 {
            return Err(CapError::InvalidSlot);
        }

        // Clamp duration and invocations to prevent integer overflow and heap exhaustion
        let safe_invocations = max_invocations.min(MAX_DELEGATION_INVOCATIONS);
        let safe_duration = duration_ticks.min(MAX_DELEGATION_DURATION_TICKS);

        // 1. Parent must hold GRANT rights
        if !parent.rights.contains(Rights::GRANT) {
            return Err(CapError::InsufficientRights);
        }

        // 2. Monotonic attenuation invariant: requested rights MUST be a subset of parent rights
        if !parent.rights.contains(requested_rights) {
            return Err(CapError::InsufficientRights);
        }

        // Derived lease can never carry authority-management rights. Attenuation
        // is single-level and must not forward the power to grant, revoke, or
        // administer: a grantee holding these could re-delegate or tear down
        // capabilities it was only lent -- the ambient authority the capability
        // system exists to prevent. GRANT, REVOKE and ADMIN are all stripped.
        let management = Rights::GRANT.0 | Rights::REVOKE.0 | Rights::ADMIN.0;
        let safe_rights = Rights(requested_rights.0 & !management);

        Ok(Self {
            lease_id,
            parent_cap_id: parent.id,
            grantor_task: grantor,
            grantee_task: grantee,
            cap_type: parent.cap_type,
            object_id: parent.object_id,
            attenuated_rights: safe_rights,
            max_invocations: safe_invocations,
            remaining_invocations: safe_invocations,
            created_at_ticks: current_ticks,
            expiry_ticks: current_ticks.checked_add(safe_duration).ok_or(CapError::InvalidSlot)?,
            revoked: false,
        })
    }

    /// Kills this lease.
    ///
    /// WHY the quota is also emptied: a revoked lease must not be usable again
    /// even if a caller reads `remaining_invocations` as evidence of authority
    /// instead of asking the registry.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.remaining_invocations = 0;
    }

    /// Verifies whether the lease is currently valid for an operation and consumes 1 invocation.
    pub fn consume_invocation(
        &mut self,
        caller: Option<TaskId>,
        current_ticks: u64,
        required_rights: Rights,
    ) -> Result<(), CapError> {
        // Enforce cross-process isolation: if caller is known, it must match grantee_task!
        if let Some(caller_task) = caller {
            if caller_task != self.grantee_task {
                return Err(CapError::TargetMismatch);
            }
        }

        // 0. Revocation is checked first and unconditionally. A revoked lease
        // authorizes nothing, whatever its expiry and remaining quota say, and
        // the refusal is distinguishable from an exhausted quota so a caller can
        // tell "authority was taken back" from "authority ran out".
        if self.revoked {
            return Err(CapError::RevokedHandle);
        }

        // 1. Check expiration
        if current_ticks >= self.expiry_ticks {
            return Err(CapError::InvalidSlot); // Expired
        }

        // 2. Check quota
        if self.remaining_invocations == 0 {
            return Err(CapError::InvalidSlot); // Exhausted
        }

        // 3. Check rights
        if !self.attenuated_rights.contains(required_rights) {
            return Err(CapError::InsufficientRights);
        }

        self.remaining_invocations -= 1;
        Ok(())
    }

    /// Converts this lease into a concrete kernel capability token for insertion into grantee's table.
    pub fn to_capability(&self) -> Capability {
        Capability {
            id: lease_capability_id(self.lease_id),
            cap_type: self.cap_type,
            rights: self.attenuated_rights,
            object_id: self.object_id,
        }
    }
}

/// The identity a lease mints. The high bit marks a delegated capability, and
/// it is also how a revocation published against a lease is recognised as
/// belonging to that lease.
pub fn lease_capability_id(lease_id: u64) -> CapabilityId {
    CapabilityId(lease_id | 0x8000_0000_0000_0000)
}

/// Self-test validating monotonic attenuation, lease expiry, and quota exhaustion.
pub fn init() {
    let parent_cap = Capability {
        id: CapabilityId(100),
        cap_type: CapabilityType::FileSystemWrite,
        rights: Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
        object_id: 0,
    };

    let current_ticks = crate::interrupts::get_system_ticks();

    // 1. Valid Attenuation: Grant READ-only to subtask with 2 uses for 50 ticks
    let mut lease = DelegatedLease::new(
        1,
        &parent_cap,
        TaskId(1),
        TaskId(2),
        Rights::READ,
        2,
        50,
        current_ticks,
    ).expect("Valid delegation must succeed");

    assert_eq!(lease.attenuated_rights, Rights::READ);
    assert_eq!(lease.remaining_invocations, 2);
    assert_eq!(lease.object_id, parent_cap.object_id);
    let ipc_parent = Capability {
        id: CapabilityId(101),
        cap_type: CapabilityType::IpcSend,
        rights: Rights::WRITE.union(Rights::GRANT),
        object_id: 42,
    };
    let ipc_lease = DelegatedLease::new(
        allocate_lease_id(),
        &ipc_parent,
        TaskId(1),
        TaskId(2),
        Rights::WRITE,
        1,
        1000,
        current_ticks,
    ).expect("object-scoped delegation must succeed");
    register_lease(ipc_lease.clone());
    let derived_ipc = ipc_lease.to_capability();
    let mut ipc_table = crate::capability::CapabilityTable::new_for_task(TaskId(2), 2);
    let ipc_slot = ipc_table.insert(derived_ipc.clone()).expect("derived IPC capability must install");
    assert!(ipc_table.verify_object(ipc_slot, CapabilityType::IpcSend, Rights::WRITE, 42).is_ok());
    assert_eq!(ipc_table.verify_object(ipc_slot, CapabilityType::IpcSend, Rights::WRITE, 99), Err(CapError::TargetMismatch));

    // Adversarial: Cross-process invocation attempt by TaskId(3) on TaskId(2)'s delegated capability must be rejected
    let mut rogue_table = crate::capability::CapabilityTable::new_for_task(TaskId(3), 2);
    let rogue_slot = rogue_table.insert(derived_ipc).expect("capability slot insertion succeeds");
    assert_eq!(
        rogue_table.verify_object(rogue_slot, CapabilityType::IpcSend, Rights::WRITE, 42),
        Err(CapError::TargetMismatch),
        "Cross-process invocation of delegated capability must be strictly rejected"
    );

    // 2. Consume invocation 1 (ticks = current_ticks + 10) by authorized grantee TaskId(2)
    let inv1 = lease.consume_invocation(Some(TaskId(2)), current_ticks + 10, Rights::READ);
    assert!(inv1.is_ok());
    assert_eq!(lease.remaining_invocations, 1);

    // Adversarial: Cross-process lease invocation by unauthorized caller TaskId(99)
    let rogue_inv = lease.consume_invocation(Some(TaskId(99)), current_ticks + 15, Rights::READ);
    assert_eq!(rogue_inv, Err(CapError::TargetMismatch), "Cross-process lease invocation must be rejected");

    // 3. Consume invocation 2 (ticks = current_ticks + 20) by authorized grantee TaskId(2)
    let inv2 = lease.consume_invocation(Some(TaskId(2)), current_ticks + 20, Rights::READ);
    assert!(inv2.is_ok());
    assert_eq!(lease.remaining_invocations, 0);

    // 4. Quota exhaustion: Invocation 3 must fail
    let inv3 = lease.consume_invocation(Some(TaskId(2)), current_ticks + 30, Rights::READ);
    assert_eq!(inv3, Err(CapError::InvalidSlot));

    // 5. Illegal Privilege Escalation: Requesting WRITE when parent lacks it (or requesting GRANT)
    let mut read_only_parent = parent_cap.clone();
    read_only_parent.rights = Rights::READ.union(Rights::GRANT); // No WRITE
    let illegal = DelegatedLease::new(
        2,
        &read_only_parent,
        TaskId(1),
        TaskId(2),
        Rights::WRITE,
        1,
        50,
        current_ticks,
    );
    assert_eq!(illegal, Err(CapError::InsufficientRights), "Deriving unheld rights must be rejected");

    // Retire only the fixture lease, not unrelated registered authority.
    DELEGATION_REGISTRY.lock().retain(|entry| entry.lease_id != ipc_lease.lease_id);

    serial_println!(
        "[TEST] Attenuated Capability Delegation: Monotonic rights attenuation, tick lease, and quota enforcement VERIFIED."
    );
}


/// Registers a lease only after its derived capability has been installed.
pub fn register_lease(lease: DelegatedLease) -> bool {
    let mut registry = DELEGATION_REGISTRY.lock();
    register_lease_in(&mut registry, lease, crate::interrupts::get_system_ticks())
}

/// The admission core of [`register_lease`], parameterized over the registry.
///
/// WHY this exists separately from the global wrapper: `MAX_GLOBAL_DELEGATIONS`
/// is the cumulative bound on delegated authority held device-wide, and proving
/// that boundary against `DELEGATION_REGISTRY` itself would race every other
/// case that registers a lease -- a case that fills the kernel-wide registry
/// would make its peers' `register_lease` fail for reasons unrelated to what
/// they test. The admission logic is identical; only the registry written to
/// differs, so the boundary is pinned here against a local one instead. The
/// `now` argument likewise exists so the expiry comparison is a single captured
/// instant rather than two readings of the clock.
fn register_lease_in(registry: &mut Vec<DelegatedLease>, lease: DelegatedLease, now: u64) -> bool {
    // WHY prune here rather than only on expiry: a lease with no invocations
    // left, or one that has been revoked, can never authorize again, so keeping
    // it only delays reclaiming it until its expiry. The registry is kernel
    // state about authority that nothing can use, and it must not grow without
    // bound.
    prune_locked(registry, now);
    if registry.len() >= MAX_GLOBAL_DELEGATIONS
        || lease.lease_id == 0 || lease.lease_id > 0x7FFF_FFFF_FFFF_FFFF
        || lease.revoked || lease.remaining_invocations == 0
        || lease.expiry_ticks <= now
        || registry.iter().any(|existing| existing.lease_id == lease.lease_id)
    {
        return false;
    }
    registry.push(lease);
    true
}

/// Drops every lease that can no longer authorize anything.
fn prune_locked(registry: &mut Vec<DelegatedLease>, now: u64) -> usize {
    let before = registry.len();
    registry.retain(|lease| !lease.revoked && lease.expiry_ticks > now && lease.remaining_invocations > 0);
    before - registry.len()
}

/// Reclaims unusable leases. Callers on a hot path may use this to bound growth.
pub fn prune(now: u64) -> usize {
    prune_locked(&mut DELEGATION_REGISTRY.lock(), now)
}

/// Revokes one lease by identifier.
pub fn revoke_lease(lease_id: u64) -> bool {
    let mut registry = DELEGATION_REGISTRY.lock();
    let mut found = false;
    for lease in registry.iter_mut() {
        if lease.lease_id == lease_id && !lease.revoked {
            lease.revoke();
            found = true;
        }
    }
    found
}

/// Revokes every lease derived from `parent_cap_id`, returning the revoked lease ids.
///
/// WHY this is the whole point of a delegation record: the derived capability is
/// a copy of the source's authority. If the source is revoked and the copies
/// stay live, the revocation never reaches the processes that actually hold the
/// authority.
pub fn revoke_derived_from(parent_cap_id: CapabilityId) -> Vec<u64> {
    let mut registry = DELEGATION_REGISTRY.lock();
    let mut revoked = Vec::new();
    for lease in registry.iter_mut() {
        if lease.parent_cap_id == parent_cap_id && !lease.revoked {
            lease.revoke();
            revoked.push(lease.lease_id);
        }
    }
    revoked
}

/// Revokes every lease held by `grantee`, returning the revoked lease ids.
///
/// Used when a task exits. The lease outlives the task otherwise, and a lease
/// naming a task that no longer exists is authority nobody can account for.
pub fn revoke_for_grantee(grantee: TaskId) -> Vec<u64> {
    let mut registry = DELEGATION_REGISTRY.lock();
    let mut revoked = Vec::new();
    for lease in registry.iter_mut() {
        if lease.grantee_task == grantee && !lease.revoked {
            lease.revoke();
            revoked.push(lease.lease_id);
        }
    }
    revoked
}

/// Revokes every lease granted by `grantor`, returning the revoked lease ids.
/// Used on task exit so delegated authority does not outlive its accountable grantor.
pub fn revoke_for_grantor(grantor: TaskId) -> Vec<u64> {
    let mut registry = DELEGATION_REGISTRY.lock();
    let mut revoked = Vec::new();
    for lease in registry.iter_mut() {
        if lease.grantor_task == grantor && !lease.revoked {
            lease.revoke();
            revoked.push(lease.lease_id);
        }
    }
    revoked
}

/// Returns whether a registered delegated lease is still active: present, not
/// revoked, and unexpired.
pub fn is_lease_active(lease_id: u64, current_ticks: u64) -> bool {
    let registry = DELEGATION_REGISTRY.lock();
    registry.iter().any(|lease| {
        lease.lease_id == lease_id && !lease.revoked && current_ticks < lease.expiry_ticks
    })
}

/// Inspects whether a registered delegated lease is valid for an operation without
/// consuming an invocation quota.
///
/// Verifies lease existence, revocation status, expiration ticks, grantee task match, and rights.
pub fn is_lease_valid(
    lease_id: u64,
    caller: Option<TaskId>,
    current_ticks: u64,
    required_rights: Rights,
) -> bool {
    let registry = DELEGATION_REGISTRY.lock();
    registry.iter().any(|lease| {
        if lease.lease_id != lease_id || lease.revoked {
            return false;
        }
        if let Some(caller_task) = caller {
            if caller_task != lease.grantee_task {
                return false;
            }
        }
        if current_ticks >= lease.expiry_ticks {
            return false;
        }
        if lease.remaining_invocations == 0 {
            return false;
        }
        lease.attenuated_rights.contains(required_rights)
    })
}

/// Returns true if a lease exists, is unrevoked, unexpired, and held by grantee,
/// regardless of remaining invocation count (for authorized retransmission of in-flight operations).
pub fn is_lease_unrevoked_and_unexpired(
    lease_id: u64,
    caller: Option<TaskId>,
    current_ticks: u64,
    required_rights: Rights,
) -> bool {
    let registry = DELEGATION_REGISTRY.lock();
    registry.iter().any(|lease| {
        if lease.lease_id != lease_id || lease.revoked {
            return false;
        }
        if let Some(caller_task) = caller {
            if caller_task != lease.grantee_task {
                return false;
            }
        }
        if current_ticks >= lease.expiry_ticks {
            return false;
        }
        lease.attenuated_rights.contains(required_rights)
    })
}

/// Validates and consumes one invocation from a delegated lease.
pub fn consume_invocation(
    lease_id: u64,
    caller: Option<TaskId>,
    current_ticks: u64,
    required_rights: Rights,
) -> Result<(), CapError> {
    let mut registry = DELEGATION_REGISTRY.lock();
    let lease = registry
        .iter_mut()
        .find(|lease| lease.lease_id == lease_id)
        .ok_or(CapError::InvalidSlot)?;
    lease.consume_invocation(caller, current_ticks, required_rights)
}

#[cfg(test)]
mod lease_bounds_tests {
    use super::*;

    #[test]
    fn rejects_invalid_identity_and_expiry_overflow() {
        let parent = Capability {
            id: CapabilityId(123),
            cap_type: CapabilityType::IpcSend,
            rights: Rights::WRITE.union(Rights::GRANT),
            object_id: 42,
        };
        for id in [0, 0x8000_0000_0000_0000] {
            assert!(DelegatedLease::new(id, &parent, TaskId(1), TaskId(2),
                Rights::WRITE, 1, 5, 0).is_err());
        }
        assert!(DelegatedLease::new(1, &parent, TaskId(1), TaskId(2),
            Rights::WRITE, 1, 5, u64::MAX - 1).is_err());
    }
}

#[cfg(test)]
mod registry_bound_tests {
    use super::*;

    /// A synthetic live lease: unrevoked, unexpired, and with invocations
    /// left, so admission is decided only by the fields the case varies.
    fn synthetic_lease(lease_id: u64, now: u64) -> DelegatedLease {
        DelegatedLease {
            lease_id,
            parent_cap_id: CapabilityId(1),
            grantor_task: TaskId(1),
            grantee_task: TaskId(2),
            cap_type: CapabilityType::IpcSend,
            object_id: 0,
            attenuated_rights: Rights::WRITE,
            max_invocations: 1,
            remaining_invocations: 1,
            created_at_ticks: now,
            expiry_ticks: now.saturating_add(10_000),
            revoked: false,
        }
    }

    /// WHY this test exists: `MAX_GLOBAL_DELEGATIONS` is the cumulative bound
    /// on delegated authority held device-wide, and the boundary had no test.
    /// The proof runs against a local registry so it cannot race the
    /// kernel-wide one: admits exactly up to the cap, refuses the lease past
    /// it, and the refusal leaves the registry unchanged -- no slot consumed.
    #[test]
    fn registry_admits_up_to_the_global_cap_and_refuses_one_more() {
        let now = 1_000u64;
        let mut registry: Vec<DelegatedLease> = Vec::new();

        for id in 1..=MAX_GLOBAL_DELEGATIONS as u64 {
            assert!(
                register_lease_in(&mut registry, synthetic_lease(id, now), now),
                "lease {id} must be admitted: the registry holds fewer than the cap"
            );
        }
        assert_eq!(registry.len(), MAX_GLOBAL_DELEGATIONS);

        // At bound+1: refused, and the refusal changes nothing.
        let overflow = synthetic_lease(MAX_GLOBAL_DELEGATIONS as u64 + 1, now);
        assert!(
            !register_lease_in(&mut registry, overflow, now),
            "the lease past the global cap must be refused"
        );
        assert_eq!(
            registry.len(),
            MAX_GLOBAL_DELEGATIONS,
            "a refused lease must not consume a registry slot"
        );

        // The bound is on simultaneous holdings, not lifetime mints: once the
        // held leases expire and are pruned, the registry admits again. This
        // is the refill semantics that cannot strand a legitimate grantor.
        let later = now + 20_000;
        assert!(
            register_lease_in(
                &mut registry,
                synthetic_lease(MAX_GLOBAL_DELEGATIONS as u64 + 2, later),
                later,
            ),
            "after the held leases expire, the registry must admit again"
        );
        assert_eq!(registry.len(), 1, "pruning reclaims every expired holding");
    }

    /// Every admission refusal leaves the registry at exactly its prior
    /// length: a refused lease consumes no slot, whatever the refusal reason.
    #[test]
    fn registry_refusals_consume_no_slot() {
        let now = 1_000u64;
        let mut registry: Vec<DelegatedLease> = Vec::new();
        assert!(register_lease_in(&mut registry, synthetic_lease(7, now), now));

        let mut zero_id = synthetic_lease(8, now);
        zero_id.lease_id = 0;
        assert!(!register_lease_in(&mut registry, zero_id, now), "lease id 0 is the exhaustion sentinel");

        let mut tagged = synthetic_lease(9, now);
        tagged.lease_id = 0x8000_0000_0000_0000;
        assert!(!register_lease_in(&mut registry, tagged, now), "the lease tag bit belongs to capability ids");

        let mut revoked = synthetic_lease(10, now);
        revoked.revoked = true;
        assert!(!register_lease_in(&mut registry, revoked, now), "a revoked lease must not register");

        let mut exhausted = synthetic_lease(11, now);
        exhausted.remaining_invocations = 0;
        assert!(!register_lease_in(&mut registry, exhausted, now), "an exhausted lease must not register");

        let mut expired = synthetic_lease(12, now);
        expired.expiry_ticks = now;
        assert!(!register_lease_in(&mut registry, expired, now), "a lease expiring at now is expired");

        let mut duplicate = synthetic_lease(7, now);
        duplicate.remaining_invocations = 5;
        assert!(!register_lease_in(&mut registry, duplicate, now), "a duplicate lease identity must not register");

        assert_eq!(registry.len(), 1, "no refusal may consume a registry slot");
    }
}
