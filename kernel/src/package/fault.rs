// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Test-only fault seam for the NativeRapp install transaction.
//!
//! WHY this exists: the app-driven install (syscall 27, `sys_package_install`)
//! commits its durable transaction stage -> payload put -> activate. A power
//! loss between the stage commit and the put leaves a Staged registry record
//! whose payload the blob store cannot bind to -- the documented crash window
//! that `PackageRegistry::reconcile_staged_native_rapp_records` recovers at
//! the next boot. Before this seam that state could only be reached by racing
//! a real install against a process kill, so the landing point -- and
//! therefore the recovery proof -- was nondeterministic.
//!
//! WHAT this is: an explicit, debug-control-plane-only halt point inside the
//! install transaction. When the seam is armed, the guest stops immediately
//! after the stage record has been committed (journal kind 1) and before the
//! payload put (journal kind 5) begins, after printing a marker that names the
//! package. The journey then hard-kills the halted guest -- the simulated
//! power loss lands exactly in the window -- and asserts the next boot's
//! recovery.
//!
//! WHAT this is NOT: not a production feature (the whole module is compiled
//! out without `debug-control-plane`), not a panic (no panic marker is printed
//! and the panic policy is not consulted, so the journey's no-panic assertion
//! stays meaningful), and not the crash itself -- the crash is the journey's
//! process kill; this seam only pins the moment it lands on. The flag lives
//! only in RAM, so every reboot starts with the seam disarmed and no console
//! line can re-enable it in a production image (the module does not exist
//! there).
//!
//! THE SECOND SEAM (rollback): `maybe_halt_at_rollback` is the same
//! instrument pointed at the OTHER half of the install transaction's failure
//! contract. A put or activate failure rolls the registry back
//! (`rollback_install`), and a power cut between the in-RAM rollback and its
//! journal commit is the documented "interrupted rollback" window
//! (storage-attack Vector 6). The rollback seam has its OWN RAM-only flag,
//! independent of the stage seam, and the same halt discipline. WHAT IT
//! ADDS: the interrupted-rollback landing can be pinned deterministically
//! instead of declared unexercisable.

use core::sync::atomic::{AtomicBool, Ordering};

/// The seam flag. RAM-only by design: a reboot always starts disarmed.
static INSTALL_STAGE_FAULT_SEAM: AtomicBool = AtomicBool::new(false);

/// The rollback seam flag. A SECOND, independent RAM-only flag: arming one
/// seam never arms the other, and a reboot always starts both disarmed.
static INSTALL_ROLLBACK_FAULT_SEAM: AtomicBool = AtomicBool::new(false);

/// Arms or disarms the stage-commit fault seam (debug console control).
pub fn set_install_stage_fault_seam(arm: bool) {
    INSTALL_STAGE_FAULT_SEAM.store(arm, Ordering::Relaxed);
}

/// Reports whether the stage-commit fault seam is currently armed.
pub fn install_stage_fault_seam_armed() -> bool {
    INSTALL_STAGE_FAULT_SEAM.load(Ordering::Relaxed)
}

/// Arms or disarms the rollback fault seam (debug console control).
pub fn set_install_rollback_fault_seam(arm: bool) {
    INSTALL_ROLLBACK_FAULT_SEAM.store(arm, Ordering::Relaxed);
}

/// Reports whether the rollback fault seam is currently armed.
pub fn install_rollback_fault_seam_armed() -> bool {
    INSTALL_ROLLBACK_FAULT_SEAM.load(Ordering::Relaxed)
}

/// The deterministic halt point of the install transaction.
///
/// WHY it sits exactly here: the caller (`commit_verified_rapp_install` in the
/// syscall module) invokes this immediately after `stage_verified` has
/// committed the Staged registry record and before the payload put begins, so
/// an armed seam freezes the guest with the stage record durable and the
/// payload absent -- the exact state the boot reconcile pass must recover.
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the install proceeds unchanged. When armed it prints the
/// marker, drains COM1 so the marker reaches the host before the CPU parks
/// (`write_fmt` returns as soon as the byte entered the 16550 transmit
/// holding register, so without the drain the marker could still be inside
/// the UART at the halt), then disables interrupts and halts in a loop: the
/// guest is frozen at the crash window and nothing -- not even the timer --
/// can move it forward.
pub fn maybe_halt_after_stage_commit(package_id: &str) {
    if !INSTALL_STAGE_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::serial_println!(
        "[RAPP_FAULT] HALT_AT_STAGE_COMMIT id={} the stage record is committed and the payload put has not started; guest halted for crash injection",
        package_id
    );
    // COM1 base 0x3F8; the Line Status Register sits at offset 5. TEMT (bit 6)
    // means both the transmit holding register and the shift register are
    // empty: every printed byte has left the port. The wait is bounded so a
    // console the host stopped draining cannot wedge the seam before the halt;
    // past the bound the marker is already as delivered as it will be, and the
    // halt -- the point of the seam -- still happens.
    let mut lsr = x86_64::instructions::port::Port::<u8>::new(0x3F8 + 5);
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { lsr.read() } & 0x40 != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }
    unsafe {
        x86_64::instructions::interrupts::disable();
        loop {
            x86_64::instructions::hlt();
        }
    }
}

/// The deterministic halt point of the install transaction's ROLLBACK.
///
/// WHY it sits exactly here: the callers (`commit_verified_rapp_install` and
/// the APK registration failure arm in the syscall module, the legacy console
/// commit's activation-failure arm in the serial module) invoke this from
/// inside `PackageRegistry::rollback_install`, immediately after the prior
/// record has been restored (or the candidate removed) IN RAM and before the
/// rollback's journal commit (`persist`) begins -- the documented
/// interrupted-rollback window (storage-attack Vector 6). An armed seam
/// freezes the guest there: the in-RAM state is rolled back, the durable
/// state still shows the staged candidate, and the next boot's recovery is
/// what must reconcile the two.
///
/// LOCK STATE (documented, deliberate): every caller reaches
/// `rollback_install` as `PACKAGE_REGISTRY.lock().rollback_install(..)`, so
/// the registry mutex is HELD for the whole call -- including this halt. The
/// stage seam, by contrast, is reached between lock acquisitions. This is
/// safe precisely because the halt never returns: no other context can ever
/// need the lock again on a frozen guest, and the journey's hard kill is the
/// only exit (the same discipline as the stage seam, with the additional
/// fact that the frozen guest holds a lock).
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the rollback proceeds unchanged; in a production build the
/// call site is compiled out entirely and this function does not exist. When
/// armed it follows the stage seam's halt discipline exactly: print the
/// marker, drain COM1 (LSR TEMT, bounded one million spins), disable
/// interrupts, and park in the `hlt` loop.
pub fn maybe_halt_at_rollback(package_id: &str) {
    if !INSTALL_ROLLBACK_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::serial_println!(
        "[RAPP_FAULT] HALT_AT_ROLLBACK id={} the in-RAM rollback is applied and the registry journal commit has not started; guest halted for crash injection",
        package_id
    );
    // COM1 base 0x3F8; the Line Status Register sits at offset 5. TEMT (bit 6)
    // means both the transmit holding register and the shift register are
    // empty: every printed byte has left the port. The wait is bounded so a
    // console the host stopped draining cannot wedge the seam before the halt;
    // past the bound the marker is already as delivered as it will be, and the
    // halt -- the point of the seam -- still happens.
    let mut lsr = x86_64::instructions::port::Port::<u8>::new(0x3F8 + 5);
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { lsr.read() } & 0x40 != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }
    // WHY no `unsafe` wrapper here (the stage seam above has one): this
    // x86_64 crate's `interrupts::disable` and `hlt` are safe APIs, and
    // wrapping them only earns an `unnecessary_unsafe_block` warning. The
    // stage seam keeps its historical wrapper untouched; the emitted
    // instructions are identical either way.
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}