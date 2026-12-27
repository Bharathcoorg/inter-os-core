// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Test-only fault seam for the NativeRapp install transaction on AArch64.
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
//! THE AARCH64 PORT DIFFERENCE: the x86 seam parks on `hlt` after draining
//! COM1. AArch64 has no `hlt` instruction and no COM1; it drains the PL011
//! Transmit FIFO through the Frame-Register TXFE bit and parks with `wfi`
//! after masking the interrupt states with `msr daifset, #0xf` (the same
//! idiom the kernel's own panic loop uses). `wfi` is not an exit and not a
//! reset: the QEMU process stays alive and the guest stays silent, which is
//! exactly the state the journey's hard kill turns into the power loss.
//!
//! THE SECOND SEAM (rollback): `maybe_halt_at_rollback` is the same
//! instrument pointed at the OTHER half of the install transaction's failure
//! contract. A put or activate failure rolls the registry back
//! (`rollback_install`), and a power cut between the in-RAM rollback and its
//! journal commit is the documented "interrupted rollback" window
//! (storage-attack Vector 6). The rollback seam has its OWN RAM-only flag,
//! independent of the stage seam, and the same halt discipline. WHAT IT
//! ADDS: the journey can now pin the interrupted-rollback landing
//! deterministically instead of declaring Vector 6 unexercisable.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::uart::{PL011_FR, PL011_FR_TXFE};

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
/// WHY it sits exactly here: the caller (`install_package_candidate` in the
/// AArch64 lifecycle module, the same transaction the syscall-27 path runs on
/// this architecture) invokes this immediately after `stage` has committed the
/// Staged registry record and before the payload put begins, so an armed seam
/// freezes the guest with the stage record durable and the payload absent --
/// the exact state the boot reconcile pass must recover.
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the install proceeds unchanged. When armed it prints the
/// marker, drains PL011 so the marker reaches the host before the CPU parks
/// (a transmit write returns as soon as the byte entered the FIFO, so without
/// the drain the marker could still be inside the UART at the halt), then
/// disables interrupt states and parks: the guest is frozen at the crash window
/// and nothing -- not even the timer -- can move it forward.
///
/// The drain polls PL011 Frame Status bit 7 (TXFE: transmit FIFO empty), up to
/// one million spins. That bit is NOT the "transmit holding register full"
/// bit: TXFF is bit 5 and is used elsewhere in this file, and its polarity
/// means "the port still has room" -- the opposite of readiness. TXFE is the
/// one that means every buffered byte has left the line. Past the bound the
/// marker is already as delivered as it will be, and the halt -- the point of
/// the seam -- still happens.
pub fn maybe_halt_after_stage_commit(package_id: &str) {
    if !INSTALL_STAGE_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::kprintln!(
        "[RAPP_FAULT] HALT_AT_STAGE_COMMIT id={} the stage record is committed and the payload put has not started; guest halted for crash injection",
        package_id
    );

    // PL011 base 0x09000000 on QEMU virt; Frame Status at base + 0x18.
    // TXFE (bit 7) is set once the transmit FIFO is empty.
    let uart = crate::uart::Pl011Uart::new(crate::uart::DEFAULT_PL011_BASE);
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { uart.read_reg(PL011_FR) & PL011_FR_TXFE } != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }

    // Disable interrupt states, then park. `wfi` wakes on any interrupt, so the
    // daif mask must stay set; the loop re-enters it only to be explicit. No
    // exit and no reset: the QEMU process stays alive and the guest stays
    // silent, which is what makes the journey's hard kill the simulated power
    // loss.
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nomem, nostack));
        loop {
            core::arch::asm!(
                "dsb sy",
                "wfi",
                options(nomem, nostack)
            );
        }
    }
}

/// The deterministic halt point of the install transaction's ROLLBACK.
///
/// WHY it sits exactly here: the caller (`PackageRegistry::rollback_install`
/// in the registry module, reached from the lifecycle put/activate failure
/// arms of `install_package_candidate`) invokes this immediately after
/// `apply_rollback` has restored the prior record (or removed the candidate)
/// and pruned the orphaned snapshot IN RAM, and before the rollback's journal
/// commit (`persist`) begins -- the documented interrupted-rollback window
/// (storage-attack Vector 6). An armed seam freezes the guest there: the
/// in-RAM state is rolled back, the durable state still shows the staged
/// candidate, and the next boot's reconcile pass is what must recover.
///
/// LOCK STATE (documented, deliberate): every caller reaches
/// `rollback_install` as `PACKAGE_REGISTRY.lock().rollback_install(..)`, so
/// the registry mutex is HELD for the whole call -- including this halt. The
/// stage seam, by contrast, is reached after the stage block's guard is
/// dropped. This is safe precisely because the halt never returns: no other
/// context can ever need the lock again on a frozen single-CPU guest, and the
/// journey's hard kill is the only exit (the same discipline as the stage
/// seam, with the additional fact that the frozen guest holds a lock).
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the rollback proceeds unchanged; in a production build the
/// call site is compiled out entirely and this function does not exist. When
/// armed it follows the stage seam's halt discipline exactly: print the
/// marker, drain PL011 (TXFE, bounded one million spins), mask the interrupt
/// states, and park in the `wfi` loop.
pub fn maybe_halt_at_rollback(package_id: &str) {
    if !INSTALL_ROLLBACK_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::kprintln!(
        "[RAPP_FAULT] HALT_AT_ROLLBACK id={} the in-RAM rollback is applied and the registry journal commit has not started; guest halted for crash injection",
        package_id
    );

    // PL011 base 0x09000000 on QEMU virt; Frame Status at base + 0x18.
    // TXFE (bit 7) is set once the transmit FIFO is empty -- the same drain
    // the stage seam above uses, for the same reason: a transmit write
    // returns as soon as the byte entered the FIFO, so without the drain the
    // marker could still be inside the UART at the halt.
    let uart = crate::uart::Pl011Uart::new(crate::uart::DEFAULT_PL011_BASE);
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { uart.read_reg(PL011_FR) & PL011_FR_TXFE } != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }

    // Disable interrupt states, then park -- the same idiom as the stage
    // seam. No exit and no reset: the QEMU process stays alive and the guest
    // stays silent, frozen mid-rollback with the registry mutex held.
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nomem, nostack));
        loop {
            core::arch::asm!(
                "dsb sy",
                "wfi",
                options(nomem, nostack)
            );
        }
    }
}