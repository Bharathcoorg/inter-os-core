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
//! THE RISC-V PORT DIFFERENCE: the x86 seam parks on `hlt` after draining
//! COM1. RISC-V has no `hlt` in the supervisor ISA and prints through SBI
//! legacy `console_putchar`, whose return says nothing about when the byte
//! leaves the 16550 FIFO -- so this port drains the UART transmit path
//! itself, by polling the LSR at the DTB-discovered UART base + 5 for TEMT
//! (bit 6), and parks with `wfi` under `csrci sstatus, 2` (SIE clear) instead
//! of halting the core. `wfi` is not an exit and not a reset: the QEMU
//! process stays alive and the guest stays silent, which is exactly the
//! state the journey's hard kill turns into the power loss. `sbi::shutdown`
//! is deliberately NOT used: it would exit QEMU and destroy the
//! "guest frozen, QEMU alive, produces no output" invariant the journey's
//! boot-2 recovery assertion depends on.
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
/// lifecycle module, the same transaction the syscall-27 arm drives on this
/// architecture) invokes this immediately after `stage` has committed the
/// Staged registry record and before the payload put begins, so an armed seam
/// freezes the guest with the stage record durable and the payload absent --
/// the exact state the boot reconcile pass must recover.
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the install proceeds unchanged. When armed it prints the
/// marker, drains the 16550 transmit path so the marker reaches the host
/// before the CPU parks (SBI `console_putchar` returns once the byte has been
/// handed to the UART, not once it has left the shift register), then clears
/// SIE and parks in a `wfi` loop: the guest is frozen at the crash window and
/// nothing -- not even the timer -- can move it forward.
///
/// The drain polls the NS16550 Line Status Register at `uart_base + 5` for
/// TEMT (bit 6, both the transmit holding register and the transmitter empty),
/// up to one million spins. The base comes from the DTB (`fdt::board_info`)
/// with the documented QEMU `virt` default (0x1000_0000) when the DTB does
/// not name one, so a non-default DTB still drains its own aperture. Past the
/// bound the marker is already as delivered as it will be, and the halt --
/// the point of the seam -- still happens.
///
/// The halt runs inside the syscall/trap path on this architecture (the
/// console verbs are serviced from inside `dispatch_syscall`), so SIE is
/// already masked in the enclosing trap frame; `csrci sstatus, 2` masks it
/// unconditionally anyway, and the unconditional `wfi` loop never falls
/// through, so the trap frame is never resumable. This is a deliberate halt,
/// not a "fixable" stuck trap -- it must NOT be turned into an `sret`.
pub fn maybe_halt_after_stage_commit(package_id: &str) {
    if !INSTALL_STAGE_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::println!(
        "[RAPP_FAULT] HALT_AT_STAGE_COMMIT id={} the stage record is committed and the payload put has not started; guest halted for crash injection",
        package_id
    );

    // NS16550 register offsets: LSR at base + 5. TEMT (bit 6) is set once the
    // transmit holding register and the shift register are both empty. The
    // base is the DTB-discovered aperture (QEMU `virt` default 0x1000_0000),
    // not a hardcoded constant, so a non-default DTB still drains the UART
    // the kernel itself prints through. SBI is deliberately not consulted for
    // this drain: SBI putchar returns before the byte necessarily leaves the
    // FIFO, and the journey measures a silent, halted guest at the window.
    let uart_base = crate::fdt::board_info().uart_base;
    let lsr = (uart_base + 5) as *const u8;
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { core::ptr::read_volatile(lsr) } & 0x40 != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }

    // Clear sstatus.SIE (bit 1) and park. `wfi` wakes on any interrupt that
    // is *enabled*, and with SIE clear no supervisor interrupt is deliverable
    // here, so the loop never falls through. No SBI shutdown, no reset, no
    // panic: the QEMU process stays alive, the guest stays silent, and the
    // journey's hard kill is what turns this halt into the simulated power
    // loss.
    unsafe {
        core::arch::asm!("csrci sstatus, 2", options(nomem, nostack));
        loop {
            core::arch::asm!("wfi", options(nomem, nostack));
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
/// context can ever need the lock again on a frozen single-hart guest, and
/// the journey's hard kill is the only exit (the same discipline as the stage
/// seam, with the additional fact that the frozen guest holds a lock).
///
/// WHEN disarmed (the normal case, and always after a reboot) this returns
/// immediately and the rollback proceeds unchanged; in a production build the
/// call site is compiled out entirely and this function does not exist. When
/// armed it follows the stage seam's halt discipline exactly: print the
/// marker, drain the 16550 transmit path (LSR TEMT, bounded one million
/// spins), clear SIE, and park in the `wfi` loop. The same trap-frame note
/// as the stage seam applies: this is a deliberate halt, never an `sret`.
pub fn maybe_halt_at_rollback(package_id: &str) {
    if !INSTALL_ROLLBACK_FAULT_SEAM.load(Ordering::Relaxed) {
        return;
    }
    crate::println!(
        "[RAPP_FAULT] HALT_AT_ROLLBACK id={} the in-RAM rollback is applied and the registry journal commit has not started; guest halted for crash injection",
        package_id
    );

    // NS16550 Line Status Register at `uart_base + 5`, TEMT (bit 6) -- the
    // same drain the stage seam above uses, for the same reason: SBI putchar
    // returns before the byte necessarily leaves the FIFO, and the journey
    // measures a silent, halted guest at the window.
    let uart_base = crate::fdt::board_info().uart_base;
    let lsr = (uart_base + 5) as *const u8;
    let mut polls = 0u32;
    while polls < 1_000_000 {
        if unsafe { core::ptr::read_volatile(lsr) } & 0x40 != 0 {
            break;
        }
        polls += 1;
        core::hint::spin_loop();
    }

    // Clear sstatus.SIE (bit 1) and park -- the same idiom as the stage seam.
    // No SBI shutdown, no reset, no panic: the QEMU process stays alive, the
    // guest stays silent, frozen mid-rollback with the registry mutex held.
    unsafe {
        core::arch::asm!("csrci sstatus, 2", options(nomem, nostack));
        loop {
            core::arch::asm!("wfi", options(nomem, nostack));
        }
    }
}
