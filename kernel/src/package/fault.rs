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

use core::sync::atomic::{AtomicBool, Ordering};

/// The seam flag. RAM-only by design: a reboot always starts disarmed.
static INSTALL_STAGE_FAULT_SEAM: AtomicBool = AtomicBool::new(false);

/// Arms or disarms the stage-commit fault seam (debug console control).
pub fn set_install_stage_fault_seam(arm: bool) {
    INSTALL_STAGE_FAULT_SEAM.store(arm, Ordering::Relaxed);
}

/// Reports whether the stage-commit fault seam is currently armed.
pub fn install_stage_fault_seam_armed() -> bool {
    INSTALL_STAGE_FAULT_SEAM.load(Ordering::Relaxed)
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