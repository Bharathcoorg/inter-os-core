// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! ARM Generic Architectural Timer Driver (AArch64) & PL031 RTC Probe
//!
//! Controls CNTFRQ_EL0, CNTV_CTL_EL0, CNTV_TVAL_EL0, and CNTVCT_EL0
//! to provide precise monotonic millisecond ticks, plus optional FDT-probed PL031 RTC.

use core::sync::atomic::{AtomicU64, Ordering};

static PL031_BASE: AtomicU64 = AtomicU64::new(0);
static CACHED_FREQ_HZ: AtomicU64 = AtomicU64::new(62_500_000);

pub struct ArmGenericTimer {
    pub frequency_hz: u64,
}

impl ArmGenericTimer {
    pub const fn new() -> Self {
        Self {
            frequency_hz: 62_500_000,
        }
    }

    pub fn read_frequency(&mut self) -> u64 {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let freq: u64;
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq);
            let f = if freq == 0 { 62_500_000 } else { freq };
            self.frequency_hz = f;
            CACHED_FREQ_HZ.store(f, Ordering::Relaxed);
            f
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.frequency_hz
        }
    }

    pub fn program_countdown(&self, ticks: u32) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("msr cntv_tval_el0, {}", in(reg) ticks as u64);
            core::arch::asm!("msr cntv_ctl_el0, {}", in(reg) 1u64);
            core::arch::asm!("isb");
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = ticks;
        }
    }

    pub fn read_counter(&self) -> u64 {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let count: u64;
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) count);
            count
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            0
        }
    }

    /// Returns monotonic elapsed milliseconds (1 kHz `SYSTEM_TICK_HZ` parity).
    pub fn read_ms(&self) -> u64 {
        let freq = CACHED_FREQ_HZ.load(Ordering::Relaxed).max(1);
        let cnt = self.read_counter();
        ((cnt as u128).saturating_mul(1000) / (freq as u128)) as u64
    }
}

/// Returns monotonic 1 kHz millisecond ticks derived from `CNTVCT_EL0` / `CNTFRQ_EL0`.
pub fn system_ticks_ms() -> u64 {
    ArmGenericTimer::new().read_ms()
}

/// Probes an ARM PL031 RTC from the device tree (`compatible = "arm,pl031"`).
/// Platform Truth: if absent in DTB, leaves `PL031_BASE = 0` so callers know no RTC exists.
pub fn init_pl031_from_fdt(dtb: &crate::fdt::ArmFdtParser) -> bool {
    let Ok(node) = dtb.find_node_by_compatible("arm,pl031") else {
        return false;
    };
    let addr_cells = dtb.root_address_cells();
    let Some(base) = dtb.get_node_reg_base(&node, addr_cells) else {
        return false;
    };
    if base == 0 {
        return false;
    }
    crate::mmu::ArmMmu::ensure_mapped(base, 4096);
    PL031_BASE.store(base, Ordering::Release);
    if let Some(secs) = read_rtc_epoch_secs() {
        crate::kprintln!(
            "[OK] RTC: ARM PL031 bound @ 0x{:08X} (epoch {}s).",
            base,
            secs
        );
    }
    true
}

/// Reads current Unix epoch seconds from a probed PL031 RTC, or `None` if no RTC exists.
pub fn read_rtc_epoch_secs() -> Option<u64> {
    let base = PL031_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    let rtcdr = unsafe { core::ptr::read_volatile(base as *const u32) };
    Some(rtcdr as u64)
}
