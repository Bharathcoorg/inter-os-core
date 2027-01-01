// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! G-1 increment 1e — the RISC-V 64 binding of the kernel-core UDP datapath.
//!
//! # Platform truth — read this first
//!
//! This module is where the architecture-neutral net core
//! (`interos_kernel_core::net`, extracted in G-1 step 1) becomes live on
//! RISC-V: a scanned virtio-net **station** ([`VirtioNetDevice`] over the
//! virtio-mmio transport), the kernel-core [`UdpDatapath`], the kernel
//! loopback device, the `rdtime`-derived tick source converted to the core's
//! 1 kHz-millisecond unit, and the shared [`crate::syscall::NET_SOCKET_TABLE`].
//! The syscall arms for 22 (`NetSendTo`), 93 (`NetworkPoll`) and 95
//! (`NetSendSocket`) in `crate::syscall` call through the three entry points
//! below. This is the RISC-V mirror of the AArch64 binding
//! (`kernel-aarch64/src/net_bind.rs`, increment 1d, commit `e4659c4c`); what
//! this binding does NOT make true:
//!
//! - TCP and DNS remain named `-38` (`-ENOSYS`) refusals (94/97/98/99/100):
//!   the core has no TCP demultiplexer and no DNS resolver (the datapath
//!   module's "What is deliberately NOT extracted" list cites the x86 lines
//!   that keep them).
//! - x86 is untouched and still runs its own `kernel/src/net` stack.
//! - The send path (22/95) is live over the same device, but no application
//!   sends: outbound traffic is QEMU-exercised only insofar as the guest's own
//!   ARP replies must leave the station for inbound delivery to complete. The
//!   acceptance journey (`tests/verify_riscv_virtio_net.py`) proves INBOUND
//!   delivery — a host-originated datagram reaching netd's socket 4242 — and
//!   says so; it does not claim an outbound journey.
//!
//! # Discovery: the storage.rs scan pattern, not the AArch64 DTB walk
//!
//! WHY a scan and not a DTB device walk: this architecture has no arch-side
//! virtio-mmio transport walk (the AArch64 kernel's DTB walk lives in its
//! `virtio` module and validates transports before dispatching on device id).
//! The RISC-V precedent is `crate::storage::bind_journal_device`: the FDT's
//! `virtio,mmio` nodes when the DTB enumerates them, else the documented QEMU
//! `virt` fixed-slot window (8 slots at 0x1000_1000, stride 0x1000 — the same
//! geometry `crate::storage` documents and `mmu::is_valid_mmio_peripheral`
//! admits). [`bind_station_scan`] follows that pattern exactly, with one
//! addition the storage scan does not need: each candidate slot is IDENTIFIED
//! before it is touched — magic ("virt"), then device id — because a wrong
//! identification here would ACK a virtio-BLK driver as a network device. The
//! identification reads are register reads only (no status write, no feature
//! negotiation); the full probe/activate split belongs to [`bind_station`] and
//! runs only on a slot that answered `device_id == VIRTIO_DEV_NET`.
//!
//! WHY the identification gates on transport version 2 before probing: the 1c
//! driver is modern-only BY DESIGN (it refuses a version-1 device — the legacy
//! queue protocol has no 64-bit queue addresses). QEMU 11.1's virtio-mmio
//! transports DEFAULT TO `force-legacy=true` (measured on this host's
//! qemu-system-riscv64 11.1.0: without `-global virtio-mmio.force-legacy=off`
//! the net transport's version register reads 1; the scan logs that honest
//! refusal and boot proceeds NIC-less — no gate was weakened to accommodate
//! the default, and the acceptance journey passes the flag with a WHY comment
//! citing this measurement). A legacy transport is therefore reported by its
//! version here rather than buried in the probe-refusal line.
//!
//! # The station device: placement and the probe/activate contract
//!
//! Identical to the AArch64 binding, down to the static's shape:
//! [`VirtioNetDevice`] owns two 4 KiB-aligned queue regions and two 24.5 KiB
//! packet pools — roughly 60 KiB — and its `activate()` programs the queue
//! registers from the address the struct FINALLY occupies, so the struct must
//! be moved to its permanent location before `activate` runs. This module
//! follows the exact pattern the journal's virtio-blk binding already uses
//! (`crate::storage::try_bind_virtio_mmio`): `probe` builds the device in the
//! caller's frame, the device is moved into a kernel static, and `activate`
//! then programs the queues from the static's address. The static is behind a
//! [`spin::Mutex`] (not the journal's `&'static mut` hand-off) because the
//! datapath entry points below borrow the device per operation from syscall
//! context on any hart, long after the boot scan that bound it.
//!
//! WHY the stack arithmetic works — and why the boot stack was enlarged:
//! `probe` runs from the boot scan in `kmain`, so its ~60 KiB frame sits on
//! the primordial boot stack (linker.ld `. += 0x40000`) on top of the 496-byte
//! `kmain` frame measured on the shipped ELF — roughly 195 KiB of headroom
//! remains after the ~58.5 KiB probe chain (scan frame + `bind_station` frame
//! + `probe` frame). The 64 KiB stack this kernel shipped with left only ~5
//! KiB, which is below the repo's own standard; 256 KiB matches the AArch64
//! boot stack's documented budget (its enlargement WHY, commit `72b534ae`, is
//! the precedent this mirrors). The reservation is a bare location-counter
//! advance after `_kernel_end`: no loadable section grows and the 64 MiB heap
//! is an independent `.bss` static. Any future caller of [`bind_station`] from
//! a task stack must re-check this arithmetic: a kernel task's 64 KiB stack
//! (task.rs `STACK_SIZE`) cannot comfortably host the probe frame nested under
//! its own call chain.
//!
//! # Tick source: rdtime converted to the core's 1 kHz-millisecond unit
//!
//! The core's ARP constants were calibrated against x86's tick clock:
//! `ARP_REQUEST_RETRY_TICKS` = 100, `ARP_REQUEST_TIMEOUT_TICKS` = 20 000,
//! `ARP_CACHE_TICKS` = 600 000 — and x86's `interrupts::get_system_ticks()`
//! returns **milliseconds since boot** at `SYSTEM_TICK_HZ` = 1 000
//! (`kernel/src/interrupts.rs`). The AArch64 port feeds
//! `timer::system_ticks_ms()` — 1 kHz millisecond ticks — with NO conversion;
//! the unit match IS the fidelity property.
//!
//! RISC-V is NOT in that position, and this module says so rather than
//! pretending: `rdtime` counts at the board's **timebase-frequency**, which
//! the QEMU `virt` DTB exposes as 10 000 000 Hz (10 MHz — measured: the boot
//! log's `timebase=` line prints the DTB value, and `crate::fdt`'s documented
//! fallback default is the same number). 10 MHz ticks are NOT milliseconds —
//! feeding raw `rdtime` into the core would shrink every ARP window by four
//! orders of magnitude (a 20 s ARP timeout would expire in 2 ms; a 100 ms
//! retry would fire after 10 µs), the exact fidelity bug the AArch64 analysis
//! documents for a wrong conversion. So [`RiscvTickSource`] CONVERTS:
//! `now_ticks() = rdtime * 1000 / timebase_freq`, computed in `u128` and
//! saturating, with the timebase read from the FDT (`crate::fdt::board_info`,
//! cached once at bind time in [`TIMEBASE_HZ`], never hardcoded — a platform
//! with a different timebase-frequency converts with its own number). At the
//! QEMU `virt` 10 MHz the conversion is exactly `rdtime / 10 000`, so the
//! ported constants mean what they meant on x86: 100 ticks = 100 ms retry,
//! 20 000 ticks = 20 s timeout, 600 000 ticks = 10 min cache life.
//!
//! WHY `rdtime` and not `trap::timer_ticks()`: the supervisor-timer counter
//! advances only on delivered timer interrupts (`TIMER_INTERVAL` = 100 000
//! rdtime counts — at 10 MHz that is a 100 Hz counter, not even 1 kHz, and it
//! stands still while `sie` is masked, which the boot self-test window does).
//! `rdtime` is the free-running hardware counter: it never stalls with
//! interrupts masked — the same property the AArch64 binding documents for
//! `system_ticks_ms()` and the one x86's `monotonic_ms()` exists for, and
//! exactly the seam the core's [`TickSource`] trait names ("the
//! AArch64/RISC-V counter").
//!
//! # Configuration: explicit QEMU user-net parameters, not a core default
//!
//! Identical to the AArch64 binding: the datapath is configured with
//! 10.0.2.15 (host) / 10.0.2.2 (gateway). WHY explicit parameters and not
//! [`DatapathConfig::x86_qemu_slirp`]: QEMU's user-mode (SLIRP) networking
//! presents exactly these addresses to the guest on EVERY architecture — they
//! are the SLIRP defaults, not x86-specific — and the core deliberately offers
//! no silent platform default (the `x86_qemu_slirp()` constructor is named for
//! the x86 rewiring follow-up). Constructing with explicit parameters at the
//! binding site keeps the core untouched and makes the platform assumption
//! visible here. A non-SLIRP platform would need a real address configuration
//! path (DHCP or DTB), which is follow-up work.
//!
//! # Lock order (a total order; every path takes a subsequence)
//!
//! `NET_DATAPATH` -> `NET_STATION` -> `NET_LOOPBACK` -> `NET_SOCKET_TABLE`.
//! [`poll_datapath`] holds all four (the core's poll takes all four objects as
//! per-op parameters); [`send_datagram`] holds the first three; the 95 arm
//! reads the socket table in a SEPARATE, earlier acquisition (owner/bound
//! proof, then the guard drops) before calling in, so `NET_SOCKET_TABLE` is
//! never held while acquiring the others and no cycle exists. The 21/23/96
//! arms touch `NET_SOCKET_TABLE` alone. The poll holds the locks for at most
//! [`MAX_POLL_BUDGET`](interos_kernel_core::net::MAX_POLL_BUDGET) frames —
//! bounded, so a concurrent socket-table operation spins, never deadlocks.
//!
//! # Fail-closed, and the refusal of a fabricated station
//!
//! With no station bound (no virtio-net answered the scan, it answered at a
//! legacy transport version, or it refused probe/activate), every datapath
//! entry point answers [`NetError::DeviceDown`] (the syscall arms map it to
//! -19/-ENODEV): this platform has no device that can carry a frame, and the
//! honest answer is a refusal. There is deliberately NO loopback-as-station
//! fallback: the x86 stack's `NetworkDeviceManager` loopback fallback is how
//! netd once reported its own transmissions as external arrivals, and this
//! kernel will not recreate that ambiguity. A loopback send without a station
//! is refused for the same reason the core requires a station even for
//! loopback frames: the frame's source MAC is read from the station device.
// ---------------------------------------------------------------------------

use core::sync::atomic::{AtomicU64, Ordering};
use interos_kernel_core::net::{
    DatapathConfig, Ipv4Address, LoopbackDevice, MmioAccess, NetError, NetworkDevice,
    TickSource, UdpDatapath, VirtioMmioAccess, VirtioNetDevice, VIRTIO_DEV_NET,
};

/// QEMU user-mode (SLIRP) guest address — the SLIRP default on every arch.
/// See the module documentation ("Configuration") for why this is an explicit
/// binding-site parameter rather than a core default.
const QEMU_USERNET_HOST_IP: Ipv4Address = Ipv4Address([10, 0, 2, 15]);

/// QEMU user-mode (SLIRP) gateway address — the SLIRP default on every arch.
const QEMU_USERNET_GATEWAY_IP: Ipv4Address = Ipv4Address([10, 0, 2, 2]);

/// The documented QEMU `virt` (rv64) virtio-mmio fixed-slot window: the first
/// transport at 0x1000_1000, stepping by 0x1000, exactly 8 slots — the same
/// geometry `crate::storage` documents ("per the generated DTB") and
/// `crate::mmu::is_valid_mmio_peripheral` admits as the VirtIO MMIO aperture.
/// Used only when the FDT enumerates no `virtio,mmio` nodes (the storage
/// scan's fallback geometry, mirrored here for the same reason).
const VIRTIO_MMIO_BASE: usize = 0x1000_1000;
const VIRTIO_MMIO_STRIDE: usize = 0x1000;
const VIRTIO_MMIO_COUNT: usize = 8;

/// The virtio-mmio transport register offsets this scan reads to IDENTIFY a
/// candidate slot (virtio-mmio spec layout; identical to the core driver's
/// private constants in kernel-core/src/net/virtio_net.rs and to the AArch64
/// arch transport's). Read-only identification: no status write, no feature
/// negotiation — those belong to the core driver's own probe, which runs only
/// on a slot whose device id answered 1.
const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;

/// The virtio-mmio magic ("virt", little-endian) and the modern transport
/// version the 1c driver accepts. Values identical to the core driver's
/// private constants (kernel-core/src/net/virtio_net.rs); the scan re-states
/// them because identification happens here and the driver's copies are not
/// exported.
const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_MMIO_VERSION_MODERN: u32 = 2;

/// The board's timebase-frequency in Hz, cached from the FDT at bind time so
/// [`RiscvTickSource::now_ticks`] does not take the board mutex per call.
/// `0` means "not cached yet"; the fallback then reads `crate::fdt::board_info`
/// directly (which is never 0: the documented QEMU `virt` default is
/// 10 000 000 and the DTB parse only overwrites with a non-zero value).
static TIMEBASE_HZ: AtomicU64 = AtomicU64::new(0);

/// The station device: this architecture's network binding, when a virtio-net
/// transport answered the scan. `None` until (and unless) [`bind_station`]
/// succeeds; every datapath entry point refuses honestly while it is `None`
/// (see the module documentation). The `Option` lives inside the mutex so the
/// device's final address — the address `activate()` programs the queues from
/// — is the static's own, for the kernel's lifetime.
static NET_STATION: spin::Mutex<Option<VirtioNetDevice<MmioAccess>>> = spin::Mutex::new(None);

/// The kernel loopback queue the datapath drains first and transmits
/// loopback-destined frames into (`UdpDatapath::transmit_frame`'s split).
static NET_LOOPBACK: spin::Mutex<LoopbackDevice> = spin::Mutex::new(LoopbackDevice::new());

/// The UDP datapath instance: the x86 `ARP_TABLE` / `ARP_REQUESTS` /
/// `DROP_STATS` / gateway-flag statics moved into one owned instance (the
/// core's design), constructed with the explicit SLIRP addressing above.
/// `UdpDatapath::new` is `const`, so the instance exists from boot, before any
/// syscall can reach it.
static NET_DATAPATH: spin::Mutex<UdpDatapath> = spin::Mutex::new(UdpDatapath::new(
    DatapathConfig::new(QEMU_USERNET_HOST_IP, QEMU_USERNET_GATEWAY_IP),
));

/// The arch tick source: `rdtime` counts converted to the core's
/// 1 kHz-millisecond unit through the board's FDT timebase-frequency — see
/// the module documentation ("Tick source") for the measurement and why the
/// conversion exists on this arch (and did not on AArch64).
pub struct RiscvTickSource;

impl TickSource for RiscvTickSource {
    fn now_ticks(&self) -> u64 {
        let hz = TIMEBASE_HZ.load(Ordering::Acquire);
        // Defensive fallback: the cache is filled by bind_station_scan before
        // any datapath operation can reach a bound station, but a zero would
        // mean "read the board info directly" rather than divide by zero.
        // crate::fdt's value is never 0 (documented default or DTB value).
        let hz = if hz != 0 { hz } else { crate::fdt::board_info().timebase_freq };
        let hz = hz.max(1);
        let raw = crate::trap::read_time();
        // Milliseconds = raw * 1000 / hz, in u128 so no intermediate can
        // overflow (at 10 MHz the u64 raw count would need ~58 years of
        // uptime to reach the u64*1000 boundary; the u128 makes the point
        // moot), saturating at the u64 ceiling.
        let ms = (raw as u128)
            .saturating_mul(1000)
            .checked_div(hz as u128)
            .unwrap_or(u128::MAX);
        if ms > u64::MAX as u128 {
            u64::MAX
        } else {
            ms as u64
        }
    }
}

/// The installed tick source. A unit struct: `Send + Sync` by construction,
/// read-only state (the hardware counter + a cached constant), never blocks.
pub static NET_TICKS: RiscvTickSource = RiscvTickSource;

/// Caches the board timebase-frequency for [`RiscvTickSource`]. Called at the
/// top of [`bind_station_scan`], before any conversion can be needed; the FDT
/// is parsed (main.rs step 2b-1) long before the scan runs, and `board_info()`
/// answers the documented QEMU `virt` default when the DTB was unusable.
fn init_tick_timebase() {
    let hz = crate::fdt::board_info().timebase_freq;
    if hz != 0 {
        TIMEBASE_HZ.store(hz, Ordering::Release);
    }
}

/// Identifies the virtio-mmio transport at `base` by its registers and binds
/// it as the station when (and only when) it is a MODERN virtio-net device.
///
/// The identification is read-only (magic, device id, version — no status
/// write): a slot that is not a virtio device, or is a different virtio
/// device (the journal's block transport, say), is skipped without being
/// touched beyond those reads — ACKing a block device as a network device
/// would be a corruption of a device this kernel did not come for. A legacy
/// (version-1) net transport is refused BY VERSION with its own log line: the
/// 1c driver is modern-only by design, and QEMU 11.1's transports default to
/// `force-legacy=true` (module documentation, "Discovery"), so the version is
/// the honest, specific diagnosis rather than a generic probe refusal.
fn try_identify_and_bind(base: usize) -> bool {
    // SAFETY: `base` is a physical (identity-mapped) base within the
    // documented QEMU `virt` virtio-mmio aperture — either an FDT-described
    // `virtio,mmio` node's `reg` base or a slot of the fixed 8-slot window —
    // which `crate::mmu::init_sv39` identity-maps (gigapage 0 megapages) and
    // `crate::mmu::is_valid_mmio_peripheral` admits. The identification reads
    // touch only the transport's own 4 KiB register window.
    let acc = unsafe { MmioAccess::new(base) };
    let magic = acc.read32(REG_MAGIC);
    if magic != VIRTIO_MMIO_MAGIC {
        // Not a virtio-mmio transport (an unmapped hole reads as anything but
        // "virt"): skip silently, exactly as the storage scan skips.
        return false;
    }
    let device_id = acc.read32(REG_DEVICE_ID);
    if device_id != VIRTIO_DEV_NET {
        // A virtio device, but not the network one (device id 0 is the
        // journal's block transport): the storage scan owns it. Skip without
        // writing a single register.
        return false;
    }
    let version = acc.read32(REG_VERSION);
    if version != VIRTIO_MMIO_VERSION_MODERN {
        crate::println!(
            "[NET] virtio-mmio slot 0x{base:08x} is a virtio-net transport at transport version {version} (legacy); the 1c driver is modern-only by design — booting without a NIC; the datapath syscalls answer -ENODEV."
        );
        return false;
    }
    bind_station(base)
}

/// Scans for the station: the FDT's `virtio,mmio` nodes when the DTB
/// enumerates them, else the documented QEMU `virt` fixed-slot window (the
/// `crate::storage::bind_journal_device` pattern, mirrored — see the module
/// documentation "Discovery"). Binds the FIRST virtio-net transport that
/// answers, and stops; a second NIC is refused by [`bind_station`] rather
/// than silently ignored. Fail-closed: with no station bound every datapath
/// entry point answers `DeviceDown` and boot proceeds NIC-less — the log says
/// which refusal it was. Returns whether the station is bound.
pub fn bind_station_scan() -> bool {
    // The tick conversion's input, cached before anything can need it.
    init_tick_timebase();

    let info = crate::fdt::board_info();
    let fdt_slots = info.virtio_mmio_candidates();
    if info.from_fdt && !fdt_slots.is_empty() {
        for &mmio in fdt_slots {
            if let Ok(addr) = usize::try_from(mmio) {
                if try_identify_and_bind(addr) {
                    return true;
                }
            }
        }
        crate::println!(
            "[NET] no virtio-net transport answered across {} FDT virtio,mmio node(s) — booting without a NIC; the datapath syscalls answer -ENODEV.",
            fdt_slots.len()
        );
        return false;
    }

    for i in 0..VIRTIO_MMIO_COUNT {
        let mmio = VIRTIO_MMIO_BASE + i * VIRTIO_MMIO_STRIDE;
        if try_identify_and_bind(mmio) {
            return true;
        }
    }
    crate::println!(
        "[NET] no virtio-net transport answered on the virt memory map — booting without a NIC; the datapath syscalls answer -ENODEV."
    );
    false
}

/// Binds the identified virtio-net transport at `base` as this architecture's
/// station device: probe (status handshake, minimal feature negotiation, MAC
/// read), move into the static, then `activate` from the static's final
/// address. Called by [`try_identify_and_bind`] for slots whose registers
/// answered `device_id == 1` at transport version 2; the caller's own arch
/// probe (`crate::storage::VirtioMmioBlockDevice::probe`'s counterpart for
/// this driver — the 1c driver's own `VirtioNetDevice::probe`) validates
/// magic, modern version, device id and `VIRTIO_F_VERSION_1` again from
/// scratch, because the driver — not the scan — owns the handshake.
///
/// Fail-closed on every refusal: a transport that does not acknowledge the
/// driver, lacks the modern feature bit, or refuses the queue/features/
/// `DRIVER_OK` step leaves the static `None` and boot proceeds without a NIC —
/// the datapath syscalls then answer -ENODEV, which is the truth of a platform
/// with no station. Returns whether the station is bound.
pub fn bind_station(base: usize) -> bool {
    // First-come-first-served: one station per kernel. A second virtio-net
    // transport is refused rather than silently ignored, so a platform with
    // two NICs is visible in the log instead of half-bound.
    if NET_STATION.lock().is_some() {
        crate::println!(
            "[NET] a virtio-net station is already bound; refusing the second transport at 0x{base:08x}."
        );
        return false;
    }

    // SAFETY: `base` is the physical (identity-mapped) base of a virtio-mmio
    // transport the scan identified by its registers (magic "virt", device id
    // 1, version 2) within the documented QEMU `virt` aperture; the device
    // reads and writes only its own 4 KiB register window.
    let acc = unsafe { MmioAccess::new(base) };

    // WHY this is safe on the boot stack: `probe` builds the ~60 KiB device in
    // THIS frame, on the 256 KiB primordial stack with ~195 KiB of headroom at
    // the scan's depth (the arithmetic is in the module documentation, and the
    // stack's enlargement WHY lives in linker.ld).
    let device = match VirtioNetDevice::probe(acc) {
        Some(device) => device,
        None => {
            crate::println!(
                "[NET] virtio-net probe refused at 0x{base:08x}: the transport did not acknowledge the driver or does not offer VIRTIO_F_VERSION_1; booting without a NIC."
            );
            return false;
        }
    };

    // The move into the static IS the placement: from here on the device's
    // address is final, so `activate()` programs the queue registers from the
    // address the device DMAs against (the probe/activate contract the 1c
    // driver documents — programming before the move would hand the transport
    // a pre-move address).
    let mut station = NET_STATION.lock();
    *station = Some(device);
    let active = station.as_mut().expect("device inserted above").activate();
    if !active {
        // Refused: give the slot back so the static is exactly `None` again,
        // and keep booting without a NIC.
        *station = None;
        crate::println!(
            "[NET] virtio-net at 0x{base:08x} refused activation (queue geometry, features, or DRIVER_OK); booting without a NIC."
        );
        return false;
    }

    let mac = station.as_ref().expect("device activated above").mac();
    crate::println!(
        "[NET] virtio-net station bound @ 0x{base:08x}: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (modern v2; rx/tx queues active; polled, no IRQ).",
        mac.0[0],
        mac.0[1],
        mac.0[2],
        mac.0[3],
        mac.0[4],
        mac.0[5]
    );
    true
}

/// Syscall 93's engine: one bounded poll of the datapath
/// ([`MAX_POLL_BUDGET`](interos_kernel_core::net::MAX_POLL_BUDGET) frames),
/// delivering into the shared socket table. Lock order per the module
/// documentation. With no station bound the honest answer is
/// [`NetError::DeviceDown`] — there is no device on this platform that can
/// carry a frame, and no fallback device is fabricated (module documentation).
pub fn poll_datapath() -> Result<usize, NetError> {
    let mut datapath = NET_DATAPATH.lock();
    let mut station = NET_STATION.lock();
    let station_dev = station.as_mut().ok_or(NetError::DeviceDown)?;
    let mut loopback = NET_LOOPBACK.lock();
    let mut sockets = crate::syscall::NET_SOCKET_TABLE.lock();
    Ok(datapath.poll_network_interface(station_dev, &mut loopback, &mut sockets, &NET_TICKS))
}

/// Syscalls 22/95's engine: one authorized UDP transmission over the station
/// device (loopback-destined frames go to the kernel loopback queue, per
/// [`UdpDatapath::transmit_frame`]). The source address follows the x86 rule
/// the syscall glue mirrors: a loopback destination is sourced from
/// `Ipv4Address::LOCALHOST`, everything else from the stack's own configured
/// host address (the datapath's `host_ip` — 10.0.2.15 on QEMU user-net). The
/// source PORT is the caller's (`49152` fixed for 22, the socket's own bound
/// port for 95 — the x86 fixed-port/socket-port semantics live in the arms).
///
/// The capability gate and the SINGLE debit both happen inside the core
/// (`send_udp_datagram`'s authorize-then-debit, x86's WHY: a refused send must
/// never consume byte allowance); the caller proves identity and authority in
/// the arm before calling in. `caller_task` is the scheduler's current task id
/// (what x86's `caller_task_id()` supplies); this kernel's budget seam is the
/// declared absence (`UnlimitedNetworkBudget`), so the debit is a no-op that
/// is still passed honestly rather than omitted.
///
/// Refuses with [`NetError::DeviceDown`] while no station is bound — even for
/// a loopback destination, because the core reads the frame's source MAC from
/// the station device (module documentation, "Fail-closed").
pub fn send_datagram(
    caller_task: Option<u64>,
    src_port: u16,
    dst_ip: Ipv4Address,
    dst_port: u16,
    payload: &[u8],
    caps: &dyn interos_kernel_core::net::SendCapabilityGate,
) -> Result<(), NetError> {
    let mut datapath = NET_DATAPATH.lock();
    // The source address is read from the datapath's own configuration before
    // the mutable send borrows begin.
    let host_ip = datapath.config().host_ip;
    let src_ip = if dst_ip.is_loopback() {
        Ipv4Address::LOCALHOST
    } else {
        host_ip
    };
    let mut station = NET_STATION.lock();
    let station_dev = station.as_mut().ok_or(NetError::DeviceDown)?;
    let mut loopback = NET_LOOPBACK.lock();
    datapath.send_udp_datagram(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload,
        station_dev,
        &mut loopback,
        &NET_TICKS,
        caps,
        &interos_kernel_core::net::UnlimitedNetworkBudget,
        caller_task,
    )
}