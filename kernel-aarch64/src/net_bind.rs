// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! G-1 increment 1d — the AArch64 binding of the kernel-core UDP datapath.
//!
//! # Platform truth — read this first
//!
//! This module is where the architecture-neutral net core
//! (`interos_kernel_core::net`, extracted in G-1 step 1) becomes live on
//! AArch64: a DTB-probed **virtio-net station** ([`VirtioNetDevice`] over the
//! virtio-mmio transport), the kernel-core [`UdpDatapath`], the kernel
//! loopback device, the arch timer as the tick source, and the shared
//! [`crate::syscall::NET_SOCKET_TABLE`]. The syscall arms for 22 (`NetSendTo`),
//! 93 (`NetworkPoll`) and 95 (`NetSendSocket`) in `crate::syscall` call through
//! the three entry points below. What this binding does NOT make true:
//!
//! - TCP and DNS remain named `-38` (`-ENOSYS`) refusals (94/97/98/99/100):
//!   the core has no TCP demultiplexer and no DNS resolver (the datapath
//!   module's "What is deliberately NOT extracted" list cites the x86 lines
//!   that keep them).
//! - RISC-V is unchanged and still refuses the whole datapath surface: it has
//!   no virtio-mmio DTB walk and binds no device or datapath. Binding it is a
//!   follow-up increment whose prerequisites this module documents (see
//!   "RISC-V follow-up" below).
//! - x86 is untouched and still runs its own `kernel/src/net` stack.
//! - The send path (22/95) is live over the same device, but no application
//!   sends: outbound traffic is QEMU-exercised only insofar as the guest's own
//!   ARP replies must leave the station for inbound delivery to complete. The
//!   acceptance journey (`tests/verify_aarch64_virtio_net.py`) proves INBOUND
//!   delivery — a host-originated datagram reaching netd's socket 4242 — and
//!   says so; it does not claim an outbound journey.
//!
//! # The station device: placement and the probe/activate contract
//!
//! [`VirtioNetDevice`] owns two 4 KiB-aligned queue regions and two 24.5 KiB
//! packet pools — roughly 60 KiB — and its `activate()` programs the queue
//! registers from the address the struct FINALLY occupies, so the struct must
//! be moved to its permanent location before `activate` runs. This module
//! follows the exact pattern the journal's virtio-blk binding already uses
//! (`crate::storage::bind_journal_device`): `probe` builds the device in the
//! caller's frame, the device is moved into a kernel static, and `activate`
//! then programs the queues from the static's address. The static is behind a
//! [`spin::Mutex`] (not the journal's `&'static mut` hand-off) because the
//! datapath entry points below borrow the device per operation from syscall
//! context on any hart, long after the boot walk that bound it.
//!
//! WHY the stack arithmetic works: `probe` runs from the DTB walk in
//! `aarch64_kernel_main`, so its ~60 KiB frame sits on the 256 KiB primordial
//! boot stack (linker.ld `.stack`) on top of the ~29.9 KiB `kernel_main`
//! frame — roughly 160 KiB of headroom remains. The ML-DSA-65 verify chain's
//! ~123.3 KiB peak (the reason the boot stack was enlarged) runs earlier in
//! `kernel_main` and is not nested with the walk. Any future caller of
//! [`bind_station`] from a task stack must re-check this arithmetic: a kernel
//! task's 16 KiB stack cannot host the probe frame.
//!
//! # Tick source: no conversion, and why
//!
//! The core's ARP constants were calibrated against x86's tick clock:
//! `ARP_REQUEST_RETRY_TICKS` = 100, `ARP_REQUEST_TIMEOUT_TICKS` = 20 000,
//! `ARP_CACHE_TICKS` = 600 000 — and x86's `interrupts::get_system_ticks()`
//! returns **milliseconds since boot** at `SYSTEM_TICK_HZ` = 1 000
//! (`kernel/src/interrupts.rs`). AArch64's `crate::timer::system_ticks_ms()`
//! returns monotonic 1 kHz millisecond ticks derived from `CNTVCT_EL0` /
//! `CNTFRQ_EL0` (its own doc: "1 kHz `SYSTEM_TICK_HZ` parity"). Both clocks
//! are therefore the same unit — 1 kHz milliseconds — and the constants port
//! verbatim with NO conversion. A wrong conversion here (e.g. feeding raw
//! `CNTVCT` counts at QEMU's 62.5 MHz) would shrink every ARP window by five
//! orders of magnitude; the unit match is the fidelity property, stated so a
//! future timer change is auditable. One difference is in the safe direction:
//! x86's tick counter advances only on delivered timer interrupts, while
//! `system_ticks_ms()` reads the free-running hardware counter and never
//! stands still with interrupts masked — the same property x86's own
//! `monotonic_ms()` exists for, and exactly the seam the core's [`TickSource`]
//! trait names ("the AArch64/RISC-V counter").
//!
//! # Configuration: explicit QEMU user-net parameters, not a core default
//!
//! The datapath is configured with 10.0.2.15 (host) / 10.0.2.2 (gateway).
//! WHY explicit parameters and not [`DatapathConfig::x86_qemu_slirp`]: QEMU's
//! user-mode (SLIRP) networking presents exactly these addresses to the guest
//! on EVERY architecture — they are the SLIRP defaults, not x86-specific — and
//! the core deliberately offers no silent platform default (the
//! `x86_qemu_slirp()` constructor is named for the x86 rewiring follow-up).
//! Constructing with explicit parameters at the binding site keeps the core
//! untouched and makes the platform assumption visible here, where a reader
//! can see which QEMU topology it presumes. A non-SLIRP platform would need a
//! real address configuration path (DHCP or DTB), which is follow-up work.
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
//! With no station bound (no virtio-net answered the DTB probe, or it refused
//! probe/activate), every datapath entry point answers [`NetError::DeviceDown`]
//! (the syscall arms map it to -19/-ENODEV): this platform has no device that
//! can carry a frame, and the honest answer is a refusal. There is deliberately
//! NO loopback-as-station fallback: the x86 stack's `NetworkDeviceManager`
//! loopback fallback is how netd once reported its own transmissions as
//! external arrivals, and this kernel will not recreate that ambiguity. A
//! loopback send without a station is refused for the same reason the core
//! requires a station even for loopback frames: the frame's source MAC is read
//! from the station device.
//!
//! # RISC-V follow-up (prerequisites, as observed from here)
//!
//! Binding the same core on RISC-V needs, in order: a virtio-mmio discovery
//! path (the RISC-V `virt` board's transports are NOT at the AArch64 DTB
//! layout — the journal scan in `crate::storage` documents the two boards'
//! different geometries), the same probe/move/activate placement for the
//! >50 KiB device struct on a stack that can host it, a RISC-V tick source in
//! the same 1 kHz-millisecond unit (its `rdtime`-derived clock must be checked
//! against `timebase-frequency`), and the same capability grants (already
//! minted to netd there). Until then RISC-V's datapath numbers stay named
//! refusals, honestly.
// ---------------------------------------------------------------------------

use interos_kernel_core::net::{
    DatapathConfig, Ipv4Address, LoopbackDevice, MmioAccess, NetError, NetworkDevice, TickSource,
    UdpDatapath, VirtioNetDevice,
};

/// QEMU user-mode (SLIRP) guest address — the SLIRP default on every arch.
/// See the module documentation ("Configuration") for why this is an explicit
/// binding-site parameter rather than a core default.
const QEMU_USERNET_HOST_IP: Ipv4Address = Ipv4Address([10, 0, 2, 15]);

/// QEMU user-mode (SLIRP) gateway address — the SLIRP default on every arch.
const QEMU_USERNET_GATEWAY_IP: Ipv4Address = Ipv4Address([10, 0, 2, 2]);

/// The station device: this architecture's [`NetworkDevice`] binding, when a
/// virtio-net transport answered the DTB probe. `None` until (and unless)
/// [`bind_station`] succeeds; every datapath entry point refuses honestly
/// while it is `None` (see the module documentation). The `Option` lives
/// inside the mutex so the device's final address — the address `activate()`
/// programs the queues from — is the static's own, for the kernel's lifetime.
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

/// The arch tick source: 1 kHz milliseconds from the ARM generic timer
/// (`CNTVCT_EL0` / `CNTFRQ_EL0`), the same unit the core's ARP constants were
/// calibrated against — see the module documentation ("Tick source").
pub struct Aarch64TickSource;

impl TickSource for Aarch64TickSource {
    fn now_ticks(&self) -> u64 {
        crate::timer::system_ticks_ms()
    }
}

/// The installed tick source. A unit struct: `Send + Sync` by construction,
/// read-only state (the hardware counter), never blocks.
pub static NET_TICKS: Aarch64TickSource = Aarch64TickSource;

/// Binds the DTB-declared virtio-net transport at `base` as this architecture's
/// station device: probe (status handshake, minimal feature negotiation, MAC
/// read), move into the static, then `activate` from the static's final
/// address. Called from the `virtio,mmio` DTB walk in `aarch64_kernel_main`
/// for `device_id == 1` transports; the caller's own arch probe
/// (`crate::virtio::VirtioMmioDevice::probe`) has already validated magic,
/// modern version, device id and `VIRTIO_F_VERSION_1`, and mapped the region.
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
        crate::kprintln!(
            "[NET] a virtio-net station is already bound; refusing the second transport at 0x{base:08x}."
        );
        return false;
    }

    // SAFETY: `base` is the physical (identity-mapped) base of a virtio-mmio
    // transport the caller's arch probe already mapped with `ensure_mapped`
    // and validated (magic, version 2, device id 1, VIRTIO_F_VERSION_1); the
    // device reads and writes only its own 4 KiB register window.
    let acc = unsafe { MmioAccess::new(base) };

    // WHY this is safe on the boot stack: `probe` builds the ~60 KiB device in
    // THIS frame, on the 256 KiB primordial stack with ~160 KiB of headroom at
    // the DTB walk's depth (the arithmetic is in the module documentation).
    let device = match VirtioNetDevice::probe(acc) {
        Some(device) => device,
        None => {
            crate::kprintln!(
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
        crate::kprintln!(
            "[NET] virtio-net at 0x{base:08x} refused activation (queue geometry, features, or DRIVER_OK); booting without a NIC."
        );
        return false;
    }

    let mac = station.as_ref().expect("device activated above").mac();
    crate::kprintln!(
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
