// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Platform-neutral virtio-net device driver — the device seam's second
//! backend, behind loopback.
//!
//! # Platform truth — read this first
//!
//! **This driver is bound on AArch64 (G-1 increment 1d, commit `e4659c4c`)
//! and has carried frames in QEMU.** It implements the core's
//! [`NetworkDevice`] seam (`super::device`) over the virtio-mmio transport,
//! mirroring the discipline of the shared block driver
//! ([`crate::storage::virtio_blk`]): the same split-virtqueue ring layout, the
//! same 4 KiB-aligned physically contiguous region contract, the same
//! fail-closed probe/activate split, and the same host-test seam pattern. But:
//!
//! - The AArch64 DTB walk (`kernel-aarch64/src/main.rs`, the `virtio,mmio`
//!   loop) probes the `device_id == 1` arm; `kernel-aarch64/src/net_bind.rs`
//!   builds, moves, and activates the device at its final address and wires
//!   it into [`super::datapath`]. RISC-V binds the same driver through
//!   scanned discovery (increment 1e — `kernel-riscv64/src/net_bind.rs`);
//!   x86 has no virtio-net probe (it keeps its own E1000 driver).
//! - The QEMU NIC journeys (`tests/verify_aarch64_virtio_net.py`,
//!   `tests/verify_riscv_virtio_net.py`) present a NIC to this driver and
//!   prove live inbound UDP delivery end-to-end on BOTH arches (a
//!   host-originated datagram reached guest socket 4242 and netd drained it).
//! - The UDP datapath ([`super::datapath`], commit `41f10243`) is bound on
//!   AArch64 and RISC-V (increments 1d/1e). Networking via this path is
//!   limited, on both arch ports, to the proven inbound UDP receive path
//!   plus the live-but-unused send arms. x86 binds the same datapath
//!   (increment 1f) over its own E1000 adapter and does not use this driver.
//!
//! The honest status: source-complete, host-tested against an in-memory fake
//! device, bound and QEMU-exercised on AArch64 and RISC-V; unexercised on
//! hardware and unbound on x86, which keeps its E1000 driver.
//!
//! # What this driver is
//!
//! A polled, modern (v2) virtio-net driver over virtio-mmio:
//!
//! - Device ID 1; two split virtqueues — `receiveq` (0) and `transmitq` (1).
//! - Minimal feature negotiation: only `VIRTIO_F_VERSION_1` (bit 32) is
//!   acknowledged. No `MERGEABLE_RXBUF`, no checksum/TSO/UFO offload, no
//!   control queue, no multiqueue. The single-descriptor, no-offload wire
//!   format follows from that (see below).
//! - The MAC address is read from configuration space (offset 0, 6 bytes) at
//!   probe and exposed through the trait's `mac`.
//! - **Polled, no IRQ.** The arches have no virtio interrupt wiring and the
//!   datapath is polled by design, so `has_packets` compares the receive
//!   queue's `used.idx` against the last-seen index and `receive` drains the
//!   used ring. Nothing here depends on an interrupt ever arriving.
//! - **Transmit is asynchronous**, mirroring the x86 station driver's
//!   discipline (`kernel/src/net/e1000.rs`: post descriptor → kick → return;
//!   the ring-full gate is the outstanding count). Completions are reclaimed
//!   opportunistically on the next device operation, so a stalled device
//!   saturates the ring and the driver fails closed with `QueueFull` rather
//!   than hanging the caller.
//! - **Zero heap in the data path.** The rings, the receive-buffer pool and
//!   the transmit scratch are fixed-size owned state inside the struct; a
//!   kernel holds one instance in a static (the probe/activate contract below)
//!   and the data path never allocates.
//!
//! # The virtio-net header is on the wire, even for a minimal driver
//!
//! The virtio 1.x specification is unambiguous that the `virtio_net_hdr`
//! accompanies every packet on *both* queues regardless of negotiated
//! features: "For the transmit packet buffer, the driver MUST use the size of
//! the structure `virtio_net_hdr`", and the receive buffers must be "at least
//! 1526 bytes" — i.e. the 12-byte header plus a 1514-byte Ethernet frame. With
//! no offload features negotiated the header is twelve zeroed bytes
//! (`flags`, `gso_type`, `hdr_len`, `gso_size`, `csum_start`, `csum_offset`,
//! `num_buffers`); `flags == 0` tells the device the packet is already fully
//! checksummed, which is exactly what the core's UDP stack produces. This
//! driver therefore prepends a zeroed 12-byte header on transmit and strips
//! it on receive, so the [`NetworkDevice`] seam sees and returns raw Ethernet
//! frames — the contract [`super::datapath`] and the loopback backend already
//! speak. The header and packet go out as **one** descriptor ("The header and
//! packet are added as one output descriptor to the transmitq"), which is why
//! a single descriptor suffices for every frame this driver accepts.
//!
//! # Frame-size constraint
//!
//! A frame larger than [`MAX_PACKET_SIZE`] (1514 = 1500 MTU + 14 Ethernet
//! header) is refused with [`NetError::BufferTooSmall`]. This driver never
//! chains descriptors and never negotiates jumbo/GSO, so there is no path for
//! a larger frame; the core's MTU policy lives in
//! [`super::device::NetworkDeviceManager`] (which gates at `mtu + 14`), and
//! this driver's own gate is the single-descriptor constraint. Empty frames
//! are refused too, matching the x86 E1000 driver's gate.
//!
//! # Error mapping (no new `NetError` variants)
//!
//! Every refusal maps onto an existing [`NetError`] variant; nothing here
//! invents new error semantics:
//!
//! | situation | variant | why |
//! |-----------|---------|-----|
//! | device never activated (or failed closed) | `NotReady` | the socket table already uses `NotReady` for "not usable yet" refusals |
//! | empty or oversized frame | `BufferTooSmall` | same gate as the x86 E1000 `transmit` |
//! | transmit ring saturated (device stalled) | `QueueFull` | the ring is fixed-capacity, exactly like the loopback ring |
//! | receive queue empty | `NoPacketAvailable` | the loopback device's empty-ring refusal |
//! | caller's receive buffer too small | `BufferTooSmall` | the loopback device refuses without consuming the frame |
//! | device completion names a descriptor outside the ring, or carries fewer than header bytes | `InvalidPacket` | a malformed completion is not a deliverable packet |
//! | device completion longer than the largest posted buffer | `BufferTooSmall` | the frame does not fit the driver's fixed buffers |
//!
//! A transmit that is merely *slow* is not an error: transmit returns as soon
//! as the frame is handed to the device, and a device that never completes
//! saturates the ring into `QueueFull` instead of blocking. There is therefore
//! no unbounded poll loop and no `Timeout`-style variant to map.
//!
//! # probe / activate — why two steps
//!
//! Identical reasoning to [`crate::storage::virtio_blk::VirtioMmioBlockDevice`]:
//! [`probe`] reads the transport identity, runs the status handshake and
//! feature negotiation, and reads the MAC — but programs **no** queue, because
//! the struct is typically built in the caller's frame and then moved into its
//! permanent static. [`activate`] re-runs the queue setup from the address the
//! struct finally occupies, posts the receive buffers and sets `DRIVER_OK`. A
//! device whose caller never calls `activate` stays fail-closed: every
//! datapath call answers `NotReady` and `has_packets` is false.
//!
//! NOTE for the 1d binder: the struct owns two 16-slot packet pools (each slot
//! a 1526-byte header-plus-frame buffer) plus two 4 KiB-aligned queue regions,
//! so it is well over 50 KiB. It is meant to live in a static (or another
//! permanently mapped owner), not on a small boot stack; `probe` does build the
//! struct in the caller's frame before the move, so the binder must run the
//! probe from a context with that much stack headroom — or heap-allocate it the
//! way the host tests do, since `activate` must see the struct's final address.

use super::device::{NetError, NetworkDevice, MAX_PACKET_SIZE};
use core::sync::atomic::{compiler_fence, Ordering};

// ---------------------------------------------------------------------------
// virtio-mmio register offsets — the same transport register layout the block
// driver uses (version 2 adds the 64-bit queue address and queue-ready
// registers; this driver is modern-only, so the legacy PFN/align registers are
// deliberately absent).
// ---------------------------------------------------------------------------
const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const DEVICE_ID: usize = 0x008;
const DEVICE_FEATURES: usize = 0x010;
const DEVICE_FEATURES_SEL: usize = 0x014;
const DRIVER_FEATURES: usize = 0x020;
const DRIVER_FEATURES_SEL: usize = 0x024;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM_MAX: usize = 0x034;
const QUEUE_NUM: usize = 0x038;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const STATUS: usize = 0x070;
const QUEUE_DESC_LOW: usize = 0x080;
const QUEUE_DESC_HIGH: usize = 0x084;
const QUEUE_AVAIL_LOW: usize = 0x090;
const QUEUE_AVAIL_HIGH: usize = 0x094;
const QUEUE_USED_LOW: usize = 0x0a0;
const QUEUE_USED_HIGH: usize = 0x0a4;
const CONFIG_BASE: usize = 0x100;

const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt", little-endian
/// virtio device ID 1 is the network device.
pub const VIRTIO_DEV_NET: u32 = 1;
const VERSION_MODERN: u32 = 2;

/// Virtio 1.0 feature bit 32; a modern device reports it in the upper feature
/// word, and a driver that does not acknowledge it may not use the modern
/// queue registers.
const F_VERSION_1: u64 = 1 << 32;

const S_ACKNOWLEDGE: u32 = 1;
const S_DRIVER: u32 = 2;
const S_DRIVER_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;
const S_FAILED: u32 = 128;

/// Both virtqueues are 16 entries deep, mirroring the block driver's
/// `QUEUE_LEN`. The descriptor table, available ring and used ring of one
/// queue therefore have the same geometry as a block queue.
pub const QUEUE_LEN: u32 = 16;

// The driver never chains descriptors — one descriptor carries header + frame
// (the documented single-descriptor constraint) — so the chaining flag is read
// only by the test fake's chain walker. Gated to test builds so the non-test
// driver stays warning-free on every arch.
#[cfg(test)]
const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2; // device-writable (receive buffers)

/// The `virtio_net_hdr` size for a driver that negotiates no features: twelve
/// bytes (`flags`, `gso_type`, `hdr_len`, `gso_size`, `csum_start`,
/// `csum_offset`, `num_buffers`). The spec sizes the receive buffers at 1526
/// bytes for exactly this case — header plus a 1514-byte frame.
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Largest frame the driver puts on a queue: header plus the core's maximum
/// Ethernet frame.
const PACKET_BUF_LEN: usize = VIRTIO_NET_HDR_LEN + MAX_PACKET_SIZE; // 1526

/// Per-slot allocation stride. 1526 rounded up to a 16-byte multiple so every
/// pool slot is 16-byte aligned, mirroring the block driver's `align(16)` DMA
/// scratch discipline. The extra 10 bytes per slot are unused.
const PACKET_SLOT_STRIDE: usize = 1536;

/// Number of packet slots per pool — one per ring entry, so the receive ring
/// can be filled with buffers and the transmit ring can hold that many
/// in-flight frames.
const RING_SLOTS: usize = QUEUE_LEN as usize;

/// One split virtqueue's memory: descriptor table, available ring and used
/// ring in a single 4096-byte-aligned region, laid out exactly the way the
/// block driver's [`crate::storage::virtio_blk::QueueRegion`] is — descriptor
/// table at 0 (16 × 16 = 256 bytes), available ring at 256 (`flags` + `idx` +
/// 16 × u16 = 36 bytes, ends at 292), used ring at 512 (`flags` + `idx` +
/// 16 × 8 = 132 bytes, ends at 644). Keeping the two drivers' region geometry
/// identical is deliberate: the allocation contract a kernel satisfies for the
/// block device is the one it satisfies here.
#[repr(C, align(4096))]
pub struct NetQueueRegion {
    pub bytes: [u8; 1024],
}

impl NetQueueRegion {
    pub const fn new() -> Self {
        Self { bytes: [0u8; 1024] }
    }

    /// Offset of the descriptor table inside the region.
    pub const fn desc_offset() -> usize {
        0
    }

    /// Offset of the available ring: 16 descriptors × 16 bytes.
    pub const fn avail_offset() -> usize {
        256
    }

    /// Offset of the used ring. The available ring ends at 292; 512 is the
    /// natural alignment the block driver uses between the two rings.
    pub const fn used_offset() -> usize {
        512
    }

    /// Total bytes of queue structure actually used.
    pub const fn used_bytes() -> usize {
        Self::used_offset() + 4 + 8 * QUEUE_LEN as usize
    }
}

/// A fixed pool of packet slots, each `PACKET_BUF_LEN` usable bytes inside a
/// `PACKET_SLOT_STRIDE` allocation. Owned by the device so the DMA buffers
/// outlive every request and the data path never allocates.
#[repr(C, align(16))]
pub struct PacketPool {
    bytes: [u8; RING_SLOTS * PACKET_SLOT_STRIDE],
}

impl PacketPool {
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; RING_SLOTS * PACKET_SLOT_STRIDE],
        }
    }

    /// Physical (identity-mapped on the arches, host pointer on the test
    /// harness) address of slot `i`'s buffer — the address a descriptor names.
    fn slot_addr(&self, i: usize) -> u64 {
        // SAFETY: `i < RING_SLOTS`, so the offset is inside `bytes`.
        unsafe { self.bytes.as_ptr().add(i * PACKET_SLOT_STRIDE) as u64 }
    }

    fn slot_slice(&self, i: usize) -> &[u8] {
        let off = i * PACKET_SLOT_STRIDE;
        &self.bytes[off..off + PACKET_BUF_LEN]
    }

    fn slot_slice_mut(&mut self, i: usize) -> &mut [u8] {
        let off = i * PACKET_SLOT_STRIDE;
        &mut self.bytes[off..off + PACKET_BUF_LEN]
    }
}

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

fn write_desc(region: &mut NetQueueRegion, index: u16, addr: u64, len: u32, flags: u16, next: u16) {
    let off = NetQueueRegion::desc_offset() + index as usize * core::mem::size_of::<Desc>();
    // SAFETY: `off` is in-bounds for the 1024-byte region for index < QUEUE_LEN,
    // and the region's 4096 alignment satisfies `Desc`'s 8-byte alignment.
    let d = unsafe { &mut *(region.bytes.as_mut_ptr().add(off) as *mut Desc) };
    d.addr = addr;
    d.len = len;
    d.flags = flags;
    d.next = next;
}

/// Publishes `head` as the next available-ring entry and advances the free
/// running index. Mirrors the block driver's `set_avail`, except the head
/// descriptor is a parameter here (the block driver always chains from
/// descriptor 0). The ring slot is written before the index advances, and the
/// caller orders a fence before the queue notify, so a device that observes the
/// new index also observes the entry and the descriptor it names.
fn publish_avail(region: &mut NetQueueRegion, head: u16, avail_idx: u16) {
    let off = NetQueueRegion::avail_offset();
    region.bytes[off] = 0; // avail.flags: no interrupt suppression
    region.bytes[off + 1] = 0;
    let slot = off + 4 + (avail_idx as usize % QUEUE_LEN as usize) * 2;
    region.bytes[slot..slot + 2].copy_from_slice(&head.to_le_bytes());
    region.bytes[off + 2..off + 4].copy_from_slice(&(avail_idx.wrapping_add(1)).to_le_bytes());
}

/// Reads `used.idx` out of the region after the device has published a
/// completion. Volatile, because a poll loop re-reads it against
/// device-written memory; a plain load could be hoisted out of the loop.
fn used_idx(region: &NetQueueRegion) -> u16 {
    let off = NetQueueRegion::used_offset() + 2;
    u16::from_le(unsafe { core::ptr::read_volatile(region.bytes.as_ptr().add(off) as *const u16) })
}

/// Reads the `id` (head descriptor index) of the used entry at `slot`. The
/// `id` field is 32 bits wide; reading only its low half would misreport.
fn used_entry_id(region: &NetQueueRegion, slot: u16) -> u32 {
    let off = NetQueueRegion::used_offset() + 4 + (slot as usize % QUEUE_LEN as usize) * 8;
    u32::from_le(unsafe { core::ptr::read_volatile(region.bytes.as_ptr().add(off) as *const u32) })
}

/// Reads the `len` (bytes the device wrote into the buffer) of the used entry
/// at `slot`. For a receive completion this is the header plus the packet.
fn used_entry_len(region: &NetQueueRegion, slot: u16) -> u32 {
    let off = NetQueueRegion::used_offset() + 4 + (slot as usize % QUEUE_LEN as usize) * 8 + 4;
    u32::from_le(unsafe { core::ptr::read_volatile(region.bytes.as_ptr().add(off) as *const u32) })
}

/// Pure probe discriminator: the checks every transport must pass before this
/// driver will touch its queues. Free of MMIO so the host suite can exercise
/// the fail-closed edges directly. Modern-only: a legacy (version 1) device is
/// refused, matching the arch transport's `VirtioMmioDevice::probe`, which
/// rejects legacy slots.
pub fn probe_registers_ok(magic: u32, version: u32, device_id: u32) -> bool {
    magic == VIRTIO_MMIO_MAGIC && version == VERSION_MODERN && device_id == VIRTIO_DEV_NET
}

#[inline(always)]
fn mmio_read32(base: usize, offset: usize) -> u32 {
    compiler_fence(Ordering::SeqCst);
    let v = unsafe { core::ptr::read_volatile((base + offset) as *const u32) };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline(always)]
fn mmio_write32(base: usize, offset: usize, val: u32) {
    compiler_fence(Ordering::SeqCst);
    unsafe { core::ptr::write_volatile((base + offset) as *mut u32, val) };
    compiler_fence(Ordering::SeqCst);
}

/// The MMIO access seam this driver reads and writes the transport through.
///
/// WHY a seam: the block driver talks to its transport through raw
/// `read_volatile`/`write_volatile` on a base address, which is untestable on a
/// host. A network driver's whole contract lives in the ring protocol a device
/// runs against those registers, so the proof needs a fake device that
/// implements that protocol in memory. This trait is the one place the driver
/// touches "the device"; the real implementation is volatile MMIO, the test
/// implementation is an in-memory virtqueue.
pub trait VirtioMmioAccess {
    /// Read one 32-bit transport register (or configuration word, for offsets
    /// at or beyond [`CONFIG_BASE`]).
    fn read32(&self, offset: usize) -> u32;
    /// Write one 32-bit transport register.
    fn write32(&mut self, offset: usize, val: u32);
}

/// The real transport: volatile MMIO at an identity-mapped base, with the same
/// compiler fences the block driver wraps its accesses in.
///
/// ORDERING NOTE for the 1d binder: the fences here are *compiler* fences, the
/// same discipline [`crate::storage::virtio_blk`] uses, and they are sufficient
/// for QEMU's virtio-mmio device. An implementation that must order the queue
/// ring writes against the `QUEUE_NOTIFY` write on a memory model stricter than
/// QEMU's (or on bare metal) supplies that stronger barrier in this accessor —
/// the way `kernel-aarch64/src/virtio.rs` issues a `dsb sy` before its notify —
/// not in the driver logic, which stays transport-neutral.
pub struct MmioAccess {
    base: usize,
}

impl MmioAccess {
    /// SAFETY: `base` must be the physical (identity-mapped) base of a
    /// virtio-mmio transport, mapped and 4096 bytes wide.
    pub const unsafe fn new(base: usize) -> Self {
        Self { base }
    }
}

impl VirtioMmioAccess for MmioAccess {
    fn read32(&self, offset: usize) -> u32 {
        mmio_read32(self.base, offset)
    }
    fn write32(&mut self, offset: usize, val: u32) {
        mmio_write32(self.base, offset, val)
    }
}

/// Writes `bits` to the status register and requires the device to echo them
/// back. Mirrors the arch transport's `begin_init` handshake; a device that
/// does not acknowledge the driver cannot be brought up.
fn set_status_checked(acc: &mut impl VirtioMmioAccess, bits: u32) -> bool {
    acc.write32(STATUS, bits);
    acc.read32(STATUS) == bits
}

/// A virtio-net device over a virtio-mmio transport, self-contained: it owns
/// its two queue regions, its receive-buffer pool and its transmit scratch, so
/// a kernel can hold it in one static and hand the datapath a `&mut`.
pub struct VirtioNetDevice<A: VirtioMmioAccess> {
    acc: A,
    mac: super::ethernet::MacAddress,
    rx_queue: NetQueueRegion,
    tx_queue: NetQueueRegion,
    rx_pool: PacketPool,
    tx_pool: PacketPool,
    /// Free-running count of receive buffers posted to the available ring.
    rx_avail_next: u16,
    /// Free-running count of transmit chains published to the available ring.
    tx_avail_next: u16,
    last_seen_rx_used: u16,
    last_seen_tx_used: u16,
    /// True once `activate` has run to completion. Every datapath call fails
    /// closed while this is false.
    probed: bool,
}

// The device owns nothing aliased: its MMIO region is addressable from any hart
// and the datapath serializes access through its own lock. Concrete to the real
// transport, which is just a base address.
unsafe impl Send for VirtioNetDevice<MmioAccess> {}
unsafe impl Sync for VirtioNetDevice<MmioAccess> {}

impl<A: VirtioMmioAccess> VirtioNetDevice<A> {
    /// Probes one virtio-mmio transport and, if it is a modern network device,
    /// runs the status handshake, negotiates `VIRTIO_F_VERSION_1` and nothing
    /// else, and reads the MAC. No queue is programmed and `DRIVER_OK` is not
    /// set here — see the probe/activate note in the module docs.
    ///
    /// Returns `None` (the caller scans the next transport) if the magic,
    /// version or device ID do not match, if the device never acknowledges the
    /// driver, or if it does not offer `VIRTIO_F_VERSION_1`.
    pub fn probe(mut acc: A) -> Option<Self> {
        let magic = acc.read32(MAGIC);
        let version = acc.read32(VERSION);
        let device_id = acc.read32(DEVICE_ID);
        if !probe_registers_ok(magic, version, device_id) {
            return None;
        }

        // Reset any state a previous driver left, then acknowledge the driver.
        acc.write32(STATUS, 0);
        if !set_status_checked(&mut acc, S_ACKNOWLEDGE) {
            return None;
        }
        if !set_status_checked(&mut acc, S_ACKNOWLEDGE | S_DRIVER) {
            return None;
        }

        // Minimal negotiation: read what the device offers, acknowledge only
        // VIRTIO_F_VERSION_1 (bit 32, the upper word's bit 0). A device that
        // does not offer it cannot speak the modern queue protocol.
        acc.write32(DEVICE_FEATURES_SEL, 1);
        let offered_hi = acc.read32(DEVICE_FEATURES);
        if offered_hi & ((F_VERSION_1 >> 32) as u32) == 0 {
            return None;
        }
        acc.write32(DEVICE_FEATURES_SEL, 0);
        let _offered_lo = acc.read32(DEVICE_FEATURES);
        acc.write32(DRIVER_FEATURES_SEL, 1);
        acc.write32(DRIVER_FEATURES, (F_VERSION_1 >> 32) as u32);
        acc.write32(DRIVER_FEATURES_SEL, 0);
        acc.write32(DRIVER_FEATURES, 0);

        // The MAC is the first six bytes of the configuration space. Read as
        // two 32-bit words; the second word's upper two bytes are the config
        // `status` field and are masked off.
        let lo = acc.read32(CONFIG_BASE);
        let hi = acc.read32(CONFIG_BASE + 4);
        let mac = super::ethernet::MacAddress([
            lo as u8,
            (lo >> 8) as u8,
            (lo >> 16) as u8,
            (lo >> 24) as u8,
            hi as u8,
            (hi >> 8) as u8,
        ]);

        Some(Self {
            acc,
            mac,
            rx_queue: NetQueueRegion::new(),
            tx_queue: NetQueueRegion::new(),
            rx_pool: PacketPool::new(),
            tx_pool: PacketPool::new(),
            rx_avail_next: 0,
            tx_avail_next: 0,
            last_seen_rx_used: 0,
            last_seen_tx_used: 0,
            probed: false,
        })
    }

    /// Brings both virtqueues up and starts the device, from the addresses the
    /// struct occupies NOW. Must be called after the device has been placed at
    /// its final location and before the first datapath operation; a device
    /// whose caller never calls it stays fail-closed. Returns false if the
    /// transport refused (a queue smaller than the ring, rejected features, or
    /// a `DRIVER_OK` the device will not honour), in which case the caller must
    /// not use the device. Idempotent: a second call on an already-active
    /// device is a no-op success (re-running it would double-post receive
    /// buffers).
    pub fn activate(&mut self) -> bool {
        if self.probed {
            return true;
        }
        let mmio_failed = |dev: &mut Self| {
            dev.acc.write32(STATUS, S_FAILED);
        };

        // Spec order: FEATURES_OK first and read back accepted before any queue
        // is touched — a device that rejected the features must not run.
        self.acc
            .write32(STATUS, S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK);
        if (self.acc.read32(STATUS) & S_FEATURES_OK) == 0 {
            mmio_failed(self);
            return false;
        }

        if !self.setup_queue(0) {
            mmio_failed(self);
            return false;
        }
        if !self.setup_queue(1) {
            mmio_failed(self);
            return false;
        }

        // Fill the receive ring with empty buffers so the device has somewhere
        // to put an arriving frame before the first packet can show up.
        self.post_receive_buffers();

        self.acc.write32(
            STATUS,
            S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK,
        );
        if (self.acc.read32(STATUS) & S_DRIVER_OK) == 0 {
            mmio_failed(self);
            return false;
        }

        self.probed = true;
        true
    }

    fn setup_queue(&mut self, sel: u32) -> bool {
        self.acc.write32(QUEUE_SEL, sel);
        let max = self.acc.read32(QUEUE_NUM_MAX);
        if max == 0 || max < QUEUE_LEN {
            return false;
        }
        self.acc.write32(QUEUE_NUM, QUEUE_LEN);

        // The region's final address: activate() runs only after the caller has
        // placed the struct at its permanent address (see the probe/activate
        // contract), so the device DMAs into live memory. The borrow of the
        // queue region ends when it collapses to a raw address, so the register
        // writes below (which borrow `self.acc`) never overlap it.
        let region_addr = match sel {
            0 => &self.rx_queue as *const NetQueueRegion as u64,
            _ => &self.tx_queue as *const NetQueueRegion as u64,
        };
        self.acc.write32(QUEUE_DESC_LOW, region_addr as u32);
        self.acc.write32(QUEUE_DESC_HIGH, (region_addr >> 32) as u32);
        let avail = region_addr + NetQueueRegion::avail_offset() as u64;
        self.acc.write32(QUEUE_AVAIL_LOW, avail as u32);
        self.acc.write32(QUEUE_AVAIL_HIGH, (avail >> 32) as u32);
        let used = region_addr + NetQueueRegion::used_offset() as u64;
        self.acc.write32(QUEUE_USED_LOW, used as u32);
        self.acc.write32(QUEUE_USED_HIGH, (used >> 32) as u32);
        self.acc.write32(QUEUE_READY, 1);
        true
    }

    fn post_receive_buffers(&mut self) {
        for i in 0..RING_SLOTS {
            let addr = self.rx_pool.slot_addr(i);
            // A receive buffer is device-writable: F_WRITE.
            write_desc(&mut self.rx_queue, i as u16, addr, PACKET_BUF_LEN as u32, DESC_F_WRITE, 0);
            publish_avail(&mut self.rx_queue, i as u16, self.rx_avail_next);
            self.rx_avail_next = self.rx_avail_next.wrapping_add(1);
        }
    }

    /// Advances the transmit bookkeeping over every completion the device has
    /// published. Reclaiming only re-owns the descriptor slot and the scratch
    /// slot; unlike the block driver's synchronous request there is no per-
    /// completion status to attribute, so the used entry's `id` is not checked
    /// here — a frame the device has already DMA'd leaves no ambiguity for the
    /// driver to resolve.
    fn reclaim_tx(&mut self) {
        let used = used_idx(&self.tx_queue);
        while self.last_seen_tx_used != used {
            self.last_seen_tx_used = self.last_seen_tx_used.wrapping_add(1);
        }
    }
}

impl<A: VirtioMmioAccess> NetworkDevice for VirtioNetDevice<A> {
    fn mac(&self) -> super::ethernet::MacAddress {
        self.mac
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if !self.probed {
            return Err(NetError::NotReady);
        }
        // Same gate as the x86 E1000 driver: an empty or oversized frame never
        // reaches the device.
        if frame.is_empty() || frame.len() > MAX_PACKET_SIZE {
            return Err(NetError::BufferTooSmall);
        }
        // Reclaim first so a completion from an earlier frame frees its slot
        // before the ring-full bound is computed.
        self.reclaim_tx();
        if self.tx_avail_next.wrapping_sub(self.last_seen_tx_used) >= QUEUE_LEN as u16 {
            return Err(NetError::QueueFull);
        }

        let slot = (self.tx_avail_next % QUEUE_LEN as u16) as usize;
        // Build header + frame in the scratch slot. The header is twelve zeroed
        // bytes: flags 0 means "fully checksummed packet", which is what the
        // core's UDP stack hands over.
        let dst = self.tx_pool.slot_slice_mut(slot);
        for b in dst.iter_mut().take(VIRTIO_NET_HDR_LEN) {
            *b = 0;
        }
        dst[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + frame.len()].copy_from_slice(frame);

        let addr = self.tx_pool.slot_addr(slot);
        // One descriptor covers header and packet ("the header and packet are
        // added as one output descriptor"); device-readable, so no F_WRITE.
        write_desc(
            &mut self.tx_queue,
            slot as u16,
            addr,
            (VIRTIO_NET_HDR_LEN + frame.len()) as u32,
            0,
            0,
        );
        publish_avail(&mut self.tx_queue, slot as u16, self.tx_avail_next);
        self.tx_avail_next = self.tx_avail_next.wrapping_add(1);
        compiler_fence(Ordering::SeqCst);
        self.acc.write32(QUEUE_NOTIFY, 1);
        Ok(())
    }

    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
        if !self.probed {
            return Err(NetError::NotReady);
        }
        // Hygiene: a receive also frees any transmit slots the device has
        // completed since the last transmit.
        self.reclaim_tx();

        let used = used_idx(&self.rx_queue);
        if used == self.last_seen_rx_used {
            return Err(NetError::NoPacketAvailable);
        }
        let slot = self.last_seen_rx_used % QUEUE_LEN as u16;
        let id = used_entry_id(&self.rx_queue, slot);
        let len = used_entry_len(&self.rx_queue, slot);

        // A completion naming a descriptor outside the ring, or carrying fewer
        // than header bytes, is a malformed completion: consume it (so a
        // misbehaving device cannot livelock `has_packets`) but do not repost a
        // buffer for it, and refuse.
        if id >= QUEUE_LEN || len < VIRTIO_NET_HDR_LEN as u32 {
            self.last_seen_rx_used = self.last_seen_rx_used.wrapping_add(1);
            return Err(NetError::InvalidPacket);
        }
        let packet_len = (len - VIRTIO_NET_HDR_LEN as u32) as usize;
        if packet_len > MAX_PACKET_SIZE {
            // The device claims to have written more than the largest buffer it
            // was given; consume and refuse.
            self.last_seen_rx_used = self.last_seen_rx_used.wrapping_add(1);
            return Err(NetError::BufferTooSmall);
        }
        if out.len() < packet_len {
            // Refuse WITHOUT consuming: the packet survives for a later, larger
            // read, exactly as the loopback device does.
            return Err(NetError::BufferTooSmall);
        }

        // Strip the header and hand the raw Ethernet frame to the caller.
        let src = self.rx_pool.slot_slice(id as usize);
        out[..packet_len].copy_from_slice(
            &src[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + packet_len],
        );

        // Repost this descriptor slot as an empty receive buffer so the device
        // has somewhere for the next frame.
        let addr = self.rx_pool.slot_addr(id as usize);
        write_desc(
            &mut self.rx_queue,
            id as u16,
            addr,
            PACKET_BUF_LEN as u32,
            DESC_F_WRITE,
            0,
        );
        publish_avail(&mut self.rx_queue, id as u16, self.rx_avail_next);
        self.rx_avail_next = self.rx_avail_next.wrapping_add(1);
        self.last_seen_rx_used = self.last_seen_rx_used.wrapping_add(1);
        Ok(packet_len)
    }

    fn has_packets(&self) -> bool {
        // Polled model: the receive queue's used index against the last one
        // this driver consumed. No interrupt is involved.
        self.probed && used_idx(&self.rx_queue) != self.last_seen_rx_used
    }
}

// ===========================================================================
// Host test harness: an in-memory virtio-mmio device.
// ===========================================================================
#[cfg(test)]
mod fake {
    use super::*;
    use core::cell::RefCell;
    use std::rc::Rc;

    /// Cap on captured transmit frames (the reclaim test sends 20).
    pub const FAKE_MAX_TX: usize = 24;

    /// The device's full state: register file, configuration space, behavior
    /// knobs, the ring geometry it learned from the driver's setup, and the
    /// frames it has captured or dropped. Shared between the driver-side
    /// accessor and the test-side handle through an `Rc<RefCell<..>>`.
    pub struct FakeState {
        // --- transport registers ---
        magic: u32,
        version: u32,
        device_id: u32,
        status: u32,
        device_features_sel: u32,
        device_features_hi: u32,
        device_features_lo: u32,
        driver_features_sel: u32,
        driver_features: [u32; 2],
        queue_sel: u32,
        queue_num_max: [u32; 2],
        queue_num: [u32; 2],
        queue_ready: [bool; 2],
        queue_desc: [u64; 2],
        queue_avail: [u64; 2],
        queue_used: [u64; 2],
        // --- configuration space ---
        config: [u8; 16],
        // --- behavior knobs (refusal paths) ---
        pub never_ack: bool,
        pub no_version1: bool,
        pub refuse_features_ok: bool,
        pub refuse_driver_ok: bool,
        pub stall_tx: bool,
        // --- recorded activity ---
        status_writes: [u32; 16],
        status_write_count: usize,
        notifies: [u32; 2],
        // --- device-side ring state ---
        rx_avail_consumed: u16,
        rx_used_push: u16,
        tx_avail_consumed: u16,
        tx_used_push: u16,
        // --- captured transmit frames (header + packet, as DMA'd) ---
        tx_captured: [[u8; PACKET_BUF_LEN]; FAKE_MAX_TX],
        tx_captured_len: [usize; FAKE_MAX_TX],
        tx_captured_flags: [u16; FAKE_MAX_TX],
        tx_captured_next: [u16; FAKE_MAX_TX],
        tx_captured_count: usize,
        // --- receive accounting ---
        pub rx_delivered: usize,
        pub rx_dropped: usize,
    }

    impl FakeState {
        fn new(mac: [u8; 6]) -> Self {
            let mut config = [0u8; 16];
            config[0..6].copy_from_slice(&mac);
            config[8..10].copy_from_slice(&2u16.to_le_bytes()); // max_virtqueue_pairs
            config[10..12].copy_from_slice(&1500u16.to_le_bytes()); // mtu
            Self {
                magic: VIRTIO_MMIO_MAGIC,
                version: VERSION_MODERN,
                device_id: VIRTIO_DEV_NET,
                status: 0,
                device_features_sel: 0,
                device_features_hi: (F_VERSION_1 >> 32) as u32,
                device_features_lo: 0,
                driver_features_sel: 0,
                driver_features: [0; 2],
                queue_sel: 0,
                queue_num_max: [256; 2],
                queue_num: [0; 2],
                queue_ready: [false; 2],
                queue_desc: [0; 2],
                queue_avail: [0; 2],
                queue_used: [0; 2],
                config,
                never_ack: false,
                no_version1: false,
                refuse_features_ok: false,
                refuse_driver_ok: false,
                stall_tx: false,
                status_writes: [0; 16],
                status_write_count: 0,
                notifies: [0; 2],
                rx_avail_consumed: 0,
                rx_used_push: 0,
                tx_avail_consumed: 0,
                tx_used_push: 0,
                tx_captured: [[0u8; PACKET_BUF_LEN]; FAKE_MAX_TX],
                tx_captured_len: [0; FAKE_MAX_TX],
                tx_captured_flags: [0; FAKE_MAX_TX],
                tx_captured_next: [0; FAKE_MAX_TX],
                tx_captured_count: 0,
                rx_delivered: 0,
                rx_dropped: 0,
            }
        }

        fn sel(&self) -> usize {
            self.queue_sel as usize & 1
        }

        fn reg_read(&self, offset: usize) -> u32 {
            match offset {
                MAGIC => self.magic,
                VERSION => self.version,
                DEVICE_ID => self.device_id,
                DEVICE_FEATURES => {
                    if self.device_features_sel == 1 {
                        if self.no_version1 {
                            0
                        } else {
                            self.device_features_hi
                        }
                    } else {
                        self.device_features_lo
                    }
                }
                QUEUE_NUM_MAX => self.queue_num_max[self.sel()],
                STATUS => {
                    if self.never_ack {
                        return 0;
                    }
                    let mut s = self.status;
                    if self.refuse_features_ok {
                        s &= !S_FEATURES_OK;
                    }
                    if self.refuse_driver_ok {
                        s &= !S_DRIVER_OK;
                    }
                    s
                }
                o if o >= CONFIG_BASE => {
                    let k = o - CONFIG_BASE;
                    let mut b = [0u8; 4];
                    for (i, slot) in b.iter_mut().enumerate() {
                        if k + i < self.config.len() {
                            *slot = self.config[k + i];
                        }
                    }
                    u32::from_le_bytes(b)
                }
                _ => 0,
            }
        }

        fn reg_write(&mut self, offset: usize, val: u32) {
            match offset {
                STATUS => {
                    self.status = val;
                    if self.status_write_count < self.status_writes.len() {
                        self.status_writes[self.status_write_count] = val;
                        self.status_write_count += 1;
                    }
                }
                DEVICE_FEATURES_SEL => self.device_features_sel = val,
                DRIVER_FEATURES_SEL => self.driver_features_sel = val,
                DRIVER_FEATURES => {
                    let sel = self.driver_features_sel as usize & 1;
                    self.driver_features[sel] = val;
                }
                QUEUE_SEL => self.queue_sel = val,
                QUEUE_NUM => self.queue_num[self.sel()] = val,
                QUEUE_DESC_LOW => {
                    let s = self.sel();
                    self.queue_desc[s] = (self.queue_desc[s] & !0xffff_ffff) | val as u64;
                }
                QUEUE_DESC_HIGH => {
                    let s = self.sel();
                    self.queue_desc[s] = (self.queue_desc[s] & 0xffff_ffff) | ((val as u64) << 32);
                }
                QUEUE_AVAIL_LOW => {
                    let s = self.sel();
                    self.queue_avail[s] = (self.queue_avail[s] & !0xffff_ffff) | val as u64;
                }
                QUEUE_AVAIL_HIGH => {
                    let s = self.sel();
                    self.queue_avail[s] = (self.queue_avail[s] & 0xffff_ffff) | ((val as u64) << 32);
                }
                QUEUE_USED_LOW => {
                    let s = self.sel();
                    self.queue_used[s] = (self.queue_used[s] & !0xffff_ffff) | val as u64;
                }
                QUEUE_USED_HIGH => {
                    let s = self.sel();
                    self.queue_used[s] = (self.queue_used[s] & 0xffff_ffff) | ((val as u64) << 32);
                }
                QUEUE_READY => {
                    if val == 1 {
                        let s = self.sel();
                        self.queue_ready[s] = true;
                    }
                }
                QUEUE_NOTIFY => {
                    let q = val as usize & 1;
                    self.notifies[q] += 1;
                    if q == 1 && !self.stall_tx {
                        self.process_tx();
                    }
                }
                // INTERRUPT_ACK and everything else: the fake never raises an
                // interrupt (the driver is polled), so these are no-ops.
                _ => {}
            }
        }

        /// The device's transmit processing: walk the available ring the driver
        /// published, capture each frame (walking descriptor chains), and — if
        /// not stalled — publish a completion. This is the device side of the
        /// split-ring protocol, implemented independently of the driver's own
        /// ring-writing code so a sequencing bug in either shows up.
        fn process_tx(&mut self) {
            if !self.queue_ready[1] || self.queue_desc[1] == 0 {
                return;
            }
            let avail_idx = unsafe { fake_read_avail_idx(self.queue_avail[1]) };
            while self.tx_avail_consumed != avail_idx {
                let head = unsafe { fake_read_avail_slot(self.queue_avail[1], self.tx_avail_consumed) };
                let (head_flags, head_next) = unsafe { fake_read_desc_flags(self.queue_desc[1], head) };

                // Walk the chain, reading each device-readable segment into a
                // capture buffer. The driver only ever emits a single
                // descriptor, but the walk is general so a chaining bug would
                // be visible.
                let mut captured = [0u8; PACKET_BUF_LEN];
                let mut captured_len = 0usize;
                let mut idx = head;
                let mut guard = 0u16;
                loop {
                    let (addr, len, flags, next) = unsafe { fake_read_desc(self.queue_desc[1], idx) };
                    let n = len as usize;
                    if captured_len + n <= captured.len() {
                        // SAFETY: `addr` names a live pool slot the driver owns;
                        // `n` is bounded by the descriptor length.
                        let segment = unsafe { core::slice::from_raw_parts(addr as *const u8, n) };
                        captured[captured_len..captured_len + n].copy_from_slice(segment);
                        captured_len += n;
                    }
                    if flags & DESC_F_NEXT == 0 {
                        break;
                    }
                    idx = next;
                    guard += 1;
                    if guard >= QUEUE_LEN as u16 {
                        break; // malformed chain: stop rather than loop forever
                    }
                }

                if self.tx_captured_count < FAKE_MAX_TX {
                    let c = self.tx_captured_count;
                    self.tx_captured[c][..captured_len].copy_from_slice(&captured[..captured_len]);
                    self.tx_captured_len[c] = captured_len;
                    self.tx_captured_flags[c] = head_flags;
                    self.tx_captured_next[c] = head_next;
                    self.tx_captured_count += 1;
                }

                let slot = self.tx_used_push % QUEUE_LEN as u16;
                unsafe {
                    fake_write_used_entry(self.queue_used[1], slot, head as u32, captured_len as u32);
                }
                self.tx_used_push = self.tx_used_push.wrapping_add(1);
                unsafe {
                    fake_write_used_idx(self.queue_used[1], self.tx_used_push);
                }
                self.tx_avail_consumed = self.tx_avail_consumed.wrapping_add(1);
            }
        }
    }

    // --- raw split-ring helpers (device side; operate on learned addresses) ---

    unsafe fn fake_read_desc(base: u64, index: u16) -> (u64, u32, u16, u16) {
        let p = (base as *const u8).add(index as usize * core::mem::size_of::<Desc>());
        let addr = (p as *const u64).read_volatile();
        let len = (p.add(8) as *const u32).read_volatile();
        let flags = (p.add(12) as *const u16).read_volatile();
        let next = (p.add(14) as *const u16).read_volatile();
        (addr, len, flags, next)
    }

    unsafe fn fake_read_desc_flags(base: u64, index: u16) -> (u16, u16) {
        let p = (base as *const u8).add(index as usize * core::mem::size_of::<Desc>());
        let flags = (p.add(12) as *const u16).read_volatile();
        let next = (p.add(14) as *const u16).read_volatile();
        (flags, next)
    }

    unsafe fn fake_read_avail_idx(avail: u64) -> u16 {
        (avail as *const u8).add(2).cast::<u16>().read_volatile()
    }

    unsafe fn fake_read_avail_slot(avail: u64, i: u16) -> u16 {
        let off = (avail as *const u8).add(4 + (i as usize % QUEUE_LEN as usize) * 2);
        off.cast::<u16>().read_volatile()
    }

    unsafe fn fake_write_used_entry(used: u64, slot: u16, id: u32, len: u32) {
        let entry = (used as *const u8).add(4 + (slot as usize % QUEUE_LEN as usize) * 8);
        (entry as *mut u32).write_volatile(id);
        (entry.add(4) as *mut u32).write_volatile(len);
    }

    unsafe fn fake_write_used_idx(used: u64, idx: u16) {
        ((used as *mut u8).add(2) as *mut u16).write_volatile(idx);
    }

    /// The driver-side accessor: every register read/write goes through the
    /// shared state.
    pub struct FakeVirtioMmio {
        state: Rc<RefCell<FakeState>>,
    }

    impl VirtioMmioAccess for FakeVirtioMmio {
        fn read32(&self, offset: usize) -> u32 {
            self.state.borrow().reg_read(offset)
        }
        fn write32(&mut self, offset: usize, val: u32) {
            self.state.borrow_mut().reg_write(offset, val);
        }
    }

    /// The test-side handle: injects receive frames, inspects captures, and
    /// flips the refusal knobs. Shares the state with the accessor.
    pub struct FakeHandle {
        state: Rc<RefCell<FakeState>>,
    }

    impl FakeHandle {
        /// Delivers `frame` to the driver's receive ring the way an arriving
        /// packet would: consume one posted buffer, write the twelve-byte
        /// header plus the frame into it, and publish a completion. Returns
        /// false (and counts a drop) if the ring is not ready or has no free
        /// buffer — a real device drops rather than overwriting.
        pub fn deliver(&mut self, frame: &[u8]) -> bool {
            let mut st = self.state.borrow_mut();
            if !st.queue_ready[0] || st.queue_desc[0] == 0 {
                st.rx_dropped += 1;
                return false;
            }
            let avail_idx = unsafe { fake_read_avail_idx(st.queue_avail[0]) };
            let free = avail_idx.wrapping_sub(st.rx_avail_consumed);
            if free == 0 {
                st.rx_dropped += 1;
                return false;
            }
            let head = unsafe { fake_read_avail_slot(st.queue_avail[0], st.rx_avail_consumed) };
            let (addr, len, _flags, _next) = unsafe { fake_read_desc(st.queue_desc[0], head) };
            let need = VIRTIO_NET_HDR_LEN + frame.len();
            if need > len as usize {
                st.rx_dropped += 1;
                return false;
            }
            // SAFETY: `addr` names a live receive-buffer slot the driver posted
            // with `len >= need` bytes; the header and frame fit inside it.
            unsafe {
                let dst = addr as *mut u8;
                for i in 0..VIRTIO_NET_HDR_LEN {
                    dst.add(i).write_volatile(0);
                }
                core::ptr::copy_nonoverlapping(frame.as_ptr(), dst.add(VIRTIO_NET_HDR_LEN), frame.len());
            }
            let slot = st.rx_used_push % QUEUE_LEN as u16;
            unsafe {
                fake_write_used_entry(st.queue_used[0], slot, head as u32, need as u32);
            }
            st.rx_used_push = st.rx_used_push.wrapping_add(1);
            unsafe {
                fake_write_used_idx(st.queue_used[0], st.rx_used_push);
            }
            st.rx_avail_consumed = st.rx_avail_consumed.wrapping_add(1);
            st.rx_delivered += 1;
            true
        }

        /// Simulates a misbehaving device publishing a receive completion with
        /// an arbitrary `id`/`len` (out-of-range descriptor, short or oversized
        /// payload) so the driver's malformed-completion refusals can be
        /// exercised. Consumes one posted buffer, as a real completion would.
        pub fn push_rx_used_raw(&mut self, id: u32, len: u32) {
            let mut st = self.state.borrow_mut();
            if st.queue_desc[0] == 0 {
                return;
            }
            let slot = st.rx_used_push % QUEUE_LEN as u16;
            unsafe {
                fake_write_used_entry(st.queue_used[0], slot, id, len);
            }
            st.rx_used_push = st.rx_used_push.wrapping_add(1);
            unsafe {
                fake_write_used_idx(st.queue_used[0], st.rx_used_push);
            }
            st.rx_avail_consumed = st.rx_avail_consumed.wrapping_add(1);
        }

        /// The captured transmit frame `i` exactly as the device DMA'd it: the
        /// twelve-byte header followed by the packet. Returned as an owned
        /// buffer so the borrow of the shared state does not outlive this call.
        pub fn tx_frame(&self, i: usize) -> Option<std::vec::Vec<u8>> {
            let st = self.state.borrow();
            if i >= st.tx_captured_count {
                None
            } else {
                Some(st.tx_captured[i][..st.tx_captured_len[i]].to_vec())
            }
        }

        pub fn tx_frame_count(&self) -> usize {
            self.state.borrow().tx_captured_count
        }

        pub fn tx_head_flags(&self, i: usize) -> Option<u16> {
            let st = self.state.borrow();
            if i >= st.tx_captured_count {
                None
            } else {
                Some(st.tx_captured_flags[i])
            }
        }

        pub fn tx_head_next(&self, i: usize) -> Option<u16> {
            let st = self.state.borrow();
            if i >= st.tx_captured_count {
                None
            } else {
                Some(st.tx_captured_next[i])
            }
        }

        pub fn notifies(&self, queue: usize) -> u32 {
            self.state.borrow().notifies[queue & 1]
        }

        pub fn status_writes(&self) -> std::vec::Vec<u32> {
            let st = self.state.borrow();
            st.status_writes[..st.status_write_count].to_vec()
        }

        pub fn driver_features(&self) -> [u32; 2] {
            self.state.borrow().driver_features
        }

        pub fn rx_delivered(&self) -> usize {
            self.state.borrow().rx_delivered
        }

        pub fn rx_dropped(&self) -> usize {
            self.state.borrow().rx_dropped
        }

        /// The driver's current receive available-ring index (how many buffers
        /// it has posted in total).
        pub fn rx_avail_idx(&self) -> u16 {
            let st = self.state.borrow();
            if st.queue_avail[0] == 0 {
                return 0;
            }
            unsafe { fake_read_avail_idx(st.queue_avail[0]) }
        }

        // --- knobs and identity overrides ---
        pub fn set_never_ack(&mut self, v: bool) {
            self.state.borrow_mut().never_ack = v;
        }
        pub fn set_no_version1(&mut self, v: bool) {
            self.state.borrow_mut().no_version1 = v;
        }
        pub fn set_refuse_features_ok(&mut self, v: bool) {
            self.state.borrow_mut().refuse_features_ok = v;
        }
        pub fn set_refuse_driver_ok(&mut self, v: bool) {
            self.state.borrow_mut().refuse_driver_ok = v;
        }
        pub fn set_stall_tx(&mut self, v: bool) {
            self.state.borrow_mut().stall_tx = v;
        }
        pub fn set_device_id(&mut self, v: u32) {
            self.state.borrow_mut().device_id = v;
        }
        pub fn set_version(&mut self, v: u32) {
            self.state.borrow_mut().version = v;
        }
        pub fn set_magic(&mut self, v: u32) {
            self.state.borrow_mut().magic = v;
        }
        pub fn set_queue_num_max(&mut self, rx: u32, tx: u32) {
            let mut st = self.state.borrow_mut();
            st.queue_num_max[0] = rx;
            st.queue_num_max[1] = tx;
        }
    }

    /// Builds a paired fake device and handle with the given MAC.
    pub fn paired(mac: [u8; 6]) -> (FakeVirtioMmio, FakeHandle) {
        let state = Rc::new(RefCell::new(FakeState::new(mac)));
        (
            FakeVirtioMmio {
                state: Rc::clone(&state),
            },
            FakeHandle { state },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{paired, FakeHandle};
    use super::*;

    const TEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    fn active_device() -> (
        std::boxed::Box<VirtioNetDevice<super::fake::FakeVirtioMmio>>,
        FakeHandle,
    ) {
        let (acc, handle) = paired(TEST_MAC);
        // The device must occupy its final address before `activate` programs
        // the queue registers (the probe/activate contract — see the module
        // docs), so it is heap-allocated here: the `Box` move on return does
        // not move the heap block, keeping the DMA addresses the fake learned
        // valid for the life of the test. A stack device returned by value
        // would move after activate and the fake would DMA into a stale frame.
        let mut dev =
            std::boxed::Box::new(VirtioNetDevice::probe(acc).expect("fake net device probes"));
        assert!(dev.activate(), "fake net device activates");
        (dev, handle)
    }

    // --- pure discriminators and layout ---

    #[test]
    fn probe_discriminator_fails_closed_on_every_bad_edge() {
        assert!(probe_registers_ok(VIRTIO_MMIO_MAGIC, VERSION_MODERN, VIRTIO_DEV_NET));
        // Wrong magic bytes.
        assert!(!probe_registers_ok(0x1234_5678, VERSION_MODERN, VIRTIO_DEV_NET));
        // Legacy version is refused (modern-only driver).
        assert!(!probe_registers_ok(VIRTIO_MMIO_MAGIC, 1, VIRTIO_DEV_NET));
        assert!(!probe_registers_ok(VIRTIO_MMIO_MAGIC, 3, VIRTIO_DEV_NET));
        // Present transport, wrong device type (blk is 2, console is 3).
        assert!(!probe_registers_ok(VIRTIO_MMIO_MAGIC, VERSION_MODERN, 0));
        assert!(!probe_registers_ok(VIRTIO_MMIO_MAGIC, VERSION_MODERN, 2));
        assert!(!probe_registers_ok(VIRTIO_MMIO_MAGIC, VERSION_MODERN, 3));
    }

    #[test]
    fn queue_region_layout_matches_the_block_driver_geometry() {
        assert_eq!(NetQueueRegion::desc_offset(), 0);
        assert_eq!(NetQueueRegion::avail_offset(), 16 * 16);
        assert_eq!(NetQueueRegion::used_offset(), 512);
        assert_eq!(NetQueueRegion::used_offset() % 4, 0, "used ring must be 4-byte aligned");
        assert!(NetQueueRegion::used_bytes() <= 1024, "region overflows");
        assert_eq!(NetQueueRegion::used_bytes(), 512 + 4 + 8 * 16);
    }

    #[test]
    fn packet_pool_geometry_is_header_plus_frame_with_aligned_slots() {
        assert_eq!(VIRTIO_NET_HDR_LEN, 12);
        assert_eq!(PACKET_BUF_LEN, 12 + MAX_PACKET_SIZE);
        assert_eq!(PACKET_BUF_LEN, 1526, "spec sizes a no-offload receive buffer at 1526");
        assert_eq!(PACKET_SLOT_STRIDE % 16, 0, "slots must be 16-byte aligned");
        assert!(PACKET_SLOT_STRIDE >= PACKET_BUF_LEN);
        let pool = PacketPool::new();
        let a0 = pool.slot_addr(0);
        let a1 = pool.slot_addr(1);
        assert_eq!(a1 - a0, PACKET_SLOT_STRIDE as u64);
        assert_eq!(a0 % 16, 0, "pool base must be 16-byte aligned");
        assert_eq!(pool.slot_slice(0).len(), PACKET_BUF_LEN);
    }

    // --- init sequence and refusal paths ---

    #[test]
    fn init_runs_the_spec_status_sequence_and_posts_the_receive_ring() {
        let (dev, handle) = active_device();
        // reset, ACK, ACK|DRIVER, then activate's FEATURES_OK and DRIVER_OK.
        let expected_status = [
            0u32,
            S_ACKNOWLEDGE,
            S_ACKNOWLEDGE | S_DRIVER,
            S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK,
            S_ACKNOWLEDGE | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK,
        ];
        assert_eq!(
            &handle.status_writes()[..],
            &expected_status[..],
            "the status handshake must follow the spec order"
        );
        // Only VIRTIO_F_VERSION_1 acknowledged: the lower word (index 0) is 0,
        // the upper word (index 1) carries bit 32.
        assert_eq!(handle.driver_features(), [0, (F_VERSION_1 >> 32) as u32]);
        // The whole receive ring is posted: 16 buffers.
        assert_eq!(handle.rx_avail_idx(), QUEUE_LEN as u16);
        assert!(!dev.has_packets(), "a freshly posted ring holds no packets");
    }

    #[test]
    fn probe_refuses_a_device_that_never_acknowledges() {
        let (acc, mut handle) = paired(TEST_MAC);
        handle.set_never_ack(true);
        assert!(VirtioNetDevice::probe(acc).is_none());
    }

    #[test]
    fn probe_refuses_a_device_that_does_not_offer_version_1() {
        let (acc, mut handle) = paired(TEST_MAC);
        handle.set_no_version1(true);
        assert!(VirtioNetDevice::probe(acc).is_none());
    }

    #[test]
    fn probe_refuses_wrong_identity_and_legacy_versions() {
        // Wrong device id (block device sitting in the slot).
        let (acc, mut handle) = paired(TEST_MAC);
        handle.set_device_id(2);
        assert!(VirtioNetDevice::probe(acc).is_none());
        // Legacy version.
        let (acc, mut handle) = paired(TEST_MAC);
        handle.set_version(1);
        assert!(VirtioNetDevice::probe(acc).is_none());
        // Corrupted magic.
        let (acc, mut handle) = paired(TEST_MAC);
        handle.set_magic(0xdead_beef);
        assert!(VirtioNetDevice::probe(acc).is_none());
    }

    #[test]
    fn activate_refuses_a_queue_smaller_than_the_ring() {
        let (acc, mut handle) = paired(TEST_MAC);
        let mut dev = VirtioNetDevice::probe(acc).expect("probes");
        handle.set_queue_num_max(8, 256); // receive queue too small
        assert!(!dev.activate());
        assert!(
            handle.status_writes().contains(&S_FAILED),
            "a refused activation must mark the device FAILED"
        );
    }

    #[test]
    fn activate_refuses_when_features_ok_is_rejected() {
        let (acc, mut handle) = paired(TEST_MAC);
        let mut dev = VirtioNetDevice::probe(acc).expect("probes");
        handle.set_refuse_features_ok(true);
        assert!(!dev.activate());
        assert!(handle.status_writes().contains(&S_FAILED));
    }

    #[test]
    fn activate_refuses_when_driver_ok_is_rejected() {
        let (acc, mut handle) = paired(TEST_MAC);
        let mut dev = VirtioNetDevice::probe(acc).expect("probes");
        handle.set_refuse_driver_ok(true);
        assert!(!dev.activate());
        assert!(handle.status_writes().contains(&S_FAILED));
    }

    #[test]
    fn an_unactivated_device_fails_closed_on_every_operation() {
        let (acc, _handle) = paired(TEST_MAC);
        let mut dev = VirtioNetDevice::probe(acc).expect("probes");
        // Deliberately never activated.
        assert!(!dev.has_packets());
        assert_eq!(dev.transmit(&[0u8; 64]), Err(NetError::NotReady));
        let mut out = [0u8; 64];
        assert_eq!(dev.receive(&mut out), Err(NetError::NotReady));
    }

    #[test]
    fn mac_is_read_from_configuration_space() {
        let (dev, _handle) = active_device();
        assert_eq!(dev.mac(), super::super::ethernet::MacAddress(TEST_MAC));
    }

    // --- transmit ---

    #[test]
    fn transmit_happy_path_frame_lands_in_the_device_tx_ring() {
        let (mut dev, handle) = active_device();
        let frame = [0xaau8; 64];
        dev.transmit(&frame).expect("transmit accepted");

        assert_eq!(handle.notifies(1), 1, "exactly one transmit kick");
        assert_eq!(handle.tx_frame_count(), 1);
        let captured = handle.tx_frame(0).expect("captured");
        // The device received header + frame, and the header is twelve zeroes.
        assert_eq!(captured.len(), VIRTIO_NET_HDR_LEN + frame.len());
        assert_eq!(&captured[..VIRTIO_NET_HDR_LEN], &[0u8; VIRTIO_NET_HDR_LEN]);
        assert_eq!(&captured[VIRTIO_NET_HDR_LEN..], &frame[..]);
        // Single descriptor, device-readable: no F_NEXT, no F_WRITE.
        assert_eq!(handle.tx_head_flags(0), Some(0));
        assert_eq!(handle.tx_head_next(0), Some(0));
    }

    #[test]
    fn transmit_refuses_empty_and_oversized_frames() {
        let (mut dev, _handle) = active_device();
        assert_eq!(dev.transmit(&[]), Err(NetError::BufferTooSmall));
        assert_eq!(
            dev.transmit(&[0u8; MAX_PACKET_SIZE + 1]),
            Err(NetError::BufferTooSmall)
        );
        // The maximum-size frame itself is accepted.
        assert!(dev.transmit(&[3u8; MAX_PACKET_SIZE]).is_ok());
    }

    #[test]
    fn transmit_ring_full_is_refused_when_the_device_stalls() {
        let (acc, mut handle) = paired(TEST_MAC);
        let mut dev = VirtioNetDevice::probe(acc).expect("probes");
        assert!(dev.activate());
        handle.set_stall_tx(true);

        // The device never completes: the ring saturates at QUEUE_LEN frames.
        for i in 0..QUEUE_LEN {
            assert_eq!(
                dev.transmit(&[i as u8; 32]),
                Ok(()),
                "frame {} must be accepted while the ring has room",
                i
            );
        }
        assert_eq!(
            dev.transmit(&[0xff; 32]),
            Err(NetError::QueueFull),
            "a stalled device must saturate the ring into QueueFull, not block"
        );
        // The stalled device captured nothing: it never processed the queue.
        assert_eq!(handle.tx_frame_count(), 0);
    }

    #[test]
    fn transmit_reclaims_completions_so_the_ring_never_fills() {
        let (mut dev, handle) = active_device();
        // A completing device: every frame's completion is reclaimed by the
        // next operation, so far more than QUEUE_LEN frames flow through.
        for i in 0..20u8 {
            assert_eq!(dev.transmit(&[i; 16]), Ok(()), "frame {} must flow", i);
        }
        assert_eq!(handle.tx_frame_count(), 20, "all 20 frames were captured");
        // The last frame is the one the device captured last, in order.
        let last = handle.tx_frame(19).expect("last captured");
        assert_eq!(&last[VIRTIO_NET_HDR_LEN..], &[19u8; 16][..]);
    }

    // --- receive ---

    #[test]
    fn receive_happy_path_strips_the_header_and_reposts_the_buffer() {
        let (mut dev, mut handle) = active_device();
        let frame = [0xbbu8; 100];
        assert!(handle.deliver(&frame));
        assert!(dev.has_packets());

        let mut out = [0u8; 256];
        let len = dev.receive(&mut out).expect("receive");
        assert_eq!(len, frame.len());
        assert_eq!(&out[..len], &frame[..], "the header is stripped, the frame is intact");
        assert!(!dev.has_packets());
        assert_eq!(handle.rx_delivered(), 1);
        // The consumed buffer was reposted: the posted count grew by one.
        assert_eq!(handle.rx_avail_idx(), (QUEUE_LEN as u16) + 1);
    }

    #[test]
    fn receive_on_an_empty_queue_refuses_and_has_packets_is_false() {
        let (mut dev, _handle) = active_device();
        assert!(!dev.has_packets());
        let mut out = [0u8; 64];
        assert_eq!(dev.receive(&mut out), Err(NetError::NoPacketAvailable));
    }

    #[test]
    fn has_packets_tracks_the_used_index() {
        let (mut dev, mut handle) = active_device();
        assert!(!dev.has_packets());
        assert!(handle.deliver(&[1u8; 20]));
        assert!(dev.has_packets());
        let mut out = [0u8; 64];
        dev.receive(&mut out).unwrap();
        assert!(!dev.has_packets());
    }

    #[test]
    fn multiple_packets_drain_in_order() {
        let (mut dev, mut handle) = active_device();
        assert!(handle.deliver(&[1u8; 20]));
        assert!(handle.deliver(&[2u8; 30]));
        assert!(handle.deliver(&[3u8; 40]));
        let mut out = [0u8; 64];
        assert_eq!(dev.receive(&mut out).unwrap(), 20);
        assert_eq!(out[0], 1);
        assert_eq!(dev.receive(&mut out).unwrap(), 30);
        assert_eq!(out[0], 2);
        assert_eq!(dev.receive(&mut out).unwrap(), 40);
        assert_eq!(out[0], 3);
        assert_eq!(dev.receive(&mut out), Err(NetError::NoPacketAvailable));
    }

    #[test]
    fn receive_refuses_a_too_small_buffer_without_consuming_the_frame() {
        let (mut dev, mut handle) = active_device();
        let frame = [0xccu8; 50];
        assert!(handle.deliver(&frame));
        assert!(dev.has_packets());
        // A 10-byte buffer cannot hold the 50-byte frame: refuse, keep the packet.
        assert_eq!(dev.receive(&mut [0u8; 10]), Err(NetError::BufferTooSmall));
        assert!(dev.has_packets(), "the frame must survive a too-small read");
        assert_eq!(dev.receive(&mut [0u8; 50]).unwrap(), 50);
        assert!(!dev.has_packets());
    }

    #[test]
    fn receive_refuses_malformed_completions() {
        let (mut dev, mut handle) = active_device();
        let mut out = [0u8; 64];
        // A descriptor index outside the ring.
        handle.push_rx_used_raw(99, 20);
        assert_eq!(dev.receive(&mut out), Err(NetError::InvalidPacket));
        // Fewer bytes than the header.
        handle.push_rx_used_raw(0, 5);
        assert_eq!(dev.receive(&mut out), Err(NetError::InvalidPacket));
        // More than the largest posted buffer.
        handle.push_rx_used_raw(0, (PACKET_BUF_LEN + 1) as u32);
        assert_eq!(dev.receive(&mut out), Err(NetError::BufferTooSmall));
        // The device is still usable: a good packet drains normally.
        assert!(handle.deliver(&[0xdd; 16]));
        assert_eq!(dev.receive(&mut out).unwrap(), 16);
    }

    #[test]
    fn deliver_before_activate_is_dropped() {
        let (_acc, mut handle) = paired(TEST_MAC);
        // No device has posted receive buffers yet.
        assert!(!handle.deliver(&[1u8; 20]));
        assert_eq!(handle.rx_dropped(), 1);
    }

    #[test]
    fn rx_ring_full_drops_rather_than_overwriting() {
        let (mut dev, mut handle) = active_device();
        let mut out = [0u8; 64];
        // Fill the ring with 16 posted buffers without draining any.
        for i in 0..QUEUE_LEN {
            assert!(handle.deliver(&[i as u8; 16]), "buffer {} must be accepted", i);
        }
        assert_eq!(handle.rx_dropped(), 0);
        // The 17th arrives with no free buffer: dropped, not overwritten.
        assert!(!handle.deliver(&[0xff; 16]));
        assert_eq!(handle.rx_dropped(), 1);
        // The 16 delivered frames are still drainable in order.
        for i in 0..QUEUE_LEN {
            let len = dev.receive(&mut out).expect("drain");
            assert_eq!(len, 16);
            assert_eq!(out[0], i as u8);
        }
        assert_eq!(dev.receive(&mut out), Err(NetError::NoPacketAvailable));
    }
}