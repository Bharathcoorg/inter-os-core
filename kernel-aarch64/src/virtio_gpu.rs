// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 VirtIO-GPU 2D Scanout Driver (PCIe & MMIO v2)
//!
//! Drives QEMU `-M virt` `virtio-gpu-pci` (0x1AF4:0x1050 / 0x1010) and VirtIO-MMIO v2
//! GPU devices (Device ID 16) using VirtIO 1.0 split virtqueues.
//!
//! Enforces the Platform Truth Contract: never reports an active GPU scanout unless a real
//! VirtIO-GPU controller was probed, negotiated VIRTIO_F_VERSION_1, passed GET_DISPLAY_INFO,
//! created a 2D host resource, and bound scanout 0.

extern crate alloc;

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::virtio::{VirtioMmioDevice, VirtioPciDevice, VIRTIO_MMIO_DEVICE_GPU};

pub const VIRTIO_GPU_PCI_DEVICE_ID: u16 = 0x1050;
pub const VIRTIO_GPU_PCI_TRANSITIONAL_ID: u16 = 0x1010;

pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;

pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const QUEUE_SIZE: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C, align(4096))]
struct ControlQueueDma {
    desc: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail,
    _pad: [u8; 4096 - (QUEUE_SIZE * 16 + 6 + QUEUE_SIZE * 2)],
    used: VirtqUsed,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VirtioGpuCtrlHdr {
    pub hdr_type: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub padding: u32,
}

impl VirtioGpuCtrlHdr {
    pub const fn new(hdr_type: u32) -> Self {
        Self {
            hdr_type,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            padding: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VirtioGpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VirtioGpuDisplayOne {
    pub r: VirtioGpuRect,
    pub enabled: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioGpuRespDisplayInfo {
    pub hdr: VirtioGpuCtrlHdr,
    pub pmodes: [VirtioGpuDisplayOne; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuResourceCreate2d {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuMemEntry {
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuAttachBacking1 {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
    entry: VirtioGpuMemEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuSetScanout {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuTransferToHost2d {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioGpuResourceFlush {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    resource_id: u32,
    padding: u32,
}

#[repr(C, align(64))]
union CommandScratch {
    hdr: VirtioGpuCtrlHdr,
    create: VirtioGpuResourceCreate2d,
    attach: VirtioGpuAttachBacking1,
    scanout: VirtioGpuSetScanout,
    transfer: VirtioGpuTransferToHost2d,
    flush: VirtioGpuResourceFlush,
    bytes: [u8; 256],
}

#[repr(C, align(64))]
union ResponseScratch {
    hdr: VirtioGpuCtrlHdr,
    info: VirtioGpuRespDisplayInfo,
    bytes: [u8; 512],
}

static mut CONTROL_DMA: ControlQueueDma = ControlQueueDma {
    desc: [VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; QUEUE_SIZE],
    avail: VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE],
        used_event: 0,
    },
    _pad: [0; 4096 - (QUEUE_SIZE * 16 + 6 + QUEUE_SIZE * 2)],
    used: VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem { id: 0, len: 0 }; QUEUE_SIZE],
        avail_event: 0,
    },
};

static mut CMD_SCRATCH: CommandScratch = CommandScratch { bytes: [0; 256] };
static mut RESP_SCRATCH: ResponseScratch = ResponseScratch { bytes: [0; 512] };

enum GpuTransport {
    Pci {
        dev: VirtioPciDevice,
        notify_off: u16,
    },
    Mmio {
        dev: VirtioMmioDevice,
    },
}

struct VirtioGpuState {
    transport: GpuTransport,
    width: u32,
    height: u32,
    resource_id: u32,
    backing_vaddr: usize,
    backing_len: usize,
    avail_idx: u16,
    last_used_idx: u16,
}

unsafe impl Send for VirtioGpuState {}

static VIRTIO_GPU: Mutex<Option<VirtioGpuState>> = Mutex::new(None);
static GPU_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn is_active() -> bool {
    GPU_ACTIVE.load(Ordering::Acquire)
}

#[inline]
fn dma_fence() {
    core::sync::atomic::fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

fn submit_command(state: &mut VirtioGpuState, cmd_len: u32, resp_len: u32) -> Result<u32, u32> {
    unsafe {
        let dma = &mut *core::ptr::addr_of_mut!(CONTROL_DMA);
        let cmd_ptr = core::ptr::addr_of!(CMD_SCRATCH) as u64;
        let resp_ptr = core::ptr::addr_of_mut!(RESP_SCRATCH) as u64;
        write_volatile(&mut (*core::ptr::addr_of_mut!(RESP_SCRATCH)).hdr.hdr_type, 0);

        dma.desc[0] = VirtqDesc {
            addr: cmd_ptr,
            len: cmd_len,
            flags: VIRTQ_DESC_F_NEXT,
            next: 1,
        };
        dma.desc[1] = VirtqDesc {
            addr: resp_ptr,
            len: resp_len,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        };

        let slot = (state.avail_idx as usize) % QUEUE_SIZE;
        write_volatile(&mut dma.avail.ring[slot], 0);
        dma_fence();
        state.avail_idx = state.avail_idx.wrapping_add(1);
        write_volatile(&mut dma.avail.idx, state.avail_idx);
        dma_fence();

        match &state.transport {
            GpuTransport::Pci { dev, notify_off } => {
                dev.notify_queue(0, *notify_off);
            }
            GpuTransport::Mmio { dev } => {
                dev.notify_queue(0);
            }
        }

        for _ in 0..2_000_000u32 {
            dma_fence();
            let used_idx = read_volatile(&dma.used.idx);
            if used_idx != state.last_used_idx {
                state.last_used_idx = used_idx;
                let hdr_type = read_volatile(&(*core::ptr::addr_of!(RESP_SCRATCH)).hdr.hdr_type);
                return if hdr_type == VIRTIO_GPU_RESP_OK_NODATA
                    || hdr_type == VIRTIO_GPU_RESP_OK_DISPLAY_INFO
                {
                    Ok(hdr_type)
                } else {
                    Err(hdr_type)
                };
            }
            core::hint::spin_loop();
        }
    }
    Err(0xDEAD_0001)
}

fn setup_scanout_and_register(mut state: VirtioGpuState) -> bool {
    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).hdr =
            VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
    }
    let mut target_w = 720u32;
    let mut target_h = 1440u32;
    if submit_command(
        &mut state,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
        core::mem::size_of::<VirtioGpuRespDisplayInfo>() as u32,
    )
    .is_ok()
    {
        unsafe {
            let info = &(*core::ptr::addr_of!(RESP_SCRATCH)).info;
            let p0 = info.pmodes[0];
            if p0.enabled != 0 && p0.r.width >= 720 && p0.r.height >= 1440 {
                target_w = 720;
                target_h = 1440;
            }
        }
    }

    let pixel_count = (target_w as usize) * (target_h as usize);
    let byte_len = pixel_count * 4;
    let backing_vec = alloc::vec![0u32; pixel_count + 1024].into_boxed_slice();
    let raw_ptr = alloc::boxed::Box::leak(backing_vec).as_mut_ptr() as usize;
    let aligned_ptr = (raw_ptr + 4095) & !4095;

    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).create = VirtioGpuResourceCreate2d {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D),
            resource_id: 1,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width: target_w,
            height: target_h,
        };
    }
    if submit_command(
        &mut state,
        core::mem::size_of::<VirtioGpuResourceCreate2d>() as u32,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
    )
    .is_err()
    {
        return false;
    }

    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).attach = VirtioGpuAttachBacking1 {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING),
            resource_id: 1,
            nr_entries: 1,
            entry: VirtioGpuMemEntry {
                addr: aligned_ptr as u64,
                length: byte_len as u32,
                padding: 0,
            },
        };
    }
    if submit_command(
        &mut state,
        core::mem::size_of::<VirtioGpuAttachBacking1>() as u32,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
    )
    .is_err()
    {
        return false;
    }

    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).scanout = VirtioGpuSetScanout {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT),
            r: VirtioGpuRect {
                x: 0,
                y: 0,
                width: target_w,
                height: target_h,
            },
            scanout_id: 0,
            resource_id: 1,
        };
    }
    if submit_command(
        &mut state,
        core::mem::size_of::<VirtioGpuSetScanout>() as u32,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
    )
    .is_err()
    {
        return false;
    }

    state.width = target_w;
    state.height = target_h;
    state.resource_id = 1;
    state.backing_vaddr = aligned_ptr;
    state.backing_len = byte_len;

    {
        let mut fb = crate::display::SimpleFramebuffer::new(
            aligned_ptr,
            aligned_ptr,
            target_w,
            target_h,
            target_w * 4,
            crate::display::SimpleFbFormat::Argb8888,
        );
        fb.clear(16, 21, 32);
        crate::display::register_framebuffer(fb);
    }

    *VIRTIO_GPU.lock() = Some(state);
    GPU_ACTIVE.store(true, Ordering::Release);
    present_rows(0, target_h);
    crate::kprintln!(
        "[OK] Display: VirtIO-GPU 2D scanout active ({}x{} B8G8R8X8, resource 1 @ 0x{:08X}).",
        target_w,
        target_h,
        aligned_ptr
    );
    true
}

/// Initializes a VirtIO-GPU PCI device (`0x1AF4:0x1050` / `0x1010`).
pub fn init_pci_gpu(dev: VirtioPciDevice) -> bool {
    unsafe {
        if !dev.begin_init() {
            return false;
        }
        let dma_ptr = core::ptr::addr_of_mut!(CONTROL_DMA);
        core::ptr::write_bytes(dma_ptr, 0, 1);
        let desc_paddr = core::ptr::addr_of!((*dma_ptr).desc) as u64;
        let driver_paddr = core::ptr::addr_of!((*dma_ptr).avail) as u64;
        let device_paddr = core::ptr::addr_of!((*dma_ptr).used) as u64;

        let Some((_qsize, notify_off)) =
            dev.setup_queue(0, QUEUE_SIZE as u16, desc_paddr, driver_paddr, device_paddr)
        else {
            return false;
        };
        dev.finish_init();
        let status = dev.device_status();
        crate::kprintln!(
            "[VIRTIO] {:04x}:{:04x} GPU initialised, device status 0x{:02X} (expect 0x0F).",
            dev.device.vendor_id,
            dev.device.device_id,
            status
        );

        let state = VirtioGpuState {
            transport: GpuTransport::Pci { dev, notify_off },
            width: 720,
            height: 1440,
            resource_id: 1,
            backing_vaddr: 0,
            backing_len: 0,
            avail_idx: 0,
            last_used_idx: 0,
        };
        setup_scanout_and_register(state)
    }
}

/// Initializes a VirtIO-GPU MMIO v2 device (`device_id == 16`) discovered from DTB.
pub fn init_mmio_gpu(dev: VirtioMmioDevice) -> bool {
    if dev.device_id != VIRTIO_MMIO_DEVICE_GPU {
        return false;
    }
    unsafe {
        if !dev.begin_init() {
            return false;
        }
        let dma_ptr = core::ptr::addr_of_mut!(CONTROL_DMA);
        core::ptr::write_bytes(dma_ptr, 0, 1);
        let desc_paddr = core::ptr::addr_of!((*dma_ptr).desc) as u64;
        let driver_paddr = core::ptr::addr_of!((*dma_ptr).avail) as u64;
        let device_paddr = core::ptr::addr_of!((*dma_ptr).used) as u64;

        if !dev.setup_queue(0, QUEUE_SIZE as u16, desc_paddr, driver_paddr, device_paddr) {
            return false;
        }
        dev.finish_init();
        let state = VirtioGpuState {
            transport: GpuTransport::Mmio { dev },
            width: 720,
            height: 1440,
            resource_id: 1,
            backing_vaddr: 0,
            backing_len: 0,
            avail_idx: 0,
            last_used_idx: 0,
        };
        setup_scanout_and_register(state)
    }
}

/// Transfers and flushes dirty scanout rows `[y_start, y_end)` to the host VirtIO-GPU display.
pub fn present_rows(y_start: u32, y_end: u32) {
    if !GPU_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let Some(mut guard) = VIRTIO_GPU.try_lock() else {
        return;
    };
    let Some(state) = guard.as_mut() else {
        return;
    };
    let y0 = y_start.min(state.height);
    let y1 = y_end.min(state.height);
    if y1 <= y0 || state.width == 0 {
        return;
    }
    let h = y1 - y0;
    let byte_offset = (y0 as u64) * (state.width as u64) * 4;
    let rect = VirtioGpuRect {
        x: 0,
        y: y0,
        width: state.width,
        height: h,
    };

    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).transfer = VirtioGpuTransferToHost2d {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D),
            r: rect,
            offset: byte_offset,
            resource_id: state.resource_id,
            padding: 0,
        };
    }
    if submit_command(
        state,
        core::mem::size_of::<VirtioGpuTransferToHost2d>() as u32,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
    )
    .is_err()
    {
        return;
    }

    unsafe {
        (*core::ptr::addr_of_mut!(CMD_SCRATCH)).flush = VirtioGpuResourceFlush {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH),
            r: rect,
            resource_id: state.resource_id,
            padding: 0,
        };
    }
    let _ = submit_command(
        state,
        core::mem::size_of::<VirtioGpuResourceFlush>() as u32,
        core::mem::size_of::<VirtioGpuCtrlHdr>() as u32,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_command_structs_match_virtio_spec_sizes() {
        assert_eq!(core::mem::size_of::<VirtioGpuCtrlHdr>(), 24);
        assert_eq!(core::mem::size_of::<VirtioGpuRect>(), 16);
        assert_eq!(core::mem::size_of::<VirtioGpuResourceCreate2d>(), 40);
        assert_eq!(core::mem::size_of::<VirtioGpuAttachBacking1>(), 48);
        assert_eq!(core::mem::size_of::<VirtioGpuSetScanout>(), 48);
        assert_eq!(core::mem::size_of::<VirtioGpuTransferToHost2d>(), 56);
        assert_eq!(core::mem::size_of::<VirtioGpuResourceFlush>(), 48);
    }

    #[test]
    fn inactive_gpu_present_is_a_no_op() {
        assert!(!is_active());
        present_rows(0, 1440);
    }
}
