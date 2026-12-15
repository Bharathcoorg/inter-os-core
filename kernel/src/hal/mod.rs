// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Multi-Architecture Mobile SoC Hardware Abstraction Layer (HAL)
//!
//! Provides portable abstractions across x86_64 QEMU/PC and ARM64 Mobile SoCs.
//! Includes binary Flattened Device Tree (FDT) parsing, platform timers, and power states.

pub mod traits;
pub mod platform;
pub mod fdt;
pub mod rtc;
pub mod camera;
pub mod mmio;
pub mod touch;
pub mod pmic;
pub mod storage;
pub mod display;
pub mod audio;
pub mod network;
pub mod sensor;
pub mod radio;

pub use traits::{
    PlatformArch, PlatformInfo, PlatformTimer, SerialConsole, PowerController,
    DriverKind, DisplayHal, TouchInputHal, StorageHal, NetworkHal, BluetoothHal,
    AudioHal, CameraHal, SensorHal, ModemHal, PmicHal,
};
pub use platform::{PLATFORM, TIMER, CONSOLE, POWER, ACTIVE_SOC_NAME};
pub use fdt::{FdtParser, FdtNode, FdtProperty, FdtError, build_synthetic_dtb};
pub use rtc::{DateTime, RTC};
pub use camera::{CAMERA, CameraSensor, CameraFrame, SceneType, AutoFocusState};
pub use touch::Gt911TouchHal;
pub use pmic::FuelGaugePmicHal;
pub use storage::{SdhciStorageHal, MemoryBlockStorageHal};
pub use display::{VirtualDisplayHal, SimpleFbDisplayHal};
pub use audio::KernelAudioHal;
pub use network::KernelNetworkHal;
pub use sensor::KernelSensorHal;
pub use radio::{KernelBluetoothHal, KernelModemHal};

use crate::serial_println;
use spin::Mutex;

/// Canonical HAL subsystem identifiers corresponding to `hal::traits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HalSubsystem {
    PlatformTimer = 0,
    SerialConsole = 1,
    PowerController = 2,
    Display = 3,
    TouchInput = 4,
    Storage = 5,
    Network = 6,
    Bluetooth = 7,
    Audio = 8,
    Camera = 9,
    Sensor = 10,
    Modem = 11,
    Pmic = 12,
}

impl HalSubsystem {
    pub const COUNT: usize = 13;

    pub const ALL: [Self; Self::COUNT] = [
        Self::PlatformTimer,
        Self::SerialConsole,
        Self::PowerController,
        Self::Display,
        Self::TouchInput,
        Self::Storage,
        Self::Network,
        Self::Bluetooth,
        Self::Audio,
        Self::Camera,
        Self::Sensor,
        Self::Modem,
        Self::Pmic,
    ];
}

/// Managed lifecycle state for a registered HAL device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalLifecycleState {
    Absent,
    Online,
    Suspended,
    Faulted,
}

/// Live status record for one HAL subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalDeviceRecord {
    pub subsystem: HalSubsystem,
    pub driver_kind: DriverKind,
    pub state: HalLifecycleState,
}

/// Managed HAL device inventory tracking provenance and power/lifecycle state
/// across all 13 HAL subsystems.
pub struct HalDeviceInventory {
    records: [HalDeviceRecord; HalSubsystem::COUNT],
}

impl HalDeviceInventory {
    pub const fn new() -> Self {
        Self {
            records: [
                HalDeviceRecord { subsystem: HalSubsystem::PlatformTimer, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::SerialConsole, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::PowerController, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Display, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::TouchInput, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Storage, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Network, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Bluetooth, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Audio, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Camera, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Sensor, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Modem, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
                HalDeviceRecord { subsystem: HalSubsystem::Pmic, driver_kind: DriverKind::NotPresent, state: HalLifecycleState::Absent },
            ],
        }
    }

    /// Records the lifecycle state of one HAL subsystem.
    ///
    /// Callers must pass the provenance the HAL itself reports via
    /// `driver_kind()`, never a literal chosen at the call site: the inventory
    /// is the record a reader trusts for what the platform can actually drive,
    /// so a hardcoded claim can outlive the code that contradicts it. A
    /// `NotPresent` driver is recorded as `Absent` regardless of the state
    /// passed, because absent hardware cannot be online.
    pub fn register(&mut self, subsystem: HalSubsystem, driver_kind: DriverKind, state: HalLifecycleState) {
        let idx = subsystem as usize;
        self.records[idx] = HalDeviceRecord {
            subsystem,
            driver_kind,
            state: if driver_kind == DriverKind::NotPresent {
                HalLifecycleState::Absent
            } else {
                state
            },
        };
    }

    pub fn get(&self, subsystem: HalSubsystem) -> HalDeviceRecord {
        self.records[subsystem as usize]
    }

    pub fn snapshot(&self) -> [HalDeviceRecord; HalSubsystem::COUNT] {
        self.records
    }

    pub fn suspend_online(&mut self) -> usize {
        let mut count = 0;
        for rec in &mut self.records {
            if rec.state == HalLifecycleState::Online {
                rec.state = HalLifecycleState::Suspended;
                count += 1;
            }
        }
        count
    }

    pub fn resume_suspended(&mut self) -> usize {
        let mut count = 0;
        for rec in &mut self.records {
            if rec.state == HalLifecycleState::Suspended && rec.driver_kind != DriverKind::NotPresent {
                rec.state = HalLifecycleState::Online;
                count += 1;
            }
        }
        count
    }

    pub fn counts(&self) -> (usize, usize) {
        let active = self.records.iter().filter(|r| r.driver_kind != DriverKind::NotPresent).count();
        let absent = HalSubsystem::COUNT - active;
        (active, absent)
    }
}

pub static HAL_REGISTRY: Mutex<HalDeviceInventory> = Mutex::new(HalDeviceInventory::new());

pub fn snapshot_hal_inventory() -> [HalDeviceRecord; HalSubsystem::COUNT] {
    HAL_REGISTRY.lock().snapshot()
}

/// Managed operational HAL driver instances owned by the kernel HAL layer.
pub struct ManagedHalDevices {
    pub touch: Option<Gt911TouchHal>,
    pub display: Option<VirtualDisplayHal>,
    pub storage: Option<MemoryBlockStorageHal>,
    pub network: Option<KernelNetworkHal>,
    pub pmic: Option<FuelGaugePmicHal>,
    pub suspended: bool,
}

impl ManagedHalDevices {
    pub const fn empty() -> Self {
        Self {
            touch: None,
            display: None,
            storage: None,
            network: None,
            pmic: None,
            suspended: false,
        }
    }
}

pub static HAL_DEVICES: Mutex<ManagedHalDevices> = Mutex::new(ManagedHalDevices::empty());

/// Suspends all currently online HAL subsystems and marks managed devices suspended.
pub fn suspend_online_devices() -> usize {
    HAL_DEVICES.lock().suspended = true;
    HAL_REGISTRY.lock().suspend_online()
}

/// Resumes all suspended HAL subsystems and marks managed devices active.
pub fn resume_suspended_devices() -> usize {
    let resumed = HAL_REGISTRY.lock().resume_suspended();
    HAL_DEVICES.lock().suspended = false;
    resumed
}

/// Polls the managed `Gt911TouchHal` instance and forwards decoded touch events into `pipe`.
/// Refuses delivery when `TouchInput` is suspended or uninitialized.
pub fn poll_touch_into_pipeline(
    touch: &mut Gt911TouchHal,
    pipe: &mut crate::drivers::input::InputPipeline,
    suspended: bool,
) -> usize {
    if suspended || !touch.is_initialized() {
        return 0;
    }
    let Ok(points) = touch.poll_points() else {
        return 0;
    };
    let mut delivered = 0usize;
    for pt in points {
        let kind = match pt.phase {
            crate::input::touch::TouchPhase::Down | crate::input::touch::TouchPhase::Up => {
                crate::drivers::input::InputEventKind::Tap
            }
            crate::input::touch::TouchPhase::Move => crate::drivers::input::InputEventKind::Pan,
            crate::input::touch::TouchPhase::Cancel => crate::drivers::input::InputEventKind::Cancel,
        };
        pipe.push(crate::drivers::input::InputEvent {
            kind,
            x: pt.x,
            y: pt.y,
            dx: 0,
            dy: 0,
            scale_milli: 1000,
        });
        delivered += 1;
    }
    delivered
}

/// Polls the global managed `HAL_DEVICES.touch` instance into `INPUT_PIPELINE`.
pub fn poll_hal_touch_into_input_pipeline() -> usize {
    let mut devices = HAL_DEVICES.lock();
    if devices.suspended {
        return 0;
    }
    let Some(touch) = devices.touch.as_mut() else {
        return 0;
    };
    let mut pipe = crate::drivers::input::INPUT_PIPELINE.lock();
    poll_touch_into_pipeline(touch, &mut pipe, false)
}

/// Initializes the Mobile SoC Hardware Abstraction Layer and populates the managed HAL registry.
pub fn init() {
    serial_println!("--- [Initializing Mobile SoC Hardware Abstraction Layer (HAL)] ---");

    // 1. Platform & CPU Architecture Identification
    let info = PLATFORM.info();
    let arch_name = match info.arch {
        PlatformArch::X86_64 => "x86_64",
        PlatformArch::AArch64 => "aarch64",
        PlatformArch::RiscV64 => "riscv64",
    };
    serial_println!(
        "[OK] Mobile HAL initialized: Arch = {}, SoC = '{}', Board = '{}', Cores = {}, Freq = {} MHz.",
        arch_name,
        info.soc_name,
        info.board_name,
        info.cpu_cores,
        info.base_frequency_mhz
    );

    // 2. Hardware Monotonic Timer Verification
    let ticks = TIMER.read_ticks();
    let freq = TIMER.frequency_hz();
    assert!(freq > 0, "HAL timer frequency must be non-zero");
    serial_println!("[TEST] HAL Platform Timer: Read {} ticks @ {} Hz.", ticks, freq);

    // 3. Binary Flattened Device Tree (FDT / DTB) Parser Verification
    let dtb_bytes = build_synthetic_dtb();
    let parser = FdtParser::from_slice(&dtb_bytes).expect("Failed to parse valid synthetic DTB");
    assert_eq!(parser.header().magic, fdt::FDT_MAGIC, "FDT magic must match 0xd00dfeed");

    let nodes = parser.enumerate_nodes().expect("Failed to enumerate FDT nodes");
    assert!(nodes.len() >= 3, "DTB must contain at least root, UART, and touchscreen nodes");

    // Verify Root Node & Model
    let root = nodes.iter().find(|n| n.name == "/").expect("Root node missing in DTB");
    let model = root.get_prop("model").and_then(|p| p.as_str()).expect("Model property missing");
    assert_eq!(model, "InterOS Mobile DevBoard v1.0", "Model mismatch");

    // Verify ARM PL011 UART peripheral mapping
    let uart_node = parser.find_compatible_node("arm,pl011").expect("UART scan failed").expect("PL011 node not found");
    let (uart_base, uart_size) = uart_node.get_prop("reg").and_then(|p| p.as_reg_u64()).expect("UART reg missing");
    assert_eq!(uart_base, 0x09000000, "UART base address mismatch");
    assert_eq!(uart_size, 0x1000, "UART address size mismatch");

    // Verify Mobile Capacitive Touchscreen peripheral mapping (Goodix GT911)
    let touch_node = parser.find_compatible_node("goodix,gt911").expect("Touch scan failed").expect("GT911 node not found");
    let touch_irq = touch_node.get_prop("interrupts").and_then(|p| p.as_u32()).expect("Touch IRQ missing");
    assert_eq!(touch_irq, 35, "Touchscreen IRQ line mismatch");

    serial_println!(
        "[TEST] FDT Binary Parser: DTB magic 0xD00DFEED validated, {} nodes traversed, PL011 UART @ 0x{:08X}, Goodix GT911 IRQ {} discovered.",
        nodes.len(),
        uart_base,
        touch_irq
    );

    // 4. Real-Time Clock & CMOS Hardware Driver Initialization
    rtc::init();

    // 5. MIPI-CSI2 Camera Sensor & Neural ISP Pipeline
    let mut cam = CAMERA.lock();
    match cam.capture_frame() {
        Ok(frame) => {
            serial_println!(
                "[TEST] Mobile Camera Sensor: MIPI-CSI2 {} captured {}x{} RGBA frame, ISP tone-mapped, Neural Vision classified '{}'.",
                cam.sensor_model,
                frame.width,
                frame.height,
                frame.scene.as_str()
            );
        }
        Err(err) => {
            serial_println!(
                "[TEST] Mobile Camera Sensor: MIPI-CSI2 {} offline ({}); failing closed without synthetic frames.",
                cam.sensor_model,
                err
            );
        }
    }

    // 6. Goodix GT911 Capacitive Touch Digitizer HAL Verification
    let mut touch = Gt911TouchHal::new_simulator(1080, 2400);
    let touch_state = match touch.init() {
        Ok(id) => {
            serial_println!(
                "[TEST] Touch Input HAL: GT911 {:?} initialized (kind = {:?}).",
                id,
                touch.driver_kind()
            );
            HalLifecycleState::Online
        }
        Err(err) => {
            serial_println!("[WARN] Touch Input HAL: GT911 init failed: {}", err);
            HalLifecycleState::Faulted
        }
    };

    // 7. Register all 13 HAL subsystems in the managed lifecycle inventory with truthful provenance.
    let display_hal = VirtualDisplayHal::new_virtual_qemu(720, 1440);
    let storage_hal = MemoryBlockStorageHal::new_virtual_qemu(16);
    let net_hal = KernelNetworkHal::new_simulator();
    let bt_hal = KernelBluetoothHal::new_absent();
    let audio_hal = KernelAudioHal::new_absent();
    let sensor_hal = KernelSensorHal::new_absent();
    let modem_hal = KernelModemHal::new_absent();
    // NOTE: `cam` above is still held; `spin::Mutex` is not reentrant, so the
    // camera entry reuses that guard rather than locking the singleton again.
    let pmic_hal = FuelGaugePmicHal::new(crate::drivers::pmic::PmicFuelGauge::new(), DriverKind::VirtualQemu);

    let (active_count, absent_count) = {
        let mut reg = HAL_REGISTRY.lock();
        reg.register(HalSubsystem::PlatformTimer, TIMER.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::SerialConsole, CONSOLE.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::PowerController, POWER.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::Display, display_hal.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::TouchInput, touch.driver_kind(), touch_state);
        reg.register(HalSubsystem::Storage, storage_hal.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::Network, net_hal.driver_kind(), HalLifecycleState::Online);
        reg.register(HalSubsystem::Bluetooth, bt_hal.driver_kind(), HalLifecycleState::Absent);
        reg.register(HalSubsystem::Audio, audio_hal.driver_kind(), HalLifecycleState::Absent);
        // WHY the camera registers from the HAL's own report and not from a
        // literal: the same call site used to hardcode `Simulator` / `Online`
        // while `CameraSensor::capture_frame` unconditionally returned
        // "camera sensor backend unavailable", so the inventory advertised a
        // working driver whose only entry point refuses. Provenance now comes
        // from the HAL, so the inventory cannot disagree with the entry point.
        reg.register(HalSubsystem::Camera, cam.driver_kind(), HalLifecycleState::Absent);
        reg.register(HalSubsystem::Sensor, sensor_hal.driver_kind(), HalLifecycleState::Absent);
        reg.register(HalSubsystem::Modem, modem_hal.driver_kind(), HalLifecycleState::Absent);
        reg.register(HalSubsystem::Pmic, pmic_hal.driver_kind(), HalLifecycleState::Online);
        reg.counts()
    };

    {
        let mut devices = HAL_DEVICES.lock();
        devices.touch = Some(touch);
        devices.display = Some(display_hal);
        devices.storage = Some(storage_hal);
        devices.network = Some(net_hal);
        devices.pmic = Some(pmic_hal);
        devices.suspended = false;
    }

    serial_println!(
        "--- [HAL Lifecycle Inventory: {} subsystems registered ({} virtual/simulator, {} absent; not hardware-attested)] ---",
        HalSubsystem::COUNT,
        active_count,
        absent_count
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hal_inventory_tracks_lifecycle_and_never_claims_physical_hardware() {
        let mut inv = HalDeviceInventory::new();
        inv.register(HalSubsystem::Display, DriverKind::VirtualQemu, HalLifecycleState::Online);
        inv.register(HalSubsystem::TouchInput, DriverKind::Simulator, HalLifecycleState::Online);
        inv.register(HalSubsystem::Modem, DriverKind::NotPresent, HalLifecycleState::Online);

        assert_eq!(inv.get(HalSubsystem::Display).state, HalLifecycleState::Online);
        assert_eq!(inv.get(HalSubsystem::TouchInput).state, HalLifecycleState::Online);
        // NotPresent must always stay Absent even if Online was passed.
        assert_eq!(inv.get(HalSubsystem::Modem).state, HalLifecycleState::Absent);

        assert_eq!(inv.suspend_online(), 2);
        assert_eq!(inv.get(HalSubsystem::Display).state, HalLifecycleState::Suspended);
        assert_eq!(inv.resume_suspended(), 2);
        assert_eq!(inv.get(HalSubsystem::Display).state, HalLifecycleState::Online);
    }

    #[test]
    fn managed_gt911_touch_hal_delivers_events_when_online_and_refuses_when_suspended() {
        let mut touch = Gt911TouchHal::new_simulator(720, 1440);
        touch.init().expect("simulator GT911 init");
        touch
            .bus_mut()
            .set_touch_buffer(&[0x81, 0, 0x68, 0x01, 0xD0, 0x02, 0x78, 0x00, 0]);

        let mut pipe = crate::drivers::input::InputPipeline::new();
        assert_eq!(poll_touch_into_pipeline(&mut touch, &mut pipe, true), 0);
        assert_eq!(poll_touch_into_pipeline(&mut touch, &mut pipe, false), 1);
    }
}
