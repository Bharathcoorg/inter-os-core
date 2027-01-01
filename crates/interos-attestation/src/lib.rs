// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Device attestation: what the running device can say about itself, and how
//! sure it is.
//!
//! WHAT THIS CRATE IS FOR: when the platform reports on its own state -- to an
//! operator, to an update service, to a verification endpoint -- the report
//! has to distinguish what was MEASURED from what was ASSUMED. A bootloader
//! state read from a secure element is a measurement. A slot name taken from a
//! build script is an assumption. A peripheral list copied from a QEMU device
//! tree is an emulation. A report that flattens those into one struct is a
//! lie the reader cannot detect, because the reader has no way to ask which
//! field was measured.
//!
//! So every field in this crate carries its own [`Provenance`], and the type
//! makes it awkward to claim more than you know:
//!
//! * A [`Provenance::MeasuredByFirmware`] value cannot be constructed without
//!   naming a [`FirmwareSource`], the thing that actually read it.
//! * A [`Provenance::Emulated`] value carries the name of the emulator, so a
//!   reader can see where the number came from.
//! * A [`Provenance::Unavailable`] value carries the reason it is unavailable,
//!   so "missing" is never silently rendered as "none" or "zero".
//!
//! WHY THE CRATE EXISTS SEPARATELY: the pieces of evidence this record would
//! gather already exist elsewhere in the tree, and none of them is a device
//! attestation. `kernel/src/storage/verified.rs` has a `BootAttestation` that
//! is a digest of the kernel's own inventory, anchored on the kernel image
//! itself. `crates/interos-ota` has a `TrialAttestation` that records that a
//! trial boot was confirmed. Neither reports a bootloader, a root of trust, a
//! rollback index or a peripheral inventory, and neither is measured by
//! firmware. This crate is the format that would carry those, and it makes no
//! claim to have been populated from hardware.
//!
//! WHY IT IS `no_std` AND DEPENDENCY-FREE: the record has to be formattable
//! inside a microkernel that has no standard library, and the repository
//! forbids third-party crates in constrained cores. The image digest is
//! therefore a caller-supplied fixed-size array rather than a computed hash:
//! the crate states a shape and the provenance of every value in it, and the
//! component that actually hashes says so when it fills the field in.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub mod encode;

pub use encode::{decode, encode, DecodeError};

/// The version of the record format this crate reads and writes.
pub const SCHEMA_VERSION: u16 = 1;

/// The length of an image digest, in bytes.
///
/// WHY a fixed length rather than a variable one: the record is parsed
/// without an allocator in the constrained paths that consume it, and a
/// variable-length digest would make every field's offset depend on the
/// bytes before it.
pub const DIGEST_LEN: usize = 32;

/// The longest reason string a field may carry.
pub const MAX_REASON_LEN: usize = 96;

/// The longest name of a firmware source or an emulator.
pub const MAX_SOURCE_NAME_LEN: usize = 48;

/// The most peripherals one record may carry.
///
/// WHY a bound: a device tree can describe thousands of nodes, and a record
/// that grows with the device tree is a record that can exhaust a fixed
/// buffer. The bound is stated in the format so a decoder can refuse a
/// truncated record rather than accept a partial one.
pub const MAX_PERIPHERALS: usize = 64;

/// The longest `compatible` string one peripheral may carry.
pub const MAX_COMPATIBLE_LEN: usize = 48;

/// How much the record knows about a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// A value read from firmware or a hardware register on this device.
    ///
    /// WHY this variant carries a source: "measured" without naming what
    /// measured it is a claim a reader cannot check, and the whole point of
    /// the record is that a reader can check.
    MeasuredByFirmware {
        /// The component that read the value.
        source: FirmwareSource,
    },
    /// A value derived from the running image or its metadata.
    ///
    /// WHY this is distinct from firmware measurement: a digest computed over
    /// the image that is running is derived from the image, and the image is
    /// not the root of trust. Claiming otherwise would let a self-attesting
    /// image stand in for a hardware root.
    DerivedFromImage,
    /// A value produced by an emulator, a simulator or a fixture.
    ///
    /// WHY the emulator's name is carried: a reader has to be able to say
    /// "this came from QEMU" without inferring it from the surrounding text.
    Emulated {
        /// Which emulator or fixture produced the value.
        emulator: EmulatorKind,
    },
    /// A value the platform does not have.
    ///
    /// WHY the reason is carried: an unavailable field and a field whose value
    /// is zero are different facts, and only the reason tells them apart.
    Unavailable {
        /// Why the value is unavailable, in a short phrase.
        reason: Reason,
    },
}

/// A component that read a value out of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareSource {
    /// A bootloader, identified by the version it reported.
    Bootloader {
        /// The bootloader's own version string, truncated to the bound.
        version: FixedString<MAX_SOURCE_NAME_LEN>,
    },
    /// A secure element or a hardware root of trust.
    SecureElement,
    /// A trusted execution environment reading a platform register.
    TrustedExecutionEnvironment,
    /// The kernel's own verified-boot reader.
    KernelVerifiedBoot,
}

impl FirmwareSource {
    /// A short, stable name for the source.
    pub fn name(&self) -> &'static str {
        match self {
            FirmwareSource::Bootloader { .. } => "bootloader",
            FirmwareSource::SecureElement => "secure-element",
            FirmwareSource::TrustedExecutionEnvironment => "trusted-execution-environment",
            FirmwareSource::KernelVerifiedBoot => "kernel-verified-boot",
        }
    }
}

/// Which emulator or fixture produced a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmulatorKind {
    /// The QEMU virtual machine.
    Qemu,
    /// A device-tree fixture built by the platform's own tests.
    DeviceTreeFixture,
    /// A value a test wrote in by hand.
    TestFixture,
}

impl EmulatorKind {
    /// A short, stable name for the emulator.
    pub fn name(&self) -> &'static str {
        match self {
            EmulatorKind::Qemu => "qemu",
            EmulatorKind::DeviceTreeFixture => "device-tree-fixture",
            EmulatorKind::TestFixture => "test-fixture",
        }
    }
}

/// A short phrase, stored inline so the record needs no allocator to parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reason {
    bytes: [u8; MAX_REASON_LEN],
    len: u8,
}

impl Reason {
    /// Builds a reason from a string, truncating it to the bound.
    ///
    /// WHY truncation rather than a refusal: a reason is a human note attached
    /// to a machine-readable fact, and a note that is too long should not
    /// cost the record its ability to be written at all.
    pub fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len().min(MAX_REASON_LEN);
        let mut buffer = [0u8; MAX_REASON_LEN];
        buffer[..len].copy_from_slice(&bytes[..len]);
        Self {
            bytes: buffer,
            len: len as u8,
        }
    }

    /// The reason's text.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A fixed-capacity string, stored inline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedString<const N: usize> {
    bytes: [u8; N],
    len: u8,
}

impl<const N: usize> FixedString<N> {
    /// The empty string.
    pub const EMPTY: Self = Self {
        bytes: [0u8; N],
        len: 0,
    };

    /// Builds a string, truncating it to the capacity.
    pub fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len().min(N);
        let mut buffer = [0u8; N];
        buffer[..len].copy_from_slice(&bytes[..len]);
        Self {
            bytes: buffer,
            len: len as u8,
        }
    }

    /// The string's text.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

/// What the bootloader says about itself.
///
/// WHY this is record-format vocabulary and not a platform capability
/// claim: these variants name what an attestation record encodes when a
/// bootloader REPORTS a state. They are not an assertion that any platform
/// here has them. Under the Gate A re-scope
/// (docs/CRYPTOGRAPHY_ARCHITECTURE.md §11.4, the formal decision record),
/// verified boot of the executed payload is NOT IMPLEMENTED on every
/// architecture: no bootloader in this tree enforces signatures, and no
/// hardware anchor exists. A record from this platform carrying
/// `Locked`, `SecureBootEnforcing`, or any enforcing state would therefore
/// be recording a claim the platform cannot truthfully make — wire this
/// enum into a producer only with that boundary in view, and never let a
/// consumer read a variant as "the platform enforces secure boot".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootloaderState {
    /// The bootloader refused to report its state.
    Unreadable,
    /// The bootloader is locked and will only accept signed images.
    ///
    /// A reported state, not a platform capability: see the enum-level WHY
    /// (Gate A re-scope, §11.4) — no bootloader in this tree locks.
    Locked,
    /// The bootloader is unlocked and accepts unsigned images.
    Unlocked,
    /// The bootloader reports that secure boot is enforcing.
    ///
    /// A reported state, not a platform capability: §11.4 records that no
    /// architecture enforces secure boot; this variant exists so a record
    /// can faithfully encode such a claim from a platform that HAS one.
    SecureBootEnforcing,
    /// The bootloader reports that secure boot is not enforcing.
    SecureBootDisabled,
}

impl BootloaderState {
    /// The state as it appears in the encoded record.
    pub fn code(&self) -> u8 {
        match self {
            BootloaderState::Unreadable => 0,
            BootloaderState::Locked => 1,
            BootloaderState::Unlocked => 2,
            BootloaderState::SecureBootEnforcing => 3,
            BootloaderState::SecureBootDisabled => 4,
        }
    }

    /// Reads the state from its encoded form.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(BootloaderState::Unreadable),
            1 => Some(BootloaderState::Locked),
            2 => Some(BootloaderState::Unlocked),
            3 => Some(BootloaderState::SecureBootEnforcing),
            4 => Some(BootloaderState::SecureBootDisabled),
            _ => None,
        }
    }
}

/// The root of trust the running image was verified against.
///
/// WHY this is record-format vocabulary and not a platform capability
/// claim: these variants name what an attestation record encodes when a
/// platform REPORTS where its root lives. Under the boot-integrity baseline
/// (docs/CRYPTOGRAPHY_ARCHITECTURE.md §11.3: no ROM anchor, no measured
/// boot, no secure element or TPM on any architecture) and the Gate A
/// re-scope (§11.4: verified boot of the executed payload is NOT
/// IMPLEMENTED), `SecureElement`, `Bootloader`, and `PlatformKeystore`
/// describe roots this platform does not have; they exist so a record from
/// a platform that HAS them can be encoded faithfully, and a consumer must
/// never read a variant as "this platform enforces that root". The honest
/// current answers for this platform are the two the code documents: the
/// software-trusted image root (build-time digests — a hash, not a
/// signature) or `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOfTrust {
    /// The platform has no root of trust to report.
    None,
    /// A hardware secure element holds the root.
    ///
    /// A reported state, not a platform capability: §11.3 records that no
    /// architecture has a secure element or TPM.
    SecureElement,
    /// The bootloader holds the root.
    ///
    /// A reported state, not a platform capability: §11.4 records that no
    /// bootloader here verifies the executed payload.
    Bootloader,
    /// The root is a key held in the platform's own keystore.
    PlatformKeystore,
    /// The root is the running image itself.
    ///
    /// WHY this is a value and not the default: a software-trusted root is
    /// what the platform has today, and a report that hid it behind
    /// "unavailable" would understate what is known.
    SoftwareTrustedImage,
}

/// A digest of a running image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDigest(pub [u8; DIGEST_LEN]);

impl ImageDigest {
    /// The digest of an image that is not known.
    pub const UNKNOWN: Self = Self([0u8; DIGEST_LEN]);

    /// Whether the digest is the all-zero one, which means "not known".
    pub fn is_unknown(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }
}

/// A value together with where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attested<T> {
    /// The value itself.
    pub value: T,
    /// How much the platform knows about where the value came from.
    pub provenance: Provenance,
}

impl<T> Attested<T> {
    /// A value measured by firmware.
    pub fn measured(value: T, source: FirmwareSource) -> Self {
        Self {
            value,
            provenance: Provenance::MeasuredByFirmware { source },
        }
    }

    /// A value derived from the running image.
    pub fn derived_from_image(value: T) -> Self {
        Self {
            value,
            provenance: Provenance::DerivedFromImage,
        }
    }

    /// A value produced by an emulator or a fixture.
    pub fn emulated(value: T, emulator: EmulatorKind) -> Self {
        Self {
            value,
            provenance: Provenance::Emulated { emulator },
        }
    }

    /// A value the platform does not have.
    pub fn unavailable(value: T, reason: &str) -> Self {
        Self {
            value,
            provenance: Provenance::Unavailable {
                reason: Reason::new(reason),
            },
        }
    }

    /// Whether the value was measured by firmware.
    pub fn is_measured(&self) -> bool {
        matches!(self.provenance, Provenance::MeasuredByFirmware { .. })
    }
}

/// A peripheral the platform discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peripheral {
    /// The device tree's `compatible` string, truncated to the bound.
    pub compatible: FixedString<MAX_COMPATIBLE_LEN>,
    /// The peripheral's MMIO base, when it has one.
    pub mmio_base: Option<u64>,
    /// The peripheral's MMIO size, when it has one.
    pub mmio_size: Option<u64>,
    /// The peripheral's interrupt line, when it has one.
    pub irq: Option<u32>,
    /// Where the discovery came from.
    pub provenance: Provenance,
}

/// The peripheral inventory the platform found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeripheralInventory {
    /// The peripherals, bounded by [`MAX_PERIPHERALS`].
    pub peripherals: Vec<Peripheral>,
    /// Where the inventory itself came from.
    ///
    /// WHY the inventory has its own provenance when each peripheral already
    /// has one: a list can be assembled from more than one source, and the
    /// list's provenance says which source dominated.
    pub provenance: Provenance,
}

impl PeripheralInventory {
    /// An inventory with nothing in it, and the reason why.
    pub fn empty(reason: &str) -> Self {
        Self {
            peripherals: Vec::new(),
            provenance: Provenance::Unavailable {
                reason: Reason::new(reason),
            },
        }
    }

    /// Builds an inventory, refusing to exceed the bound.
    ///
    /// WHY the refusal is a refusal and not a truncation: a truncated
    /// inventory reads as a complete one, and "the device has three
    /// peripherals" is a different claim from "the device has at least three".
    pub fn new(peripherals: Vec<Peripheral>, provenance: Provenance) -> Option<Self> {
        if peripherals.len() > MAX_PERIPHERALS {
            return None;
        }
        Some(Self {
            peripherals,
            provenance,
        })
    }
}

/// The device's attestation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAttestation {
    /// The format version.
    pub schema_version: u16,
    /// What the bootloader reports about itself.
    pub bootloader: Attested<BootloaderState>,
    /// The root of trust the image was verified against.
    pub root_of_trust: Attested<RootOfTrust>,
    /// The slot the device booted from.
    pub active_slot: Attested<String>,
    /// The digest of the running image.
    pub image_digest: Attested<ImageDigest>,
    /// The anti-rollback floor the device enforces.
    pub rollback_index: Attested<u64>,
    /// The peripherals the platform discovered.
    pub peripherals: PeripheralInventory,
}

impl DeviceAttestation {
    /// A record in which nothing is known.
    ///
    /// WHY this is the constructor a caller reaches for first: a report that
    /// says "I know nothing" is true, and building it needs no evidence. A
    /// record that claims a bootloader state needs the bootloader to have been
    /// read, and this crate cannot read one.
    pub fn unavailable(reason: &str) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            bootloader: Attested::unavailable(BootloaderState::Unreadable, reason),
            root_of_trust: Attested::unavailable(RootOfTrust::None, reason),
            active_slot: Attested::unavailable(String::new(), reason),
            image_digest: Attested::unavailable(ImageDigest::UNKNOWN, reason),
            rollback_index: Attested::unavailable(0, reason),
            peripherals: PeripheralInventory::empty(reason),
        }
    }

    /// Whether every field is unavailable.
    ///
    /// WHY this is a question the record answers itself: a caller that has
    /// forgotten to fill a field should be able to ask the record rather than
    /// read six fields.
    pub fn is_fully_unavailable(&self) -> bool {
        !self.bootloader.is_measured()
            && !self.root_of_trust.is_measured()
            && !self.image_digest.is_measured()
            && self.peripherals.peripherals.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn measured_record() -> DeviceAttestation {
        DeviceAttestation {
            schema_version: SCHEMA_VERSION,
            bootloader: Attested::measured(
                BootloaderState::SecureBootEnforcing,
                FirmwareSource::SecureElement,
            ),
            root_of_trust: Attested::measured(
                RootOfTrust::SecureElement,
                FirmwareSource::SecureElement,
            ),
            active_slot: Attested::derived_from_image(String::from("a")),
            image_digest: Attested::derived_from_image(ImageDigest([7u8; DIGEST_LEN])),
            rollback_index: Attested::derived_from_image(42),
            peripherals: PeripheralInventory::new(
                vec![Peripheral {
                    compatible: FixedString::new("arm,pl011"),
                    mmio_base: Some(0x0900_0000),
                    mmio_size: Some(0x1000),
                    irq: Some(10),
                    provenance: Provenance::Emulated {
                        emulator: EmulatorKind::Qemu,
                    },
                }],
                Provenance::Emulated {
                    emulator: EmulatorKind::Qemu,
                },
            )
            .expect("one peripheral is within the bound"),
        }
    }

    #[test]
    fn an_unavailable_record_reports_unavailable_everywhere() {
        let record = DeviceAttestation::unavailable("no firmware reader is wired");
        assert!(record.is_fully_unavailable());
        assert!(!record.bootloader.is_measured());
        assert!(!record.root_of_trust.is_measured());
        assert!(!record.image_digest.is_measured());
        assert!(record.active_slot.value.is_empty());
        assert!(record.image_digest.value.is_unknown());
        assert!(record.peripherals.peripherals.is_empty());
        match record.bootloader.provenance {
            Provenance::Unavailable { reason } => {
                assert_eq!(reason.as_str(), "no firmware reader is wired")
            }
            other => panic!("expected an unavailable provenance, got {other:?}"),
        }
    }

    #[test]
    fn a_measured_value_names_the_source_that_measured_it() {
        let record = measured_record();
        match record.bootloader.provenance {
            Provenance::MeasuredByFirmware { source } => {
                assert_eq!(source.name(), "secure-element")
            }
            other => panic!("expected a measured provenance, got {other:?}"),
        }
    }

    #[test]
    fn an_emulated_peripheral_never_reads_as_measured() {
        let record = measured_record();
        let peripheral = &record.peripherals.peripherals[0];
        assert!(!matches!(
            peripheral.provenance,
            Provenance::MeasuredByFirmware { .. }
        ));
        match peripheral.provenance {
            Provenance::Emulated { emulator } => assert_eq!(emulator.name(), "qemu"),
            other => panic!("expected an emulated provenance, got {other:?}"),
        }
    }

    #[test]
    fn an_inventory_beyond_the_bound_is_refused() {
        let peripherals = vec![
            Peripheral {
                compatible: FixedString::new("test"),
                mmio_base: None,
                mmio_size: None,
                irq: None,
                provenance: Provenance::Emulated {
                    emulator: EmulatorKind::TestFixture,
                },
            };
            MAX_PERIPHERALS + 1
        ];
        assert!(PeripheralInventory::new(peripherals, Provenance::Emulated {
            emulator: EmulatorKind::TestFixture,
        })
        .is_none());
    }

    #[test]
    fn a_reason_is_bounded_and_keeps_its_text() {
        let long = "x".repeat(MAX_REASON_LEN * 2);
        let reason = Reason::new(&long);
        assert_eq!(reason.as_str().len(), MAX_REASON_LEN);
        assert_eq!(Reason::new("short").as_str(), "short");
    }
}
