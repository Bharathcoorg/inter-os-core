// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The wire format of a [`DeviceAttestation`].
//!
//! WHY A HAND-ROLLED FORMAT: the record has to be readable inside a
//! microkernel that has no standard library, and the repository forbids
//! third-party crates in constrained cores. The format is therefore
//! little-endian, self-delimiting and allocation-light.
//!
//! THE FORMAT, in order:
//!
//! ```text
//!   0       8   magic "INTR_ATT"
//!   8      10   schema version, u16 LE
//!  10      12   flags, u16 LE, always zero
//!  12      16   record length in bytes, u32 LE
//!  16         bootloader value + provenance
//!              root-of-trust value + provenance
//!              active-slot value + provenance
//!              image-digest value + provenance
//!              rollback-index value + provenance
//!              peripheral count, u16 LE
//!              peripherals
//! ```
//!
//! Every value is preceded by its own provenance block, so a decoder that
//! reads a value always knows how much to trust it before it reads the value.
//!
//! FAILING CLOSED: a decoder refuses a record whose magic, version or length
//! disagree, whose sections run past the end of the buffer, whose trailing
//! bytes are not accounted for, or whose provenance tag is one it does not
//! know. It never returns a partially populated record, and it never
//! substitutes a default for a value it could not read.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::{
    Attested, BootloaderState, DeviceAttestation, EmulatorKind, FirmwareSource, FixedString,
    ImageDigest, Peripheral, PeripheralInventory, Provenance, Reason, RootOfTrust, DIGEST_LEN,
    MAX_COMPATIBLE_LEN, MAX_PERIPHERALS, MAX_REASON_LEN, MAX_SOURCE_NAME_LEN, SCHEMA_VERSION,
};

/// The magic that opens every attestation record.
pub const MAGIC: [u8; 8] = *b"INTR_ATT";

/// The length of the record's fixed header.
pub const HEADER_LEN: usize = 16;

/// The largest record this format will encode or accept.
///
/// WHY A BOUND: the record is parsed in paths that have a fixed buffer, and a
/// format with no upper bound cannot be parsed safely in one.
pub const MAX_RECORD_LEN: usize = 64 * 1024;

/// The flags word's only defined value.
pub const FLAGS_NONE: u16 = 0;

/// A provenance tag as it appears on the wire.
mod tag {
    pub const UNAVAILABLE: u8 = 0;
    pub const MEASURED: u8 = 1;
    pub const DERIVED: u8 = 2;
    pub const EMULATED: u8 = 3;
}

/// A firmware-source tag as it appears on the wire.
mod source {
    pub const BOOTLOADER: u8 = 0;
    pub const SECURE_ELEMENT: u8 = 1;
    pub const TRUSTED_EXECUTION_ENVIRONMENT: u8 = 2;
    pub const KERNEL_VERIFIED_BOOT: u8 = 3;
}

/// An emulator tag as it appears on the wire.
mod emulator {
    pub const QEMU: u8 = 0;
    pub const DEVICE_TREE_FIXTURE: u8 = 1;
    pub const TEST_FIXTURE: u8 = 2;
}

/// A root-of-trust tag as it appears on the wire.
mod root {
    pub const NONE: u8 = 0;
    pub const SECURE_ELEMENT: u8 = 1;
    pub const BOOTLOADER: u8 = 2;
    pub const PLATFORM_KEYSTORE: u8 = 3;
    pub const SOFTWARE_TRUSTED_IMAGE: u8 = 4;
}

/// Why a record could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// A field's text was longer than the format's bound allows.
    ValueTooLong {
        /// Which field was too long.
        field: &'static str,
        /// How long it was.
        len: usize,
        /// The bound it exceeded.
        max: usize,
    },
    /// The record grew past [`MAX_RECORD_LEN`].
    TooLarge {
        /// How long the record was.
        len: usize,
        /// The bound it exceeded.
        max: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::ValueTooLong { field, len, max } => {
                write!(formatter, "{field} is {len} bytes, over the {max}-byte bound")
            }
            EncodeError::TooLarge { len, max } => {
                write!(formatter, "record is {len} bytes, over the {max}-byte bound")
            }
        }
    }
}

/// Why a record could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The buffer is shorter than the fixed header.
    TooShort,
    /// The buffer does not open with the record magic.
    BadMagic,
    /// The record names a schema version this build does not know.
    BadVersion {
        /// The version the record named.
        found: u16,
    },
    /// The record is larger than the format allows.
    TooLarge {
        /// How long the record was.
        len: usize,
        /// The bound it exceeded.
        max: usize,
    },
    /// The flags word carries a bit this build does not know.
    BadFlags {
        /// The flags word the record carried.
        found: u16,
    },
    /// The record's length field disagrees with the buffer.
    BadLength {
        /// The length the record declared.
        declared: usize,
        /// The length of the buffer.
        actual: usize,
    },
    /// A section ran past the end of the buffer.
    Truncated,
    /// The record ended with bytes no section claimed.
    TrailingBytes {
        /// How many bytes were left over.
        len: usize,
    },
    /// A provenance tag is not one this build knows.
    BadProvenance(u8),
    /// A firmware-source tag is not one this build knows.
    BadSource(u8),
    /// An emulator tag is not one this build knows.
    BadEmulator(u8),
    /// A bootloader-state code is not one this build knows.
    BadBootloaderState(u8),
    /// A root-of-trust code is not one this build knows.
    BadRootOfTrust(u8),
    /// A text field is not valid UTF-8.
    BadUtf8,
    /// An option byte carries a value this build does not know.
    BadOptionByte,
    /// The record claims more peripherals than the format allows.
    TooManyPeripherals {
        /// How many the record claimed.
        found: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::TooShort => formatter.write_str("buffer is shorter than the header"),
            DecodeError::BadMagic => formatter.write_str("buffer does not open with the magic"),
            DecodeError::BadVersion { found } => {
                write!(formatter, "unknown schema version {found}")
            }
            DecodeError::TooLarge { len, max } => {
                write!(formatter, "record is {len} bytes, over the {max}-byte bound")
            }
            DecodeError::BadFlags { found } => write!(formatter, "unknown flags word {found:#x}"),
            DecodeError::BadLength { declared, actual } => {
                write!(formatter, "record declares {declared} bytes but buffer holds {actual}")
            }
            DecodeError::Truncated => formatter.write_str("a section runs past the end of the buffer"),
            DecodeError::TrailingBytes { len } => {
                write!(formatter, "{len} unclaimed byte(s) at the end of the record")
            }
            DecodeError::BadProvenance(tag) => write!(formatter, "unknown provenance tag {tag}"),
            DecodeError::BadSource(tag) => write!(formatter, "unknown firmware source tag {tag}"),
            DecodeError::BadEmulator(tag) => write!(formatter, "unknown emulator tag {tag}"),
            DecodeError::BadBootloaderState(code) => {
                write!(formatter, "unknown bootloader state {code}")
            }
            DecodeError::BadRootOfTrust(code) => write!(formatter, "unknown root of trust {code}"),
            DecodeError::BadUtf8 => formatter.write_str("a text field is not valid UTF-8"),
            DecodeError::BadOptionByte => formatter.write_str("an option byte is not one this build knows"),
            DecodeError::TooManyPeripherals { found } => {
                write!(formatter, "record claims {found} peripherals")
            }
        }
    }
}

/// A reader over the record's bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        if self.remaining() < len {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.bytes[self.offset..self.offset + len];
        self.offset += len;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let bytes = self.take(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    fn text(&mut self, max: usize) -> Result<String, DecodeError> {
        let len = self.u8()? as usize;
        if len > max {
            return Err(DecodeError::Truncated);
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DecodeError::BadUtf8)
    }
}

/// A writer over the record's bytes.
struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn text(&mut self, value: &str, max: usize, field: &'static str) -> Result<(), EncodeError> {
        let bytes = value.as_bytes();
        if bytes.len() > max {
            return Err(EncodeError::ValueTooLong {
                field,
                len: bytes.len(),
                max,
            });
        }
        self.u8(bytes.len() as u8);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

/// Encodes a record into its wire form.
///
/// WHY THE ENCODER REFUSES AN OVER-LONG FIELD: the format's bounds are what
/// let a decoder read a record without an allocator and without a size
/// check per field. Truncating a slot name to fit would produce a record that
/// decodes into a different slot name, and a record that says something other
/// than what was asked is worse than no record.
pub fn encode(record: &DeviceAttestation) -> Result<Vec<u8>, EncodeError> {
    let mut writer = Writer::new();
    writer.bytes.extend_from_slice(&MAGIC);
    writer.u16(record.schema_version);
    writer.u16(FLAGS_NONE);
    // WHY A PATCHED LENGTH: the length field sits at a fixed offset and the
    // record's own length is not known until the last section is written, so
    // the length is reserved and patched once the body is complete.
    writer.u32(0);

    write_u8_state(&mut writer, record.bootloader.value);
    write_provenance(&mut writer, &record.bootloader.provenance)?;

    write_u8_root(&mut writer, record.root_of_trust.value);
    write_provenance(&mut writer, &record.root_of_trust.provenance)?;

    write_text(&mut writer, &record.active_slot.value)?;
    write_provenance(&mut writer, &record.active_slot.provenance)?;

    writer.bytes.extend_from_slice(&record.image_digest.value.0);
    write_provenance(&mut writer, &record.image_digest.provenance)?;

    writer.u64(record.rollback_index.value);
    write_provenance(&mut writer, &record.rollback_index.provenance)?;

    if record.peripherals.peripherals.len() > MAX_PERIPHERALS {
        return Err(EncodeError::ValueTooLong {
            field: "peripherals",
            len: record.peripherals.peripherals.len(),
            max: MAX_PERIPHERALS,
        });
    }
    writer.u16(record.peripherals.peripherals.len() as u16);
    write_provenance(&mut writer, &record.peripherals.provenance)?;
    for peripheral in &record.peripherals.peripherals {
        write_text(&mut writer, peripheral.compatible.as_str())?;
        match (peripheral.mmio_base, peripheral.mmio_size) {
            (None, None) => {
                writer.u8(0);
            }
            (Some(base), Some(size)) => {
                writer.u8(1);
                writer.u64(base);
                writer.u64(size);
            }
            _ => {
                // WHY A HALF-WRITTEN RANGE IS REFUSED: a base without a size
                // (or the reverse) describes a region no reader can bound,
                // and a record that carries one is not a record a reader can
                // check.
                return Err(EncodeError::ValueTooLong {
                    field: "peripheral mmio range",
                    len: 1,
                    max: 0,
                });
            }
        }
        match peripheral.irq {
            Some(irq) => {
                writer.u8(1);
                writer.u32(irq);
            }
            None => writer.u8(0),
        }
        write_provenance(&mut writer, &peripheral.provenance)?;
    }

    if writer.bytes.len() > MAX_RECORD_LEN {
        return Err(EncodeError::TooLarge {
            len: writer.bytes.len(),
            max: MAX_RECORD_LEN,
        });
    }

    let len = writer.bytes.len() as u32;
    writer.bytes[12..16].copy_from_slice(&len.to_le_bytes());
    Ok(writer.bytes)
}

/// Decodes a record out of its wire form.
///
/// WHY THE DECODER NEVER RETURNS A PARTIAL RECORD: a caller that got a
/// record with a bootloader state but no root of trust would have to guess
/// which fields were read and which were defaulted, and a default in an
/// attestation is a claim. The decoder either reads the whole record or
/// refuses it.
pub fn decode(bytes: &[u8]) -> Result<DeviceAttestation, DecodeError> {
    if bytes.len() < HEADER_LEN {
        return Err(DecodeError::TooShort);
    }
    if bytes[..8] != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != SCHEMA_VERSION {
        return Err(DecodeError::BadVersion { found: version });
    }
    let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
    if flags != FLAGS_NONE {
        return Err(DecodeError::BadFlags { found: flags });
    }
    let declared = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if declared != bytes.len() {
        return Err(DecodeError::BadLength {
            declared,
            actual: bytes.len(),
        });
    }
    if bytes.len() > MAX_RECORD_LEN {
        return Err(DecodeError::TooLarge {
            len: bytes.len(),
            max: MAX_RECORD_LEN,
        });
    }

    let mut reader = Reader::new(&bytes[HEADER_LEN..]);

    let state_code = reader.u8()?;
    let bootloader_state =
        BootloaderState::from_code(state_code).ok_or(DecodeError::BadBootloaderState(state_code))?;
    let bootloader_provenance = read_provenance(&mut reader)?;
    let bootloader = Attested {
        value: bootloader_state,
        provenance: bootloader_provenance,
    };

    let root_code = reader.u8()?;
    let root_value = match root_code {
        root::NONE => RootOfTrust::None,
        root::SECURE_ELEMENT => RootOfTrust::SecureElement,
        root::BOOTLOADER => RootOfTrust::Bootloader,
        root::PLATFORM_KEYSTORE => RootOfTrust::PlatformKeystore,
        root::SOFTWARE_TRUSTED_IMAGE => RootOfTrust::SoftwareTrustedImage,
        other => return Err(DecodeError::BadRootOfTrust(other)),
    };
    let root_provenance = read_provenance(&mut reader)?;
    let root_of_trust = Attested {
        value: root_value,
        provenance: root_provenance,
    };

    let slot = reader.text(MAX_SOURCE_NAME_LEN)?;
    let slot_provenance = read_provenance(&mut reader)?;
    let active_slot = Attested {
        value: slot,
        provenance: slot_provenance,
    };

    let digest_bytes = reader.take(DIGEST_LEN)?;
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(digest_bytes);
    let digest_provenance = read_provenance(&mut reader)?;
    let image_digest = Attested {
        value: ImageDigest(digest),
        provenance: digest_provenance,
    };

    let rollback = reader.u64()?;
    let rollback_provenance = read_provenance(&mut reader)?;
    let rollback_index = Attested {
        value: rollback,
        provenance: rollback_provenance,
    };

    let count = reader.u16()? as usize;
    if count > MAX_PERIPHERALS {
        return Err(DecodeError::TooManyPeripherals { found: count });
    }
    let inventory_provenance = read_provenance(&mut reader)?;
    let mut peripherals = Vec::with_capacity(count);
    for _ in 0..count {
        let compatible = reader.text(MAX_COMPATIBLE_LEN)?;
        let (mmio_base, mmio_size) = match reader.u8()? {
            0 => (None, None),
            1 => (Some(reader.u64()?), Some(reader.u64()?)),
            _ => return Err(DecodeError::BadOptionByte),
        };
        let irq = match reader.u8()? {
            0 => None,
            1 => Some(reader.u32()?),
            _ => return Err(DecodeError::BadOptionByte),
        };
        let provenance = read_provenance(&mut reader)?;
        peripherals.push(Peripheral {
            compatible: FixedString::new(&compatible),
            mmio_base,
            mmio_size,
            irq,
            provenance,
        });
    }

    let trailing = reader.remaining();
    if trailing != 0 {
        return Err(DecodeError::TrailingBytes { len: trailing });
    }

    Ok(DeviceAttestation {
        schema_version: SCHEMA_VERSION,
        bootloader,
        root_of_trust,
        active_slot,
        image_digest,
        rollback_index,
        peripherals: PeripheralInventory {
            peripherals,
            provenance: inventory_provenance,
        },
    })
}

fn write_u8_state(writer: &mut Writer, state: BootloaderState) {
    writer.u8(state.code());
}

fn write_u8_root(writer: &mut Writer, root: RootOfTrust) {
    let code = match root {
        RootOfTrust::None => root::NONE,
        RootOfTrust::SecureElement => root::SECURE_ELEMENT,
        RootOfTrust::Bootloader => root::BOOTLOADER,
        RootOfTrust::PlatformKeystore => root::PLATFORM_KEYSTORE,
        RootOfTrust::SoftwareTrustedImage => root::SOFTWARE_TRUSTED_IMAGE,
    };
    writer.u8(code);
}

fn write_text(writer: &mut Writer, value: &str) -> Result<(), EncodeError> {
    writer.text(value, MAX_SOURCE_NAME_LEN, "active slot")
}

fn write_provenance(writer: &mut Writer, provenance: &Provenance) -> Result<(), EncodeError> {
    match provenance {
        Provenance::Unavailable { reason } => {
            writer.u8(tag::UNAVAILABLE);
            writer.text(
                reason.as_str(),
                MAX_REASON_LEN,
                "unavailable reason",
            )?;
        }
        Provenance::MeasuredByFirmware { source } => {
            writer.u8(tag::MEASURED);
            match source {
                FirmwareSource::Bootloader { version } => {
                    writer.u8(source::BOOTLOADER);
                    writer.text(
                        version.as_str(),
                        MAX_SOURCE_NAME_LEN,
                        "bootloader version",
                    )?;
                }
                FirmwareSource::SecureElement => writer.u8(source::SECURE_ELEMENT),
                FirmwareSource::TrustedExecutionEnvironment => {
                    writer.u8(source::TRUSTED_EXECUTION_ENVIRONMENT)
                }
                FirmwareSource::KernelVerifiedBoot => writer.u8(source::KERNEL_VERIFIED_BOOT),
            }
        }
        Provenance::DerivedFromImage => writer.u8(tag::DERIVED),
        Provenance::Emulated { emulator } => {
            writer.u8(tag::EMULATED);
            let code = match emulator {
                EmulatorKind::Qemu => emulator::QEMU,
                EmulatorKind::DeviceTreeFixture => emulator::DEVICE_TREE_FIXTURE,
                EmulatorKind::TestFixture => emulator::TEST_FIXTURE,
            };
            writer.u8(code);
        }
    }
    Ok(())
}

fn read_provenance(reader: &mut Reader<'_>) -> Result<Provenance, DecodeError> {
    match reader.u8()? {
        tag::UNAVAILABLE => {
            let reason = reader.text(MAX_REASON_LEN)?;
            Ok(Provenance::Unavailable {
                reason: Reason::new(&reason),
            })
        }
        tag::MEASURED => {
            let source = match reader.u8()? {
                source::BOOTLOADER => {
                    let version = reader.text(MAX_SOURCE_NAME_LEN)?;
                    FirmwareSource::Bootloader {
                        version: FixedString::new(&version),
                    }
                }
                source::SECURE_ELEMENT => FirmwareSource::SecureElement,
                source::TRUSTED_EXECUTION_ENVIRONMENT => {
                    FirmwareSource::TrustedExecutionEnvironment
                }
                source::KERNEL_VERIFIED_BOOT => FirmwareSource::KernelVerifiedBoot,
                other => return Err(DecodeError::BadSource(other)),
            };
            Ok(Provenance::MeasuredByFirmware { source })
        }
        tag::DERIVED => Ok(Provenance::DerivedFromImage),
        tag::EMULATED => {
            let emulator = match reader.u8()? {
                emulator::QEMU => EmulatorKind::Qemu,
                emulator::DEVICE_TREE_FIXTURE => EmulatorKind::DeviceTreeFixture,
                emulator::TEST_FIXTURE => EmulatorKind::TestFixture,
                other => return Err(DecodeError::BadEmulator(other)),
            };
            Ok(Provenance::Emulated { emulator })
        }
        other => Err(DecodeError::BadProvenance(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_PERIPHERALS;
    use alloc::vec;

    fn sample() -> DeviceAttestation {
        DeviceAttestation {
            schema_version: SCHEMA_VERSION,
            bootloader: Attested::measured(
                BootloaderState::SecureBootEnforcing,
                FirmwareSource::Bootloader {
                    version: FixedString::new("LK 5.15"),
                },
            ),
            root_of_trust: Attested::measured(
                RootOfTrust::SecureElement,
                FirmwareSource::SecureElement,
            ),
            active_slot: Attested::derived_from_image(String::from("b")),
            image_digest: Attested::derived_from_image(ImageDigest([9u8; DIGEST_LEN])),
            rollback_index: Attested::derived_from_image(11),
            peripherals: PeripheralInventory::new(
                vec![Peripheral {
                    compatible: FixedString::new("arm,gic-v3"),
                    mmio_base: Some(0x0800_0000),
                    mmio_size: Some(0x2000),
                    irq: Some(16),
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
    fn a_record_round_trips() {
        let record = sample();
        let bytes = encode(&record).expect("the sample encodes");
        let decoded = decode(&bytes).expect("the sample decodes");
        assert_eq!(decoded, record);
    }

    #[test]
    fn an_unavailable_record_round_trips_with_its_reason() {
        let record = DeviceAttestation::unavailable("no firmware reader is wired");
        let bytes = encode(&record).expect("the record encodes");
        let decoded = decode(&bytes).expect("the record decodes");
        assert_eq!(decoded, record);
        match decoded.bootloader.provenance {
            Provenance::Unavailable { reason } => {
                assert_eq!(reason.as_str(), "no firmware reader is wired")
            }
            other => panic!("expected an unavailable provenance, got {other:?}"),
        }
    }

    #[test]
    fn encoding_is_deterministic() {
        let record = sample();
        let first = encode(&record).expect("the sample encodes");
        let second = encode(&record).expect("the sample encodes");
        assert_eq!(first, second);
    }

    #[test]
    fn a_record_with_a_bad_magic_is_refused() {
        let mut bytes = encode(&sample()).expect("the sample encodes");
        bytes[0] = b'X';
        assert_eq!(decode(&bytes), Err(DecodeError::BadMagic));
    }

    #[test]
    fn a_record_with_a_bad_version_is_refused() {
        let mut bytes = encode(&sample()).expect("the sample encodes");
        bytes[8] = 9;
        assert_eq!(decode(&bytes), Err(DecodeError::BadVersion { found: 9 }));
    }

    #[test]
    fn a_truncated_record_is_refused() {
        let bytes = encode(&sample()).expect("the sample encodes");
        for cut in [HEADER_LEN, bytes.len() - 1] {
            assert_eq!(decode(&bytes[..cut]), Err(DecodeError::BadLength {
                declared: bytes.len(),
                actual: cut,
            }));
        }
    }

    #[test]
    fn a_record_with_trailing_bytes_is_refused() {
        let mut bytes = encode(&sample()).expect("the sample encodes");
        bytes.push(0);
        let declared = bytes.len() as u32;
        bytes[12..16].copy_from_slice(&declared.to_le_bytes());
        assert_eq!(
            decode(&bytes),
            Err(DecodeError::TrailingBytes { len: 1 })
        );
    }

    #[test]
    fn an_unknown_provenance_tag_is_refused() {
        let mut bytes = encode(&sample()).expect("the sample encodes");
        // WHY THIS OFFSET: the bootloader value's one byte is at 16 and its
        // provenance tag is the byte after it.
        bytes[17] = 99;
        assert_eq!(decode(&bytes), Err(DecodeError::BadProvenance(99)));
    }

    #[test]
    fn an_inventory_beyond_the_bound_cannot_be_encoded() {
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
        let mut record = sample();
        record.peripherals.peripherals = peripherals;
        assert!(matches!(
            encode(&record),
            Err(EncodeError::ValueTooLong { field: "peripherals", .. })
        ));
    }

    #[test]
    fn a_half_written_mmio_range_cannot_be_encoded() {
        let mut record = sample();
        record.peripherals.peripherals[0].mmio_size = None;
        assert!(matches!(encode(&record), Err(EncodeError::ValueTooLong { .. })));
    }
}
