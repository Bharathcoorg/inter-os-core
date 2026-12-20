// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The signed package that an update slot carries.
//!
//! WHAT A PACKAGE IS, in plain words:
//!
//! ```text
//!   offset  size  field
//!   0       8     magic "INTSOTA1"
//!   8       4     format version
//!   12      4     header length (208)
//!   16      4     board identifier
//!   20      4     architecture identifier
//!   24      4     package version
//!   28      4     length of the image in bytes
//!   32      32    SHA-256 of the image
//!   64      32    publisher public key (Ed25519)
//!   96      64    publisher signature over the signed bytes
//!   160     4     length of the signed bytes (100)
//!   164     44    reserved, zero
//!   208     ..    the image itself
//!
//! The signed bytes are the first 96 bytes of the header together with the
//! signed-length field at 160: the fields that identify the image, and the
//! length of the region the signature covers. The signature itself sits
//! between them, because a signature cannot cover itself.
//!
//! WHY THE PACKAGE EXISTS: without it, anything that can write the update
//! media can replace the image the device boots, and the device has no way to
//! tell a publisher's update from an attacker's. The package names the
//! publisher and carries their signature over the fields that decide what the
//! image is -- which board and architecture it is for, which version it
//! claims, and what its bytes hash to.
//!
//! WHY THE CRATE DOES NOT VERIFY THE SIGNATURE ITSELF: this crate is
//! `no_std` and depends on nothing, on purpose, so it can be linked into a
//! microkernel that has no standard library. Signature verification needs a
//! curve implementation, and the kernel already has one. So the crate decides
//! *what* must be true -- the fields, the digest, the version floor -- and
//! the caller supplies the one answer the crate cannot work out for itself:
//! whether the signature verifies under a key the device trusts.
//!
//! WHY THE SIGNED BYTES ARE NOT THE WHOLE HEADER: the signature cannot cover
//! itself, so it covers the fields before it and the length of the region it
//! covers. A header that gained fields after the signature would otherwise be
//! a header the signer never approved.

use crate::sha256::{constant_time_eq_32, sha256};

use alloc::vec::Vec;

/// The magic that opens every package header.
pub const PACKAGE_MAGIC: [u8; 8] = *b"INTSOTA1";

/// The format version this crate understands.
pub const PACKAGE_FORMAT_VERSION: u32 = 1;

/// The size of a package header.
pub const PACKAGE_HEADER_LEN: usize = 208;

/// The number of bytes the publisher signature covers.
pub const PACKAGE_SIGNED_LEN: usize = 100;

/// The offset of the publisher signature inside the header.
pub const PACKAGE_SIGNATURE_OFFSET: usize = 96;

/// The offset of the signed-length field inside the header.
pub const PACKAGE_SIGNED_LEN_OFFSET: usize = 160;

/// The offset of the image inside a package.
pub const PACKAGE_IMAGE_OFFSET: usize = PACKAGE_HEADER_LEN;

/// The board identifier of the x86 QEMU phone.
pub const BOARD_X86_QEMU_PHONE: u32 = 1;

/// The board identifier of the AArch64 QEMU `virt` board.
///
/// WHY 2: boards are their own identifier space, separate from the
/// architecture identifiers below; this is the next free board after the x86
/// phone. The device it names is the QEMU `virt` machine the boot verifiers
/// run (`-M virt`, one `virtio-blk-device` data disk), where the kernel-core
/// journal and a future OTA store share that one virtio-blk device. A package
/// for this device names this board together with [`ARCH_AARCH64`].
pub const BOARD_QEMU_VIRT_AARCH64: u32 = 2;

/// The board identifier of the RISC-V 64 QEMU `virt` board.
///
/// WHY 3: the next free board after the AArch64 `virt` board. Same device
/// shape as [`BOARD_QEMU_VIRT_AARCH64`] — one virtio-blk data disk carrying
/// the kernel-core journal — on the RISC-V `virt` memory map. A package for
/// this device names this board together with [`ARCH_RISCV64`].
pub const BOARD_QEMU_VIRT_RISCV64: u32 = 3;

/// The architecture identifier of x86_64.
pub const ARCH_X86_64: u32 = 1;

/// The architecture identifier of AArch64.
pub const ARCH_AARCH64: u32 = 2;

/// The architecture identifier of RISC-V 64.
pub const ARCH_RISCV64: u32 = 3;

/// Why a package was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageError {
    /// The bytes are too short to hold a header.
    TooShort,
    /// The header does not open with the package magic.
    BadMagic,
    /// The header names a format version this crate does not understand.
    BadFormatVersion,
    /// The header's own length field is not the one this crate writes.
    BadHeaderLength,
    /// The signed region is not the length this crate writes.
    BadSignedLength,
    /// The package ends before the image it names does.
    ImageTruncated,
    /// The image's bytes do not hash to the digest the manifest names.
    DigestMismatch,
    /// The package is for another board.
    WrongBoard {
        /// The board this device is.
        expected: u32,
        /// The board the package names.
        found: u32,
    },
    /// The package is for another architecture.
    WrongArchitecture {
        /// The architecture this device is.
        expected: u32,
        /// The architecture the package names.
        found: u32,
    },
    /// The package's version is below the floor the device accepts.
    VersionTooOld {
        /// The lowest version the device accepts.
        required: u32,
        /// The version the package claims.
        found: u32,
    },
    /// The publisher's signature does not verify.
    SignatureInvalid,
}

/// What a package says about the image it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageManifest {
    /// The board the image is for.
    pub board: u32,
    /// The architecture the image is for.
    pub architecture: u32,
    /// The version the publisher claims for this image.
    pub version: u32,
    /// The length of the image in bytes.
    pub image_len: u32,
    /// The SHA-256 of the image.
    pub image_digest: [u8; 32],
    /// The publisher's Ed25519 public key.
    pub publisher_key: [u8; 32],
    /// The publisher's signature over the signed bytes.
    pub signature: [u8; 64],
}

impl PackageManifest {
    /// The manifest an image gets, before it is signed.
    ///
    /// WHY THE SIGNATURE IS FILLED IN LATER: the signature covers the
    /// manifest's own fields, so the fields have to exist before the
    /// signature does. The caller signs [`PackageManifest::signed_bytes`] with
    /// the publisher's private key and passes the result to
    /// [`PackageManifest::with_signature`].
    pub fn for_image(
        image: &[u8],
        board: u32,
        architecture: u32,
        version: u32,
        publisher_key: [u8; 32],
    ) -> PackageManifest {
        PackageManifest {
            board,
            architecture,
            version,
            image_len: image.len() as u32,
            image_digest: sha256(image),
            publisher_key,
            signature: [0u8; 64],
        }
    }

    /// The same manifest, carrying the publisher's signature.
    pub fn with_signature(mut self, signature: [u8; 64]) -> PackageManifest {
        self.signature = signature;
        self
    }

    /// The bytes the publisher signed.
    ///
    /// WHY THE LENGTH IS PART OF THE SIGNED BYTES: without it, a header that
    /// ends early could carry a signature over a shorter region than the one
    /// the signer approved, and the bytes after it would be unsigned.
    pub fn signed_bytes(&self) -> [u8; PACKAGE_SIGNED_LEN] {
        let mut out = [0u8; PACKAGE_SIGNED_LEN];
        out[..8].copy_from_slice(&PACKAGE_MAGIC);
        out[8..12].copy_from_slice(&PACKAGE_FORMAT_VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&(PACKAGE_HEADER_LEN as u32).to_le_bytes());
        out[16..20].copy_from_slice(&self.board.to_le_bytes());
        out[20..24].copy_from_slice(&self.architecture.to_le_bytes());
        out[24..28].copy_from_slice(&self.version.to_le_bytes());
        out[28..32].copy_from_slice(&self.image_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.image_digest);
        out[64..96].copy_from_slice(&self.publisher_key);
        out[96..100].copy_from_slice(&(PACKAGE_SIGNED_LEN as u32).to_le_bytes());
        out
    }

    /// The header this manifest describes.
    ///
    /// WHY THE SIGNED BYTES ARE SPLIT ACROSS THE HEADER: the signature
    /// covers the fields that identify the image and the length of the region
    /// it covers, but the signature cannot cover itself. So the header holds
    /// the fields at the front, the signature next, and the signed length
    /// after it -- and the signed bytes are the fields and that length, put
    /// back together in the order the signer saw them.
    pub fn encode(&self) -> [u8; PACKAGE_HEADER_LEN] {
        let mut out = [0u8; PACKAGE_HEADER_LEN];
        let signed = self.signed_bytes();
        out[..PACKAGE_SIGNATURE_OFFSET].copy_from_slice(&signed[..PACKAGE_SIGNATURE_OFFSET]);
        out[PACKAGE_SIGNATURE_OFFSET..PACKAGE_SIGNATURE_OFFSET + 64].copy_from_slice(&self.signature);
        out[PACKAGE_SIGNED_LEN_OFFSET..PACKAGE_SIGNED_LEN_OFFSET + 4]
            .copy_from_slice(&(PACKAGE_SIGNED_LEN as u32).to_le_bytes());
        out
    }

    /// Reads the manifest out of a package header.
    pub fn decode(bytes: &[u8]) -> Result<PackageManifest, PackageError> {
        if bytes.len() < PACKAGE_HEADER_LEN {
            return Err(PackageError::TooShort);
        }
        if bytes[..8] != PACKAGE_MAGIC {
            return Err(PackageError::BadMagic);
        }
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != PACKAGE_FORMAT_VERSION {
            return Err(PackageError::BadFormatVersion);
        }
        let header_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if header_len as usize != PACKAGE_HEADER_LEN {
            return Err(PackageError::BadHeaderLength);
        }
        let signed_len = u32::from_le_bytes([
            bytes[PACKAGE_SIGNED_LEN_OFFSET],
            bytes[PACKAGE_SIGNED_LEN_OFFSET + 1],
            bytes[PACKAGE_SIGNED_LEN_OFFSET + 2],
            bytes[PACKAGE_SIGNED_LEN_OFFSET + 3],
        ]);
        if signed_len as usize != PACKAGE_SIGNED_LEN {
            return Err(PackageError::BadSignedLength);
        }
        let mut image_digest = [0u8; 32];
        image_digest.copy_from_slice(&bytes[32..64]);
        let mut publisher_key = [0u8; 32];
        publisher_key.copy_from_slice(&bytes[64..96]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[96..160]);
        Ok(PackageManifest {
            board: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            architecture: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            version: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            image_len: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            image_digest,
            publisher_key,
            signature,
        })
    }
}

/// Checks a package against what the device accepts.
///
/// `signature_is_valid` is the caller's answer to the one question this crate
/// cannot answer: whether the publisher's signature verifies under a key the
/// device trusts. The caller passes a checker that verifies the signature
/// *and* looks the key up in the device's trust store, so an untrusted
/// publisher is refused by the same call that refuses a bad signature.
pub fn verify_package(
    package: &[u8],
    expected_board: u32,
    expected_architecture: u32,
    minimum_version: u32,
    signature_is_valid: impl Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool,
) -> Result<PackageManifest, PackageError> {
    let manifest = PackageManifest::decode(package)?;
    if manifest.board != expected_board {
        return Err(PackageError::WrongBoard {
            expected: expected_board,
            found: manifest.board,
        });
    }
    if manifest.architecture != expected_architecture {
        return Err(PackageError::WrongArchitecture {
            expected: expected_architecture,
            found: manifest.architecture,
        });
    }
    if manifest.version < minimum_version {
        return Err(PackageError::VersionTooOld {
            required: minimum_version,
            found: manifest.version,
        });
    }
    let image_end = PACKAGE_IMAGE_OFFSET
        .checked_add(manifest.image_len as usize)
        .ok_or(PackageError::ImageTruncated)?;
    if package.len() < image_end {
        return Err(PackageError::ImageTruncated);
    }
    let image = &package[PACKAGE_IMAGE_OFFSET..image_end];
    if !constant_time_eq_32(&sha256(image), &manifest.image_digest) {
        return Err(PackageError::DigestMismatch);
    }
    if manifest.publisher_key == [0u8; 32] || manifest.signature == [0u8; 64] {
        return Err(PackageError::SignatureInvalid);
    }
    if !signature_is_valid(
        &manifest.publisher_key,
        &manifest.signature,
        &manifest.signed_bytes(),
    ) {
        return Err(PackageError::SignatureInvalid);
    }
    Ok(manifest)
}

/// Checks a signed package against board, architecture, version floor,
/// image digest, and a list of trusted Ed25519 publisher public keys.
///
/// Enforces that `manifest.publisher_key` is in `trusted_publishers` and
/// delegates Ed25519 signature verification to `ed25519_verify` (one
/// signature authority, no digest-only shortcuts).
pub fn verify_signed_package(
    package: &[u8],
    expected_board: u32,
    expected_architecture: u32,
    minimum_version: u32,
    trusted_publishers: &[[u8; 32]],
    ed25519_verify: impl Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool,
) -> Result<PackageManifest, PackageError> {
    verify_package(
        package,
        expected_board,
        expected_architecture,
        minimum_version,
        |key, signature, signed| {
            let trusted = trusted_publishers
                .iter()
                .any(|trusted_key| constant_time_eq_32(key, trusted_key));
            trusted && ed25519_verify(key, signature, signed)
        },
    )
}

/// The image bytes a package carries.
pub fn package_image(package: &[u8]) -> Result<&[u8], PackageError> {
    let manifest = PackageManifest::decode(package)?;
    let image_end = PACKAGE_IMAGE_OFFSET
        .checked_add(manifest.image_len as usize)
        .ok_or(PackageError::ImageTruncated)?;
    if package.len() < image_end {
        return Err(PackageError::ImageTruncated);
    }
    Ok(&package[PACKAGE_IMAGE_OFFSET..image_end])
}

/// Builds a package around an image.
///
/// WHY THE CALLER SUPPLIES THE SIGNATURE: the private key never enters this
/// crate, and a crate that could sign is a crate that holds a signing key.
/// The caller signs `manifest.signed_bytes()` with the publisher's private
/// key and builds the package from the signed manifest.
pub fn build_package(manifest: &PackageManifest, image: &[u8]) -> Vec<u8> {
    let mut package = Vec::with_capacity(PACKAGE_HEADER_LEN + image.len());
    package.extend_from_slice(&manifest.encode());
    package.extend_from_slice(image);
    package
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        (0..4096u32).map(|i| (i % 251) as u8).collect()
    }

    fn manifest_for(image: &[u8]) -> PackageManifest {
        PackageManifest::for_image(
            image,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            7,
            [0x11u8; 32],
        )
    }

    #[test]
    fn a_signed_package_round_trips() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        assert_eq!(package.len(), PACKAGE_HEADER_LEN + image.len());
        let decoded = PackageManifest::decode(&package).expect("the header decodes");
        assert_eq!(decoded.board, BOARD_X86_QEMU_PHONE);
        assert_eq!(decoded.architecture, ARCH_X86_64);
        assert_eq!(decoded.version, 7);
        assert_eq!(decoded.image_len as usize, image.len());
        assert_eq!(decoded.image_digest, sha256(&image));
        assert_eq!(decoded.publisher_key, [0x11u8; 32]);
        assert_eq!(decoded.signature, [0x22u8; 64]);
    }

    #[test]
    fn the_signed_bytes_are_the_fields_and_the_length() {
        let image = image();
        let manifest = manifest_for(&image);
        let signed = manifest.signed_bytes();
        assert_eq!(signed.len(), PACKAGE_SIGNED_LEN);
        assert_eq!(&signed[..8], &PACKAGE_MAGIC);
        assert_eq!(&signed[96..100], &(PACKAGE_SIGNED_LEN as u32).to_le_bytes());
        let header = manifest.encode();
        assert_eq!(&header[..96], &signed[..96]);
        assert_eq!(
            &header[PACKAGE_SIGNED_LEN_OFFSET..PACKAGE_SIGNED_LEN_OFFSET + 4],
            &signed[96..100]
        );
    }

    #[test]
    fn the_image_is_the_bytes_the_manifest_describes() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        assert_eq!(package_image(&package).expect("the image is there"), &image[..]);
    }

    #[test]
    fn a_package_for_another_board_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE + 1, ARCH_X86_64, 0, |_, _, _| true);
        assert_eq!(
            result,
            Err(PackageError::WrongBoard {
                expected: BOARD_X86_QEMU_PHONE + 1,
                found: BOARD_X86_QEMU_PHONE,
            })
        );
    }

    #[test]
    fn a_package_for_another_architecture_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_AARCH64, 0, |_, _, _| true);
        assert_eq!(
            result,
            Err(PackageError::WrongArchitecture {
                expected: ARCH_AARCH64,
                found: ARCH_X86_64,
            })
        );
    }

    #[test]
    fn a_package_below_the_version_floor_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_X86_64, 8, |_, _, _| true);
        assert_eq!(
            result,
            Err(PackageError::VersionTooOld {
                required: 8,
                found: 7,
            })
        );
    }

    #[test]
    fn a_package_whose_image_was_changed_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let mut package = build_package(&manifest, &image);
        let last = package.len() - 1;
        package[last] ^= 0xff;
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_X86_64, 0, |_, _, _| true);
        assert_eq!(result, Err(PackageError::DigestMismatch));
    }

    #[test]
    fn a_package_the_publisher_did_not_sign_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_X86_64, 0, |_, _, _| false);
        assert_eq!(result, Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn bytes_that_are_not_a_package_are_refused() {
        assert_eq!(PackageManifest::decode(&[0u8; 8]), Err(PackageError::TooShort));
        assert_eq!(
            PackageManifest::decode(&[0u8; PACKAGE_HEADER_LEN]),
            Err(PackageError::BadMagic)
        );
    }

    #[test]
    fn a_header_whose_signed_length_was_changed_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let mut package = build_package(&manifest, &image);
        package[PACKAGE_SIGNED_LEN_OFFSET] = 0;
        assert_eq!(
            PackageManifest::decode(&package),
            Err(PackageError::BadSignedLength)
        );
    }

    #[test]
    fn unsigned_package_with_zero_signature_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_X86_64, 0, |_, _, _| true);
        assert_eq!(result, Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn zero_publisher_key_is_refused() {
        let image = image();
        let manifest = PackageManifest::for_image(
            &image,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            7,
            [0u8; 32],
        )
        .with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_package(&package, BOARD_X86_QEMU_PHONE, ARCH_X86_64, 0, |_, _, _| true);
        assert_eq!(result, Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn untrusted_publisher_is_refused() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let other_trusted = [[0x99u8; 32]];
        let result = verify_signed_package(
            &package,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            0,
            &other_trusted,
            |_, _, _| true,
        );
        assert_eq!(result, Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn empty_trust_store_refuses_all_packages() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let result = verify_signed_package(
            &package,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            0,
            &[],
            |_, _, _| true,
        );
        assert_eq!(result, Err(PackageError::SignatureInvalid));
    }

    #[test]
    fn trusted_publisher_with_valid_signature_is_accepted() {
        let image = image();
        let manifest = manifest_for(&image).with_signature([0x22u8; 64]);
        let package = build_package(&manifest, &image);
        let trusted = [[0x11u8; 32]];
        let result = verify_signed_package(
            &package,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            7,
            &trusted,
            |key, sig, signed| {
                key == &[0x11u8; 32] && sig == &[0x22u8; 64] && signed.len() == PACKAGE_SIGNED_LEN
            },
        );
        assert_eq!(result, Ok(manifest));
    }
}
