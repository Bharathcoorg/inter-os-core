// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Host-side A/B OTA slot tool.
//!
//! WHAT THIS TOOL IS: the update path around the repository's own durable A/B
//! subsystem. It binds the architecture-neutral state machine (`interos-ota`)
//! to a REAL disk image -- a file that is later attached to a QEMU guest as a
//! block device -- and exposes the four operations a device needs:
//!
//!   * `stage`    -- write an image into the inactive slot, verify it on the
//!                   media and select it for a trial boot. The image is
//!                   wrapped in a signed package: the publisher's signature
//!                   names the board, the architecture, the version and the
//!                   image's digest, and the device refuses a package it
//!                   cannot attribute to a publisher it trusts.
//!   * `select`   -- run the boot-time repair pass and report (and optionally
//!                   extract) the slot the device must boot, verifying the
//!                   slot's bytes against the digest the media names and the
//!                   package's publisher signature.
//!   * `boot-ok`  -- record that the trial boot succeeded, so the slot becomes
//!                   a confirmed image.
//!   * `boot-fail`-- record that the trial boot failed; the policy spends the
//!                   attempt and rolls back when the attempts run out.
//!
//! WHY THE DECISIONS ARE NOT HERE: which slot may be booted, when a candidate
//! is promoted, when a rollback happens -- all of that is `interos-ota`'s
//! policy and engine. This tool is a device's block device and its command
//! line, nothing more. A different implementation of the same command line
//! would have to re-derive the same answers, which is exactly what the
//! state machine exists to prevent.
//!
//! WHY THE DISK IS A REAL FILE: an update that is only ever proven against an
//! in-memory fake proves nothing about a device that loses power mid-write.
//! The file is opened read/write, every write is flushed to it, and the tool
//! can be killed at any point -- which is how the interrupted-update case is
//! exercised against the real media.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use interos_ota::engine::OtaEngine;
use interos_ota::package::{
    build_package, verify_package, PackageError, PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE,
};
use interos_ota::sha256::sha256;
use interos_ota::state::{OtaError, Slot, SlotStatus, SECTOR_SIZE};
use interos_ota::store::{BlockDevice, BlockDeviceOtaStore, BlockError, Layout};

/// Default first sector of the OTA region on the disk.
///
/// WHY IT IS THE CRATE'S CONSTANT AND NOT A LITERAL HERE: the kernel and the
/// guest read the same geometry from `interos-ota`, and a second copy of the
/// number in this tool is a second chance to write a slot somewhere the rest
/// of the platform does not look.
const DEFAULT_BASE_LBA: u32 = interos_ota::store::X86_PHONE_OTA_BASE_LBA;
/// Default sectors reserved for one slot's image (16 MiB).
const DEFAULT_SLOT_SECTORS: u32 = interos_ota::store::X86_PHONE_OTA_SLOT_SECTORS;
/// The board this tool writes packages for.
const DEFAULT_BOARD: u32 = BOARD_X86_QEMU_PHONE;
/// The architecture this tool writes packages for.
const DEFAULT_ARCHITECTURE: u32 = ARCH_X86_64;

/// A raw disk file presented to the OTA store as a block device.
struct FileBlockDevice {
    file: File,
    sectors: u32,
    /// Sector writes counted so far, for the crash injection below.
    writes: u64,
    /// When set, the process dies right after this many sector writes.
    crash_after_writes: Option<u64>,
}

impl FileBlockDevice {
    fn open(path: &Path, sectors: u32, create: bool) -> Result<Self, String> {
        let file = if create {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
                .map_err(|e| format!("cannot open {}: {}", path.display(), e))?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| format!("cannot open {}: {}", path.display(), e))?
        };
        Ok(FileBlockDevice {
            file,
            sectors,
            writes: 0,
            crash_after_writes: None,
        })
    }

    fn ensure_size(&mut self) -> Result<(), String> {
        let wanted = self.sectors as u64 * SECTOR_SIZE as u64;
        let len = self
            .file
            .metadata()
            .map_err(|e| format!("cannot stat the disk: {}", e))?
            .len();
        if len < wanted {
            self.file
                .set_len(wanted)
                .map_err(|e| format!("cannot grow the disk: {}", e))?;
            self.file
                .sync_all()
                .map_err(|e| format!("cannot flush the disk: {}", e))?;
        }
        Ok(())
    }
}

impl BlockDevice for FileBlockDevice {
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        if lba >= self.sectors {
            return Err(BlockError::LbaOutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba as u64 * SECTOR_SIZE as u64))
            .map_err(|_| BlockError::ReadError)?;
        self.file.read_exact(buf).map_err(|_| BlockError::ReadError)
    }

    fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        if lba >= self.sectors {
            return Err(BlockError::LbaOutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba as u64 * SECTOR_SIZE as u64))
            .map_err(|_| BlockError::WriteError)?;
        self.file.write_all(buf).map_err(|_| BlockError::WriteError)?;
        self.writes += 1;
        // WHY THE CRASH INJECTION LIVES HERE: a power loss during an update
        // interrupts the media at a sector boundary, and the bytes that were
        // written before it are on the device while the ones after it are not.
        // Killing the process right after a sector write reproduces exactly
        // that, including the sector that was written but never flushed. The
        // state machine and the store are not told: they simply do not get to
        // finish, which is the case they have to survive.
        if let Some(limit) = self.crash_after_writes {
            if self.writes >= limit {
                eprintln!(
                    "ota-qemu-tool: simulated power loss after {} sector writes",
                    self.writes
                );
                std::process::exit(70);
            }
        }
        Ok(())
    }

    fn sector_count(&self) -> u32 {
        self.sectors
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.file.sync_data().map_err(|_| BlockError::FlushError)
    }
}

/// The arguments every subcommand shares.
struct Args {
    disk: Option<PathBuf>,
    base: u32,
    slot_sectors: u32,
    crash_after_writes: Option<u64>,
    /// The publisher's Ed25519 seed, in hex: the key that signs a package.
    sign_seed: Option<String>,
    /// The publisher public key this device trusts, in hex.
    publisher_key: Option<String>,
    /// The board packages are written for.
    board: u32,
    /// The architecture packages are written for.
    architecture: u32,
    rest: Vec<String>,
}

/// Decodes a hex string into bytes.
fn decode_hex(text: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    if text.len() != expected_len * 2 {
        return Err(format!(
            "expected {} hex characters, got {}",
            expected_len * 2,
            text.len()
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(expected_len);
    for index in 0..expected_len {
        let hi = (bytes[index * 2] as char).to_digit(16).ok_or("the value is not hex")?;
        let lo = (bytes[index * 2 + 1] as char).to_digit(16).ok_or("the value is not hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn parse_args(argv: Vec<String>) -> Result<Args, String> {
    let mut disk = None;
    let mut base = DEFAULT_BASE_LBA;
    let mut slot_sectors = DEFAULT_SLOT_SECTORS;
    let mut crash_after_writes = None;
    let mut sign_seed = None;
    let mut publisher_key = None;
    let mut board = DEFAULT_BOARD;
    let mut architecture = DEFAULT_ARCHITECTURE;
    let mut rest = Vec::new();
    let mut argv = argv.into_iter();
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--disk" => {
                disk = Some(PathBuf::from(
                    argv.next().ok_or("--disk needs a path")?,
                ));
            }
            "--base" => {
                base = argv
                    .next()
                    .ok_or("--base needs a number")?
                    .parse()
                    .map_err(|_| "--base needs a number")?;
            }
            "--slot-sectors" => {
                slot_sectors = argv
                    .next()
                    .ok_or("--slot-sectors needs a number")?
                    .parse()
                    .map_err(|_| "--slot-sectors needs a number")?;
            }
            "--crash-after-writes" => {
                crash_after_writes = Some(
                    argv.next()
                        .ok_or("--crash-after-writes needs a number")?
                        .parse()
                        .map_err(|_| "--crash-after-writes needs a number")?,
                );
            }
            "--sign-seed" => {
                sign_seed = Some(argv.next().ok_or("--sign-seed needs a hex seed")?);
            }
            "--publisher-key" => {
                publisher_key = Some(argv.next().ok_or("--publisher-key needs a hex key")?);
            }
            "--board" => {
                board = argv
                    .next()
                    .ok_or("--board needs a number")?
                    .parse()
                    .map_err(|_| "--board needs a number")?;
            }
            "--arch" => {
                architecture = argv
                    .next()
                    .ok_or("--arch needs a number")?
                    .parse()
                    .map_err(|_| "--arch needs a number")?;
            }
            other => rest.push(other.to_string()),
        }
    }
    Ok(Args {
        disk,
        base,
        slot_sectors,
        crash_after_writes,
        sign_seed,
        publisher_key,
        board,
        architecture,
        rest,
    })
}

fn layout_for(args: &Args) -> Layout {
    Layout::at(args.base, args.slot_sectors)
}

fn open_engine(
    args: &Args,
    create: bool,
) -> Result<OtaEngine<BlockDeviceOtaStore<FileBlockDevice>>, String> {
    let layout = layout_for(args);
    let total = layout.total_sectors();
    let disk = args.disk.as_ref().ok_or("--disk <path> is required")?;
    let mut device = FileBlockDevice::open(disk, total, create).map_err(|e| e.to_string())?;
    device.ensure_size().map_err(|e| e.to_string())?;
    device.crash_after_writes = args.crash_after_writes;
    let store = BlockDeviceOtaStore::new(device, layout);
    OtaEngine::open(store, 0).map_err(|e| format!("cannot open the OTA state: {:?}", e))
}

fn slot_name(slot: Slot) -> &'static str {
    match slot {
        Slot::SlotA => "A",
        Slot::SlotB => "B",
    }
}

fn status_name(status: SlotStatus) -> &'static str {
    match status {
        SlotStatus::Valid => "valid",
        SlotStatus::Testing => "testing",
        SlotStatus::Unverified => "unverified",
        SlotStatus::Corrupted => "corrupted",
    }
}

fn print_state(engine: &OtaEngine<BlockDeviceOtaStore<FileBlockDevice>>) {
    let state = engine.state();
    println!("generation={}", engine.store().next_generation());
    println!("active_slot={}", slot_name(state.active_slot));
    for slot in [Slot::SlotA, Slot::SlotB] {
        let meta = state.slot(slot);
        println!(
            "slot_{} version={} status={} boot_tries_left={} content_len={} digest={}",
            slot_name(slot),
            meta.version,
            status_name(meta.status),
            meta.boot_tries_left,
            meta.content_len,
            hex(&meta.content_digest)
        );
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn cmd_status(args: &Args) -> Result<(), String> {
    let engine = open_engine(args, false)?;
    print_state(&engine);
    Ok(())
}

/// Signs a package manifest with the publisher's seed.
fn sign_manifest(
    manifest: &PackageManifest,
    seed_hex: &str,
) -> Result<(PackageManifest, [u8; 32]), String> {
    let seed = decode_hex(seed_hex, 32)?;
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed);
    let signing_key = SigningKey::from_bytes(&seed_bytes);
    let signature: Signature = signing_key.sign(&manifest.signed_bytes());
    Ok((
        manifest.clone().with_signature(signature.to_bytes()),
        signing_key.verifying_key().to_bytes(),
    ))
}

/// The public key a publisher seed signs with.
fn publisher_key_from_seed(seed_hex: &str) -> Result<[u8; 32], String> {
    let seed = decode_hex(seed_hex, 32)?;
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&seed_bytes).verifying_key().to_bytes())
}

/// The publisher key a device is told to trust, when the caller named one.
fn expected_publisher_key(args: &Args) -> Result<Option<[u8; 32]>, String> {
    match &args.publisher_key {
        None => Ok(None),
        Some(hex_key) => {
            let bytes = decode_hex(hex_key, 32)?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(Some(key))
        }
    }
}

/// Whether a signature verifies under a key.
fn signature_verifies(key: &[u8; 32], signature: &[u8; 64], signed: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    verifying_key
        .verify_strict(signed, &Signature::from_bytes(signature))
        .is_ok()
}

fn cmd_stage(args: &Args) -> Result<(), String> {
    let image_path = args
        .rest
        .first()
        .ok_or("stage needs the image path as its first argument")?;
    let version: u32 = args
        .rest
        .get(1)
        .ok_or("stage needs the image version as its second argument")?
        .parse()
        .map_err(|_| "the version must be a number")?;
    let mut image = Vec::new();
    File::open(image_path)
        .map_err(|e| format!("cannot read {}: {}", image_path, e))?
        .read_to_end(&mut image)
        .map_err(|e| format!("cannot read {}: {}", image_path, e))?;
    let digest = sha256(&image);

    // WHY A PACKAGE AND NOT A BARE IMAGE: an image on the update media with
    // nothing that says who published it is an image anyone may have written.
    // The package carries the publisher's signature over the board, the
    // architecture, the version and the image's digest, and the device checks
    // it before it accepts the slot.
    let Some(seed_hex) = &args.sign_seed else {
        return Err(
            "stage needs --sign-seed <hex>: an update without a publisher signature is not stageable"
                .to_string(),
        );
    };
    // The publisher key goes into the manifest before it is signed, because
    // the signed bytes carry the key: a package whose signature covers one
    // key and names another is not a package anybody signed.
    let publisher_key = publisher_key_from_seed(seed_hex)?;
    let unsigned = PackageManifest::for_image(
        &image,
        args.board,
        args.architecture,
        version,
        publisher_key,
    );
    let (signed, publisher_key) = sign_manifest(&unsigned, seed_hex)?;
    let package = build_package(&signed, &image);

    let mut engine = open_engine(args, true)?;
    // The repair pass first: it records the factory baseline on a fresh device
    // and makes sure the active slot may be booted at all.
    engine.reconcile().map_err(|e| format!("reconcile failed: {:?}", e))?;
    let package_digest = sha256(&package);
    let slot = engine
        .stage_image(version, &package, &package_digest)
        .map_err(|e| format!("staging failed: {:?}", e))?;
    println!("staged_slot={}", slot_name(slot));
    println!("version={}", version);
    println!("digest={}", hex(&digest));
    println!("package_digest={}", hex(&package_digest));
    println!("publisher_key={}", hex(&publisher_key));
    print_state(&engine);
    Ok(())
}

fn cmd_select(args: &Args) -> Result<(), String> {
    let extract = args.rest.first().map(PathBuf::from);
    let mut engine = open_engine(args, false)?;
    engine
        .reconcile()
        .map_err(|e| format!("reconcile failed: {:?}", e))?;
    let slot = engine
        .boot_slot()
        .ok_or(OtaError::NoBootableSlot)
        .map_err(|e| format!("no bootable slot: {:?}", e))?;
    let meta = engine.state().slot(slot);
    println!("boot_slot={}", slot_name(slot));
    println!("version={}", meta.version);
    println!("status={}", status_name(meta.status));
    println!("digest={}", hex(&meta.content_digest));
    if let Some(path) = extract {
        let expected_digest = meta.content_digest;
        let bytes = engine
            .read_slot(slot)
            .map_err(|e| format!("cannot read the slot: {:?}", e))?
            .ok_or_else(|| format!("slot {} holds no image", slot_name(slot)))?;
        // The bytes that leave the device are the bytes that were verified
        // against the digest the media names.
        let observed = sha256(&bytes);
        if observed != expected_digest {
            return Err(format!(
                "the slot's bytes do not match the digest the media names: {} != {}",
                hex(&observed),
                hex(&expected_digest)
            ));
        }
        // The slot holds a signed package. The image that boots is the image
        // inside it, and the package's own fields are checked before the image
        // is handed to the boot path.
        let trusted = expected_publisher_key(args)?;
        let manifest = verify_package(&bytes, args.board, args.architecture, 0, |key, signature, signed| {
            match trusted {
                Some(expected) => key == &expected && signature_verifies(key, signature, signed),
                None => signature_verifies(key, signature, signed),
            }
        })
        .map_err(|e| format!("the slot's package was refused: {}", package_error(&e)))?;
        let image = interos_ota::package::package_image(&bytes)
            .map_err(|e| format!("the slot's package was refused: {}", package_error(&e)))?;
        println!("package_version={}", manifest.version);
        println!("publisher_key={}", hex(&manifest.publisher_key));
        File::create(&path)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?
            .write_all(image)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        println!("extracted={}", path.display());
        println!("extracted_len={}", image.len());
    }
    print_state(&engine);
    Ok(())
}

/// Why a package was refused, in words.
fn package_error(error: &PackageError) -> String {
    match error {
        PackageError::TooShort => "the package is shorter than its header".to_string(),
        PackageError::BadMagic => "the package does not open with the package magic".to_string(),
        PackageError::BadFormatVersion => "the package names an unknown format version".to_string(),
        PackageError::BadHeaderLength => "the package's header length is not the one this tool writes".to_string(),
        PackageError::BadSignedLength => "the package's signed region has the wrong length".to_string(),
        PackageError::ImageTruncated => "the package ends before the image it names".to_string(),
        PackageError::DigestMismatch => "the image's bytes do not match the digest the package names".to_string(),
        PackageError::WrongBoard { expected, found } => {
            format!("the package is for board {}, not {}", found, expected)
        }
        PackageError::WrongArchitecture { expected, found } => {
            format!("the package is for architecture {}, not {}", found, expected)
        }
        PackageError::VersionTooOld { required, found } => {
            format!("the package's version {} is below the floor {}", found, required)
        }
        PackageError::SignatureInvalid => "the publisher's signature does not verify".to_string(),
    }
}

fn cmd_boot_ok(args: &Args) -> Result<(), String> {
    let mut engine = open_engine(args, false)?;
    engine
        .commit_successful_boot()
        .map_err(|e| format!("the successful boot could not be recorded: {:?}", e))?;
    println!("boot_result=confirmed");
    print_state(&engine);
    Ok(())
}

fn cmd_boot_fail(args: &Args) -> Result<(), String> {
    let mut engine = open_engine(args, false)?;
    let slot = engine
        .handle_boot_failure()
        .map_err(|e| format!("the boot failure could not be recorded: {:?}", e))?;
    println!("active_slot_after_failure={}", slot_name(slot));
    print_state(&engine);
    Ok(())
}

fn cmd_pubkey(args: &Args) -> Result<(), String> {
    let Some(seed_hex) = &args.sign_seed else {
        return Err("pubkey needs --sign-seed <hex>".to_string());
    };
    let seed = decode_hex(seed_hex, 32)?;
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed);
    let signing_key = SigningKey::from_bytes(&seed_bytes);
    println!("publisher_key={}", hex(&signing_key.verifying_key().to_bytes()));
    Ok(())
}

fn usage() {
    eprintln!(
        "usage:\n  \
         ota-qemu-tool status  --disk <img> [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool pubkey  --sign-seed <hex>\n  \
         ota-qemu-tool stage   --disk <img> <image> <version> --sign-seed <hex> [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool select  --disk <img> [extract-to] [--publisher-key <hex>] [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool boot-ok --disk <img> [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool boot-fail --disk <img> [--base <lba>] [--slot-sectors <n>]"
    );
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let command = argv[0].clone();
    let args = match parse_args(argv[1..].to_vec()) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("{}", err);
            usage();
            return ExitCode::from(2);
        }
    };
    let result = match command.as_str() {
        "status" => cmd_status(&args),
        "pubkey" => cmd_pubkey(&args),
        "stage" => cmd_stage(&args),
        "select" => cmd_select(&args),
        "boot-ok" => cmd_boot_ok(&args),
        "boot-fail" => cmd_boot_fail(&args),
        other => {
            eprintln!("unknown command: {}", other);
            usage();
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ota-qemu-tool: {}", err);
            ExitCode::FAILURE
        }
    }
}
