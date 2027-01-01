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
//!
//! # The publisher anchor on `package` (fail closed by default)
//!
//! `package` signs with `--sign-seed`, and a package signed by a seed the
//! operator holds is self-signed: the signature says who signed it, not
//! whether any device will trust it. Packaging therefore requires an
//! explicit publisher anchor:
//!
//!   * `--publisher-key <hex>` — the publisher key the package is attributed
//!     to. The tool cross-checks it against the key `--sign-seed` derives and
//!     refuses a mismatch: a package whose signature covers one key and names
//!     another is not a package anybody signed. The output labels the package
//!     `attribution=declared`.
//!   * `--developer-anchor` — the explicit opt-in for a developer/test-signed
//!     package with no declared production publisher. The output labels it
//!     `developer_signed=true` and warns on stderr.
//!   * Neither — the package is REFUSED with guidance. No anchor, no package.
//!
//! The anchor is an attribution, NOT a trust grant: the device decides trust,
//! and only a key the owner installed in the device's update trust registry
//! can admit a package (`kernel/src/ota.rs`, `kernel-aarch64/src/ota.rs`).
//!
//! # The tool's place relative to sealed device commits
//!
//! The device's own OTA commits are sealed (version-2 records, keyed by the
//! device's commit-auth key — `crates/interos-ota`). This tool holds no
//! device key: it writes version-1 (unsealed) records, reports sealed records
//! as `record_auth=sealed` in `status` (the media says so; the host verifies
//! nothing by it), and REFUSES its write paths (`stage`, `select`, `boot-ok`,
//! `boot-fail`) on media the device has sealed — a tool write there would
//! replace the device's authenticated history with records the device refuses.
//! The device remains the authority either way.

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

/// Whether a `--board`/`--arch` pair names the qemu-virt AArch64 device.
///
/// WHY THE GEOMETRY FOLLOWS THE BOARD: the qemu-virt AArch64 board carries its
/// OTA region at the crate's named `qemu_virt_ota_region` geometry, on the one
/// virtio-blk data disk that also carries the kernel-core journal. A caller who
/// names that board should not also have to know the base LBA and slot size —
/// and must not be able to: a geometry the caller carries from somewhere else
/// is a second copy of the numbers, and a disagreement between the two is an
/// update written over the wrong sectors. Explicit `--base`/`--slot-sectors`
/// still win, for geometries that are genuinely per-caller.
fn names_qemu_virt_aarch64(board: u32, architecture: u32) -> bool {
    board == interos_ota::package::BOARD_QEMU_VIRT_AARCH64
        && architecture == interos_ota::package::ARCH_AARCH64
}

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
    /// The post-quantum signing seed, when the package carries a hybrid envelope.
    pq_seed: Option<String>,
    /// Where a built package is written.
    out: Option<PathBuf>,
    /// The explicit developer/test-anchor opt-in for `package`.
    ///
    /// WHY THIS EXISTS AND WHY IT IS AN OPT-IN: `package` signs with
    /// `--sign-seed`, and a package signed by a seed the operator holds is
    /// self-signed — the signature says who signed it, not whether the device
    /// will trust it. Packaging must therefore name a publisher anchor
    /// explicitly: either the publisher key the package is attributed to
    /// (`--publisher-key`, cross-checked against the seed) or the explicit
    /// developer/test-anchor declaration (`--developer-anchor`), which labels
    /// the output as developer-signed. Fail closed by default: no anchor, no
    /// package.
    developer_anchor: bool,
    rest: Vec<String>,
}

/// The publisher anchor a `package` run declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageAnchor {
    /// The operator declared the publisher key the package is attributed to,
    /// and the seed derives exactly that key.
    DeclaredPublisher,
    /// The operator explicitly opted into a developer/test-signed package
    /// with no declared production publisher.
    DeveloperSigned,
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
    let mut base_explicit = false;
    let mut slot_sectors_explicit = false;
    let mut crash_after_writes = None;
    let mut sign_seed = None;
    let mut publisher_key = None;
    let mut board = DEFAULT_BOARD;
    let mut architecture = DEFAULT_ARCHITECTURE;
    let mut pq_seed = None;
    let mut out = None;
    let mut developer_anchor = false;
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
                base_explicit = true;
            }
            "--slot-sectors" => {
                slot_sectors = argv
                    .next()
                    .ok_or("--slot-sectors needs a number")?
                    .parse()
                    .map_err(|_| "--slot-sectors needs a number")?;
                slot_sectors_explicit = true;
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
            "--pq-seed" => {
                pq_seed = Some(argv.next().ok_or("--pq-seed needs a hex seed")?);
            }
            "--out" => {
                out = Some(PathBuf::from(argv.next().ok_or("--out needs a path")?));
            }
            "--developer-anchor" => {
                developer_anchor = true;
            }
            other => rest.push(other.to_string()),
        }
    }
    // The geometry follows the board when the caller named the qemu-virt
    // AArch64 device; each of `--base`/`--slot-sectors` overrides only itself,
    // so a partial override cannot silently keep the x86 default for the other.
    if names_qemu_virt_aarch64(board, architecture) {
        let layout = interos_ota::store::Layout::qemu_virt_ota_region();
        if !base_explicit {
            base = layout.meta_a_lba;
        }
        if !slot_sectors_explicit {
            slot_sectors = layout.slot_payload_sectors;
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
        pq_seed,
        out,
        developer_anchor,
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
    let mut engine = open_engine(args, false)?;
    print_state(&engine);
    // WHY THE STATUS REPORTS PROVENANCE: the host holds no device key and
    // verifies no seal; it reports the publication format the media carries,
    // honestly labeled. `record_auth=sealed` means the media carries a
    // version-2 (the device's own commit format) record — the media says so;
    // the host checked nothing by it. `unsealed` means a version-1 record:
    // unkeyed bytes, no claim of authorship. `none` means no committed
    // record.
    let loaded = engine
        .store_mut()
        .load_with_auth()
        .map_err(|e| format!("cannot load the OTA state: {:?}", e))?;
    let record_auth = match loaded {
        Some(loaded) => match loaded.trust {
            interos_ota::SelectedRecordTrust::Authenticated
            | interos_ota::SelectedRecordTrust::SealedUnverified => "sealed",
            interos_ota::SelectedRecordTrust::Unsealed => "unsealed",
        },
        None => "none",
    };
    println!("record_auth={}", record_auth);
    Ok(())
}

/// Refuses a write path on media the device has sealed.
///
/// WHY THIS EXISTS: the host tool writes version-1 (unsealed) records — it
/// holds no device key and cannot seal. On media the kernel has committed
/// sealed (version-2) records, a tool write would replace the device's own
/// authenticated history with records the device refuses, destroying the
/// sealed state in the process. The tool is the development reference and
/// media writer for media the device has not sealed; on sealed media it
/// refuses and says why. The device remains the authority either way: even
/// without this guard, a device would refuse an unsealed commit over its own
/// sealed history — the guard spares the operator the surprise and the media
/// the clobbering.
fn refuse_write_on_sealed_media(
    engine: &mut OtaEngine<BlockDeviceOtaStore<FileBlockDevice>>,
) -> Result<(), String> {
    let loaded = engine
        .store_mut()
        .load_with_auth()
        .map_err(|e| format!("cannot load the OTA state: {:?}", e))?;
    match loaded {
        Some(loaded)
            if loaded.trust != interos_ota::SelectedRecordTrust::Unsealed =>
        {
            Err(
                "this media holds the device's own sealed (version-2) commits; the host tool \
                 writes unsealed version-1 records and the device refuses them. Operate on \
                 media the device has not sealed, or let the device own its state — the \
                 host tool is the development reference, not the device's authority."
                    .to_string(),
            )
        }
        _ => Ok(()),
    }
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
    refuse_write_on_sealed_media(&mut engine)?;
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
    // WHY THE GUARD IS HERE TOO: `select` runs the repair pass, and the
    // repair pass writes when the state is unhealthy. On sealed media the
    // tool refuses rather than repairing the device's own commits into
    // unsealed ones.
    refuse_write_on_sealed_media(&mut engine)?;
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
        if trusted.is_none() {
            eprintln!("WARNING: no --publisher-key given; this only checks the package is signed by whatever key it names (a self-signed package would also pass). Host reference with NO trust anchor - not an authenticity verdict.");
        }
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
    refuse_write_on_sealed_media(&mut engine)?;
    engine
        .commit_successful_boot()
        .map_err(|e| format!("the successful boot could not be recorded: {:?}", e))?;
    println!("boot_result=confirmed");
    print_state(&engine);
    Ok(())
}

fn cmd_boot_fail(args: &Args) -> Result<(), String> {
    let mut engine = open_engine(args, false)?;
    refuse_write_on_sealed_media(&mut engine)?;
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

/// Builds a signed OTA package file, with an optional hybrid envelope.
///
/// WHY THIS EXISTS: the kernel admits an update package through its own
/// signature policy, and that policy requires a classical **and** a
/// post-quantum signature once the device holds a post-quantum trust root. A
/// package that only the classical side signed is refused, and the only way to
/// observe that refusal on real media is to hand the device a real package
/// that carries a real hybrid envelope.
///
/// WHERE THE ENVELOPE GOES: the kernel looks for the envelope immediately
/// after the package's image bytes (`PACKAGE_IMAGE_OFFSET + image_len`), so
/// the envelope is appended to the package the manifest already described. The
/// envelope's payload digest is `SHA-256(manifest.signed_bytes())`, which is
/// the same binding the kernel verifies.
fn cmd_package(args: &Args) -> Result<(), String> {
    let Some(sign_seed_hex) = &args.sign_seed else {
        return Err("package needs --sign-seed <hex>".to_string());
    };
    let Some(output) = &args.out else {
        return Err("package needs --out <path>".to_string());
    };
    if args.rest.len() < 2 {
        return Err("package needs <image> <version>".to_string());
    }
    let image_path = PathBuf::from(&args.rest[0]);
    let version: u32 = args.rest[1]
        .parse()
        .map_err(|_| "the version must be a number".to_string())?;
    let image = std::fs::read(&image_path)
        .map_err(|e| format!("cannot read {}: {}", image_path.display(), e))?;

    let seed = decode_hex(sign_seed_hex, 32)?;
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed);
    let signing_key = SigningKey::from_bytes(&seed_bytes);

    // WHY THE PUBLISHER ANCHOR IS REQUIRED: this tool signs with a seed the
    // operator holds, so every package it builds is self-signed — the
    // signature says who signed it, not whether any device will trust it.
    // Packaging must therefore name the publisher anchor explicitly, and the
    // name is cross-checked: a package whose signature covers one key and
    // names another is not a package anybody signed. The anchor is an
    // attribution, NOT a trust grant — the device decides trust, and only a
    // key the owner installed in the device's update trust registry can admit
    // a package. Fail closed by default: no anchor, no package.
    let derived_key = signing_key.verifying_key().to_bytes();
    let anchor = match (&args.publisher_key, args.developer_anchor) {
        (Some(hex_key), _) => {
            let declared = decode_hex(hex_key, 32)?;
            if declared != derived_key {
                return Err(
                    "the declared --publisher-key does not match the key --sign-seed derives: \
                     a package whose signature covers one key and names another is not a package \
                     anybody signed. Pass the publisher key this package is attributed to, or \
                     --developer-anchor to build an explicitly developer/test-signed package."
                        .to_string(),
                );
            }
            PackageAnchor::DeclaredPublisher
        }
        (None, true) => PackageAnchor::DeveloperSigned,
        (None, false) => {
            return Err(
                "package needs a publisher anchor: pass --publisher-key <hex> — the publisher \
                 public key this package is attributed to (it must match the key --sign-seed \
                 derives) — or --developer-anchor to build an explicitly developer/test-signed \
                 package. Packaging names a publisher: a self-signed package with no declaration \
                 is how a test key becomes a surprise production key. The device decides trust; \
                 only a key the owner installed in the device's update trust registry can admit \
                 a package."
                    .to_string(),
            )
        }
    };

    let pq_seed = match &args.pq_seed {
        Some(pq_seed_hex) => {
            let bytes = decode_hex(pq_seed_hex, 32)?;
            let mut seed_bytes = [0u8; 32];
            seed_bytes.copy_from_slice(&bytes);
            Some(seed_bytes)
        }
        None => None,
    };

    let built = build_signed_package(&image, args.board, args.architecture, version, &signing_key, pq_seed.as_ref())
        .map_err(|e| format!("the package could not be built: {}", e))?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {}", parent.display(), e))?;
        }
    }
    std::fs::write(output, &built.package)
        .map_err(|e| format!("cannot write {}: {}", output.display(), e))?;

    if let Some(pq_public) = &built.pq_public_key {
        println!("pq_key={}", hex(pq_public));
        println!("pq_key_id={}", hex(&sha256(pq_public)));
    }
    println!("publisher_key={}", hex(&built.publisher_key));
    match anchor {
        PackageAnchor::DeclaredPublisher => {
            println!("attribution=declared");
            println!(
                "trust=device_registry: the device admits this package only if its owner \
                 installed this publisher key as an update trust root"
            );
        }
        PackageAnchor::DeveloperSigned => {
            println!("developer_signed=true");
            eprintln!(
                "WARNING: developer/test-signed package — no production publisher anchor was \
                 declared. The device admits this package only if its owner installed this key \
                 as an update trust root; a developer key is trusted on no device by default."
            );
        }
    }
    println!("package={}", output.display());
    println!("package_bytes={}", built.package.len());
    println!("version={}", version);
    Ok(())
}

/// A built package and the public keys it names.
struct BuiltPackage {
    /// The package bytes, header + image + optional trailing envelope.
    package: Vec<u8>,
    /// The classical publisher key the manifest names.
    publisher_key: [u8; 32],
    /// The post-quantum public key the envelope names, when there is one.
    pq_public_key: Option<Vec<u8>>,
}

/// The hybrid signature envelope's wire format, as this tool writes it.
///
/// WHY IT IS RESTATED HERE RATHER THAN TAKEN FROM `interos-pqc`: that crate's
/// `SignatureEnvelope` is behind its `alloc` feature, because its entries live
/// in a `Vec`. Enabling the feature for this tool would unify it across the
/// workspace, and every application under `apps/` links `interos-std`, which
/// depends on that crate with `default-features = false` precisely so a heap
/// they never asked for is not pulled into their binaries (see the comment in
/// `crates/interos-pqc/Cargo.toml`). Cargo features unify per package, so the
/// tool would have taken the whole platform's heap with it.
///
/// WHY A SECOND COPY IS ACCEPTABLE HERE: this is the writer's side of a wire
/// format the kernel reads, and the kernel is the only party that decides.
/// Every constant below names the line in `crates/interos-pqc/src/envelope.rs`
/// that defines it, and `tests/test_hybrid_envelope_contract.py` parses this
/// file and that one together and refuses the day they disagree. The Python
/// host CLI writes the same envelope (`tools/interos.py`) and the E2E test
/// verifies what this tool produced against it.
mod envelope {
    /// The magic that opens every envelope (`envelope.rs:49`).
    pub const MAGIC: [u8; 4] = *b"IOSQ";
    /// The format version this writer produces (`envelope.rs:52`).
    pub const VERSION: u8 = 1;
    /// The fixed part of the header (`envelope.rs:55`).
    pub const HEADER_LEN: usize = 40;
    /// The domain separator every signature is computed over (`envelope.rs:81`).
    pub const SIGNING_DOMAIN: &[u8] = b"INTEROS-SIG-ENV-V1";
    /// The length of a key identifier (`envelope.rs:64`).
    pub const KEY_ID_LEN: usize = 32;
    /// The length of the payload digest (`envelope.rs:61`).
    pub const DIGEST_LEN: usize = 32;
    /// The most signatures an envelope can carry (`envelope.rs:58`).
    pub const MAX_SIGNATURES: usize = 4;
    /// The largest signature the format allows (`envelope.rs:68`).
    pub const MAX_SIGNATURE_LEN: usize = 8192;
    /// The largest envelope the format allows (`envelope.rs:77`).
    pub const MAX_ENVELOPE_BYTES: usize =
        HEADER_LEN + MAX_SIGNATURES * (2 + KEY_ID_LEN + 2 + MAX_SIGNATURE_LEN);
    /// The algorithm identifier of Ed25519 (`envelope.rs:87`).
    pub const ALGORITHM_ED25519: u16 = 1;
    /// The algorithm identifier of ML-DSA-65 (`envelope.rs:90`).
    pub const ALGORITHM_MLDSA65: u16 = 2;
    /// The byte length of an Ed25519 signature.
    pub const ED25519_SIGNATURE_LEN: usize = 64;
    /// The byte length of an ML-DSA-65 signature.
    pub const MLDSA65_SIGNATURE_LEN: usize = interos_pqc::ML_DSA_65_SIGNATURE_LEN;
}

/// One signature an envelope carries, by its header and its bytes.
type EnvelopeEntry<'a> = (u16, [u8; envelope::KEY_ID_LEN], &'a [u8]);

/// The message every signature in a hybrid envelope is computed over.
///
/// WHAT IT COVERS: the domain separator, the envelope header, and the *header*
/// of every entry -- algorithm, key id and signature length. The signature
/// bytes themselves are not in it, which is what binds the algorithm list and
/// the key list into every signature: removing one or redirecting one at
/// another key invalidates both.
fn envelope_signed_message(payload_digest: &[u8; 32], entries: &[(u16, [u8; 32], u16)]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        envelope::SIGNING_DOMAIN.len() + 1 + envelope::HEADER_LEN + entries.len() * 36,
    );
    message.extend_from_slice(envelope::SIGNING_DOMAIN);
    message.push(0);
    message.extend_from_slice(&envelope::MAGIC);
    message.push(envelope::VERSION);
    message.push(entries.len() as u8);
    message.extend_from_slice(&0u16.to_le_bytes());
    message.extend_from_slice(payload_digest);
    for (algorithm, key_id, signature_len) in entries {
        message.extend_from_slice(&algorithm.to_le_bytes());
        message.extend_from_slice(key_id);
        message.extend_from_slice(&signature_len.to_le_bytes());
    }
    message
}

/// Writes the envelope: its header, then each entry's header and signature.
///
/// WHY THIS REFUSES INSTEAD OF TRUNCATING: the algorithm count and every
/// signature length are fixed-width fields, so an entry that does not fit
/// would have had its length truncated by the cast and been written out as
/// an envelope that means something else. The kernel is the only party that
/// decides, so a writer that cannot express the envelope must refuse.
fn write_envelope(
    out: &mut Vec<u8>,
    payload_digest: &[u8; 32],
    entries: &[EnvelopeEntry<'_>],
) -> Result<(), String> {
    if entries.is_empty() || entries.len() > envelope::MAX_SIGNATURES {
        return Err(format!(
            "an envelope carries one to {} signatures, not {}",
            envelope::MAX_SIGNATURES,
            entries.len()
        ));
    }
    let mut total = envelope::HEADER_LEN;
    for (_, _, signature) in entries {
        if signature.is_empty() || signature.len() > envelope::MAX_SIGNATURE_LEN {
            return Err(format!(
                "a signature of {} bytes is outside the format's 1..={} byte range",
                signature.len(),
                envelope::MAX_SIGNATURE_LEN
            ));
        }
        total += 2 + envelope::KEY_ID_LEN + 2 + signature.len();
    }
    if total > envelope::MAX_ENVELOPE_BYTES {
        return Err(format!(
            "an envelope of {} bytes is past the format's {} byte ceiling",
            total,
            envelope::MAX_ENVELOPE_BYTES
        ));
    }
    out.extend_from_slice(&envelope::MAGIC);
    out.push(envelope::VERSION);
    out.push(entries.len() as u8);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(payload_digest);
    for (algorithm, key_id, signature) in entries {
        out.extend_from_slice(&algorithm.to_le_bytes());
        out.extend_from_slice(key_id);
        out.extend_from_slice(&(signature.len() as u16).to_le_bytes());
        out.extend_from_slice(signature);
    }
    Ok(())
}

/// Builds a signed OTA package, with a hybrid envelope when a post-quantum
/// seed is given.
///
/// WHY THE ENVELOPE IS APPENDED AND NOT EMBEDDED: the kernel looks for the
/// envelope immediately after the package's image bytes
/// (`PACKAGE_IMAGE_OFFSET + image_len`), so that is where the envelope
/// goes. The envelope's payload digest is `SHA-256(manifest.signed_bytes())`,
/// which is the same binding the kernel verifies.
///
/// WHY THE ENVELOPE IS SIGNED OVER ITS OWN LENGTHS: the envelope's signed
/// message includes each entry's signature length, so the signer and the
/// verifier agree on which bytes each signature covers. The entries are
/// therefore created with their final lengths before the message is computed.
fn build_signed_package(
    image: &[u8],
    board: u32,
    architecture: u32,
    version: u32,
    signing_key: &SigningKey,
    pq_seed: Option<&[u8; 32]>,
) -> Result<BuiltPackage, String> {
    let publisher_key: [u8; 32] = signing_key.verifying_key().to_bytes();

    let mut manifest = PackageManifest::for_image(image, board, architecture, version, publisher_key);
    let signature = signing_key.sign(&manifest.signed_bytes());
    manifest = manifest.with_signature(signature.to_bytes());

    let mut package = build_package(&manifest, image);
    let mut pq_public_key = None;

    if let Some(seed) = pq_seed {
        let (pq_public, pq_secret) = interos_pqc::mldsa::ml_dsa_65_keygen(seed)
            .map_err(|e| format!("the ML-DSA-65 key pair could not be derived: {:?}", e))?;

        // The envelope's key ids are the SHA-256 digest of the public key, in
        // both trust domains, so the id in the envelope and the id the device
        // stores under its trust root are the same name.
        let classical_id: [u8; 32] = sha256(&publisher_key);
        let pq_id: [u8; 32] = sha256(pq_public.as_slice());

        // The envelope's payload digest is the manifest's signed bytes: the
        // same binding the kernel verifies for the `Update` artifact class.
        let payload_digest = sha256(&manifest.signed_bytes());

        // The message is computed before the signature bytes exist, because it
        // carries each entry's signature *length* -- so the signer and the
        // verifier agree on which bytes each signature covers.
        let message = envelope_signed_message(
            &payload_digest,
            &[
                (envelope::ALGORITHM_ED25519, classical_id, envelope::ED25519_SIGNATURE_LEN as u16),
                (
                    envelope::ALGORITHM_MLDSA65,
                    pq_id,
                    envelope::MLDSA65_SIGNATURE_LEN as u16,
                ),
            ],
        );

        let classical_signature = signing_key.sign(&message);
        let pq_signature = interos_pqc::mldsa::ml_dsa_65_sign_deterministic(&pq_secret, &message, &[])
            .map_err(|e| format!("the ML-DSA-65 signature could not be produced: {:?}", e))?;

        write_envelope(
            &mut package,
            &payload_digest,
            &[
                (envelope::ALGORITHM_ED25519, classical_id, &classical_signature.to_bytes()),
                (
                    envelope::ALGORITHM_MLDSA65,
                    pq_id,
                    pq_signature.as_slice(),
                ),
            ],
        )?;
        pq_public_key = Some(pq_public.as_slice().to_vec());
    }

    Ok(BuiltPackage {
        package,
        publisher_key,
        pq_public_key,
    })
}

fn usage() {
    eprintln!(
        "usage:\n  \
         ota-qemu-tool status  --disk <img> [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool pubkey  --sign-seed <hex>\n  \
         ota-qemu-tool package --out <path> <image> <version> --sign-seed <hex> (--publisher-key <hex> | --developer-anchor) [--pq-seed <hex>] [--board <n>] [--arch <n>]\n  \
         ota-qemu-tool stage   --disk <img> <image> <version> --sign-seed <hex> [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool select  --disk <img> [extract-to] [--publisher-key <hex>] [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool boot-ok --disk <img> [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool boot-fail --disk <img> [--board <n>] [--arch <n>] [--base <lba>] [--slot-sectors <n>]\n\
         \n\
         --board 2 --arch 2 names the qemu-virt AArch64 device; with no explicit\n\
         --base/--slot-sectors the region geometry comes from the crate's named\n\
         qemu_virt_ota_region (base LBA 40960, 16 MiB slots) on that device's data disk."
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
        "package" => cmd_package(&args),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        (0..8192u32).map(|i| (i % 251) as u8).collect()
    }

    /// The qemu-virt AArch64 board derives the crate's named region geometry,
    /// explicit arguments win, and the x86 board keeps the x86 defaults.
    #[test]
    fn the_qemu_virt_board_derives_the_crate_s_named_geometry() {
        let args = parse_args(vec![
            "--disk".to_string(),
            "d.img".to_string(),
            "--board".to_string(),
            "2".to_string(),
            "--arch".to_string(),
            "2".to_string(),
        ])
        .expect("the qemu-virt arguments parse");
        assert_eq!(
            layout_for(&args),
            interos_ota::store::Layout::qemu_virt_ota_region(),
            "the qemu-virt board must derive the crate's named geometry"
        );

        // Explicit geometry wins over the derivation; overriding only one of
        // the two keeps the derived value for the other.
        let args = parse_args(vec![
            "--disk".to_string(),
            "d.img".to_string(),
            "--board".to_string(),
            "2".to_string(),
            "--arch".to_string(),
            "2".to_string(),
            "--base".to_string(),
            "2048".to_string(),
        ])
        .expect("the partial override parses");
        assert_eq!(args.base, 2048);
        assert_eq!(
            args.slot_sectors,
            interos_ota::store::Layout::qemu_virt_ota_region().slot_payload_sectors
        );

        let mut argv = vec![
            "--disk".to_string(),
            "d.img".to_string(),
            "--board".to_string(),
            "2".to_string(),
            "--arch".to_string(),
            "2".to_string(),
            "--base".to_string(),
            "2048".to_string(),
        ];
        argv.push("--slot-sectors".to_string());
        argv.push("64".to_string());
        let args = parse_args(argv).expect("the explicit arguments parse");
        assert_eq!(args.base, 2048);
        assert_eq!(args.slot_sectors, 64);

        // The x86 board keeps the x86 defaults.
        let args = parse_args(vec!["--disk".to_string(), "d.img".to_string()])
            .expect("the default arguments parse");
        assert_eq!(args.base, interos_ota::store::X86_PHONE_OTA_BASE_LBA);
        assert_eq!(
            args.slot_sectors,
            interos_ota::store::X86_PHONE_OTA_SLOT_SECTORS
        );
    }

    /// Reads an envelope's header fields and its entries back out of bytes.
    ///
    /// WHY THE TEST PARSES THE ENVELOPE ITSELF: the crate that owns the format
    /// keeps its `SignatureEnvelope` behind an `alloc` feature this tool cannot
    /// enable (see the module comment), so the tool's cases read the wire
    /// format directly. That is also the stronger check: a case that used the
    /// crate's own parser could agree with a writer that both produced the same
    /// wrong bytes; one that walks every field as the kernel does cannot.
    fn read_envelope(bytes: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>, Vec<u8>)>) {
        assert!(bytes.len() > envelope::HEADER_LEN, "the envelope has a header");
        assert_eq!(&bytes[..4], &envelope::MAGIC, "the magic");
        assert_eq!(bytes[4], envelope::VERSION, "the version");
        assert_eq!(bytes[6..8], [0, 0], "no flags");
        let payload_digest = bytes[8..envelope::HEADER_LEN].to_vec();
        let mut entries = Vec::new();
        let mut cursor = envelope::HEADER_LEN;
        let count = bytes[5] as usize;
        for _ in 0..count {
            let algorithm = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
            cursor += 2;
            let key_id = bytes[cursor..cursor + envelope::KEY_ID_LEN].to_vec();
            cursor += envelope::KEY_ID_LEN;
            let signature_len = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;
            let signature = bytes[cursor..cursor + signature_len].to_vec();
            cursor += signature_len;
            entries.push((algorithm, key_id, signature));
        }
        assert_eq!(cursor, bytes.len(), "the envelope ends with its last signature");
        (payload_digest, entries)
    }

    #[test]
    fn a_classical_package_carries_no_envelope() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let built = build_signed_package(&image(), 2, 1, 9, &signing_key, None).expect("built");
        let manifest = PackageManifest::decode(&built.package).expect("the manifest decodes");
        assert_eq!(manifest.version, 9);
        assert_eq!(manifest.publisher_key, built.publisher_key);
        assert!(built.pq_public_key.is_none());
        // The package ends exactly at the end of the image: with no envelope
        // there is nothing after the bytes the manifest describes.
        assert_eq!(
            built.package.len(),
            interos_ota::package::PACKAGE_IMAGE_OFFSET + manifest.image_len as usize
        );
    }

    #[test]
    fn a_hybrid_package_carries_an_envelope_the_device_policy_can_check() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let pq_seed = [3u8; 32];
        let built =
            build_signed_package(&image(), 2, 1, 11, &signing_key, Some(&pq_seed)).expect("built");

        let manifest = PackageManifest::decode(&built.package).expect("the manifest decodes");
        let image_end =
            interos_ota::package::PACKAGE_IMAGE_OFFSET + manifest.image_len as usize;
        let trailing = &built.package[image_end..];
        assert!(!trailing.is_empty(), "the hybrid package must carry an envelope");

        let (payload_digest, entries) = read_envelope(trailing);
        assert_eq!(entries.len(), 2, "the hybrid envelope carries both signatures");

        // The envelope's payload digest must be the digest of the manifest's
        // signed bytes, because that is what the kernel binds the envelope to.
        assert_eq!(payload_digest, sha256(&manifest.signed_bytes()));

        let classical = entries
            .iter()
            .find(|(algorithm, _, _)| *algorithm == envelope::ALGORITHM_ED25519)
            .expect("the classical entry");
        let pq = entries
            .iter()
            .find(|(algorithm, _, _)| *algorithm == envelope::ALGORITHM_MLDSA65)
            .expect("the post-quantum entry");

        // The envelope must name the publisher the manifest names.
        assert_eq!(classical.1, sha256(&built.publisher_key));
        assert_eq!(classical.1, sha256(&manifest.publisher_key));

        // The post-quantum entry must name the key the device will install as
        // its trust root.
        let pq_public = built.pq_public_key.expect("the post-quantum key");
        assert_eq!(pq.1, sha256(&pq_public));
        assert_eq!(classical.2.len(), envelope::ED25519_SIGNATURE_LEN);
        assert_eq!(pq.2.len(), envelope::MLDSA65_SIGNATURE_LEN);

        // Both signatures must verify over the envelope's own signed message,
        // recomputed here from the lengths the writer used.
        let classical_key_id: [u8; envelope::KEY_ID_LEN] =
            classical.1.as_slice().try_into().expect("the key id");
        let pq_key_id: [u8; envelope::KEY_ID_LEN] =
            pq.1.as_slice().try_into().expect("the key id");
        let payload_digest_array: [u8; 32] =
            payload_digest.as_slice().try_into().expect("the digest");
        let message = envelope_signed_message(
            &payload_digest_array,
            &[
                (
                    envelope::ALGORITHM_ED25519,
                    classical_key_id,
                    envelope::ED25519_SIGNATURE_LEN as u16,
                ),
                (
                    envelope::ALGORITHM_MLDSA65,
                    pq_key_id,
                    envelope::MLDSA65_SIGNATURE_LEN as u16,
                ),
            ],
        );
        let verifying = VerifyingKey::from_bytes(&built.publisher_key).expect("the publisher key");
        let classical_sig: [u8; 64] = classical.2.as_slice().try_into().expect("64 bytes");
        assert!(verifying
            .verify_strict(&message, &Signature::from_bytes(&classical_sig))
            .is_ok());

        let pq_key =
            interos_pqc::mldsa::PublicKey::<{ interos_pqc::ML_DSA_65_PUBLIC_KEY_LEN }>::from_bytes(
                <[u8; interos_pqc::ML_DSA_65_PUBLIC_KEY_LEN]>::try_from(pq_public.as_slice())
                    .expect("the key length"),
            );
        assert!(interos_pqc::mldsa::ml_dsa_65_verify(&pq_key, &message, &[], &pq.2));
    }

    /// The publisher anchor gate on `package`: no anchor is refused with
    /// guidance; a declared publisher key that matches the seed packages with
    /// `attribution=declared`; a mismatched declaration is refused; the
    /// explicit developer anchor packages with `developer_signed=true`.
    #[test]
    fn packaging_requires_an_explicit_publisher_anchor() {
        let dir = std::env::temp_dir().join("ota_qemu_tool_anchor_gate");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let image = dir.join("anchor_gate_image.bin");
        std::fs::write(&image, b"anchor gate test image").expect("write image");
        let out = dir.join("anchor_gate.iota");
        let seed_hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0";
        let seed: [u8; 32] = {
            let bytes = decode_hex(seed_hex, 32).expect("seed hex");
            bytes.try_into().expect("32 bytes")
        };
        let publisher_hex = hex(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());

        let base_args = || {
            vec![
                "--out".to_string(),
                out.to_str().unwrap().to_string(),
                "--sign-seed".to_string(),
                seed_hex.to_string(),
                image.to_str().unwrap().to_string(),
                "2".to_string(),
            ]
        };

        // No anchor: refused, with guidance that names both ways forward.
        let args = parse_args(base_args()).expect("parse");
        let err = cmd_package(&args).expect_err("no anchor must be refused");
        assert!(
            err.contains("publisher anchor") && err.contains("--developer-anchor"),
            "the refusal must carry guidance: {err}",
        );

        // The declared publisher key matches the seed: the package builds and
        // is labeled as attributed to the declared publisher.
        let mut argv = base_args();
        argv.push("--publisher-key".to_string());
        argv.push(publisher_hex.clone());
        let args = parse_args(argv).expect("parse");
        cmd_package(&args).expect("the declared anchor must package");

        // A declaration that does not match the seed: refused — a package
        // whose signature covers one key and names another is not signed by
        // anybody.
        let mut argv = base_args();
        argv.push("--publisher-key".to_string());
        argv.push(hex(&[0xEEu8; 32]));
        let args = parse_args(argv).expect("parse");
        let err = cmd_package(&args).expect_err("a mismatched declaration must be refused");
        assert!(
            err.contains("does not match the key"),
            "the mismatch refusal must say why: {err}",
        );

        // The explicit developer anchor: the package builds, labeled.
        let mut argv = base_args();
        argv.push("--developer-anchor".to_string());
        let args = parse_args(argv).expect("parse");
        cmd_package(&args).expect("the developer anchor must package");
        assert!(out.exists());

        std::fs::remove_dir_all(&dir).ok();
    }
}
