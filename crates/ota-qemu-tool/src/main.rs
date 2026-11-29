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
//!                   media and select it for a trial boot.
//!   * `select`   -- run the boot-time repair pass and report (and optionally
//!                   extract) the slot the device must boot, verifying the
//!                   slot's bytes against the digest the media names.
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

use interos_ota::engine::OtaEngine;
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
    disk: PathBuf,
    base: u32,
    slot_sectors: u32,
    crash_after_writes: Option<u64>,
    rest: Vec<String>,
}

fn parse_args(argv: Vec<String>) -> Result<Args, String> {
    let mut disk = None;
    let mut base = DEFAULT_BASE_LBA;
    let mut slot_sectors = DEFAULT_SLOT_SECTORS;
    let mut crash_after_writes = None;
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
            other => rest.push(other.to_string()),
        }
    }
    let disk = disk.ok_or("--disk <path> is required")?;
    Ok(Args {
        disk,
        base,
        slot_sectors,
        crash_after_writes,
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
    let mut device = FileBlockDevice::open(&args.disk, total, create).map_err(|e| e.to_string())?;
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
    let mut engine = open_engine(args, true)?;
    // The repair pass first: it records the factory baseline on a fresh device
    // and makes sure the active slot may be booted at all.
    engine.reconcile().map_err(|e| format!("reconcile failed: {:?}", e))?;
    let slot = engine
        .stage_image(version, &image, &digest)
        .map_err(|e| format!("staging failed: {:?}", e))?;
    println!("staged_slot={}", slot_name(slot));
    println!("version={}", version);
    println!("digest={}", hex(&digest));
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
        File::create(&path)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?
            .write_all(&bytes)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        println!("extracted={}", path.display());
        println!("extracted_len={}", bytes.len());
    }
    print_state(&engine);
    Ok(())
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

fn usage() {
    eprintln!(
        "usage:\n  \
         ota-qemu-tool status  --disk <img> [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool stage   --disk <img> <image> <version> [--base <lba>] [--slot-sectors <n>]\n  \
         ota-qemu-tool select  --disk <img> [extract-to] [--base <lba>] [--slot-sectors <n>]\n  \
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
