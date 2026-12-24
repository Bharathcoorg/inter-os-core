// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Host-side test harness for the AArch64 and RISC-V package registries'
//! boot reconciliation of Staged NativeRapp records.
//!
//! WHY this harness exists: the architecture kernel crates are `#![no_main]`
//! binaries whose `asm!` blocks do not assemble for the host target, so
//! `cargo test` cannot build them and their `#[cfg(test)]` modules never ran.
//! The production sources are included by path below — the same discipline
//! `tests/rust/fdt` uses for the shipped FDT parser — so the reconcile pass,
//! the RAPP parser and the registry's own format tests run on the host against
//! the exact code that boots on the devices.
//!
//! WHAT IS SHIMMED AND WHY: the two kernels reach their platform through two
//! seams the registry/rapp sources reference as `crate::` items — the crypto
//! seam (`crate::crypto`, a thin ed25519-dalek wrapper on both kernels) and
//! the console macro (`crate::kprintln!` on AArch64, `crate::println!` on
//! RISC-V). The shims below reproduce those seams with the same ed25519-dalek
//! backend the kernels pin; every parser, binding, signature and reconciliation
//! decision under test is production code, not a reimplementation. The blob
//! store and the journal are the real shared core crates.
//!
//! WHAT THIS HARNESS DOES NOT COVER: the boot wiring itself
//! (`package::restore_durable_state` calling the pass under the registry-then-
//! store locks) and the on-device journal behaviour. Those need the real
//! kernel; the QEMU boot paths exercise them.

#![allow(dead_code, unused_imports)]

extern crate alloc;

/// Host stand-in for the kernel crypto seam (`crate::crypto` on both kernels).
///
/// The same ed25519-dalek backend the kernels' crypto modules wrap:
/// verification is `verify_strict`, signing the dalek `Signer`. WHY a shim and
/// not the kernels' own crypto.rs: those modules carry the hardware entropy
/// and MMIO surface of each kernel, while the registry/rapp sources only ever
/// touch these four items, which this reproduces exactly.
pub mod crypto {
    /// Why a typed Ed25519 verification was refused (the kernels' enum).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Ed25519VerifyError {
        /// The public key bytes are not a valid Ed25519 point encoding.
        InvalidKey,
        /// The key is valid but the signature does not verify over the message.
        InvalidSignature,
    }

    /// Typed Ed25519 verification over ed25519-dalek (the kernel seam of the
    /// same name and backend).
    pub fn verify_ed25519_signature_checked(
        message: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), Ed25519VerifyError> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let key =
            VerifyingKey::from_bytes(public_key).map_err(|_| Ed25519VerifyError::InvalidKey)?;
        let sig = Signature::from_bytes(signature);
        key.verify_strict(message, &sig)
            .map_err(|_| Ed25519VerifyError::InvalidSignature)
    }

    /// Signs a message with an Ed25519 private key. Only the test builders and
    /// an offline publisher hold such a key; the kernels only ever verify.
    pub fn sign_ed25519_signature(secret_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::{Signer, SigningKey};
        let signing_key = SigningKey::from_bytes(secret_key);
        signing_key.sign(message).to_bytes()
    }

    /// Derives the Ed25519 public key matching a signing key.
    pub fn ed25519_public_key(secret_key: &[u8; 32]) -> [u8; 32] {
        use ed25519_dalek::{SigningKey, VerifyingKey};
        let signing_key = SigningKey::from_bytes(secret_key);
        VerifyingKey::from(&signing_key).to_bytes()
    }
}

/// Host stand-in for the AArch64 kernel's `kprintln!` console macro. The
/// reconcile demotion lines are production output on the device and are
/// dropped here: the host harness has no PL011, and the tests assert registry
/// state, not console lines.
#[macro_export]
macro_rules! kprintln {
    // WHY a parenthesized block: the parentheses force the expansion to be
    // parsed as an expression in every position — a bare block is ambiguous
    // and is rejected in match-arm position, while a semicolon-terminated
    // form is rejected as a statement. The block evaluates to `()` like the
    // real println macros, and format_args! consumes the arguments so no
    // log-only variable reads as unused in the host harness build (that
    // artifact does not occur in the real kernel builds, whose macros
    // consume their arguments).
    ($($arg:tt)*) => ({ let _ = format_args!($($arg)*); })
}

/// Host stand-in for the RISC-V kernel's `println!` console macro (same
/// reasoning as [`kprintln`]).
#[macro_export]
macro_rules! println {
    // WHY a parenthesized block: the parentheses force the expansion to be
    // parsed as an expression in every position — a bare block is ambiguous
    // and is rejected in match-arm position, while a semicolon-terminated
    // form is rejected as a statement. The block evaluates to `()` like the
    // real println macros, and format_args! consumes the arguments so no
    // log-only variable reads as unused in the host harness build (that
    // artifact does not occur in the real kernel builds, whose macros
    // consume their arguments).
    ($($arg:tt)*) => ({ let _ = format_args!($($arg)*); })
}

/// The AArch64 package subsystem sources, included by path so the host tests
/// observe the exact code that runs on the kernel.
pub mod aarch64_pkg {
    /// The journal record capacity the AArch64 package glue advertises
    /// (`kernel-aarch64/src/package.rs` derives the same expression from the
    /// core journal geometry).
    pub const PACKAGE_RECORD_CAPACITY: usize =
        ((interos_kernel_core::storage::SLOT_SECTORS - 1) as usize)
            * interos_kernel_core::storage::SECTOR_SIZE;

    // WHY five `../`: the path resolves against this module's virtual
    // directory (`src/aarch64_pkg/`), one level deeper than the crate root.
    #[path = "../../../../../kernel-aarch64/src/package/rapp.rs"]
    pub mod rapp;
    #[path = "../../../../../kernel-aarch64/src/package/registry.rs"]
    pub mod registry;
}

/// The RISC-V package subsystem sources, included by path (see
/// [`aarch64_pkg`]).
pub mod riscv64_pkg {
    /// The journal record capacity the RISC-V package glue advertises
    /// (`kernel-riscv64/src/package.rs` derives the same expression).
    pub const PACKAGE_RECORD_CAPACITY: usize =
        ((interos_kernel_core::storage::SLOT_SECTORS - 1) as usize)
            * interos_kernel_core::storage::SECTOR_SIZE;

    // WHY five `../`: see the AArch64 tree above.
    #[path = "../../../../../kernel-riscv64/src/package/rapp.rs"]
    pub mod rapp;
    #[path = "../../../../../kernel-riscv64/src/package/registry.rs"]
    pub mod registry;
}
