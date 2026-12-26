// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android Compatibility: kernel-side APK signature admission only
//!
//! Ring-0 keeps exactly one piece of the Android compatibility path: the APK
//! Signing Block verifier ([`signing`]). The package registration and launch
//! admission paths (kernel/src/syscall/mod.rs) and the developer serial
//! transport (kernel/src/serial.rs) call it to bind a publisher identity to a
//! signed artifact before that artifact can enter the persistent registry or
//! spawn a task.
//!
//! It is not a full Android framework/ART port: Ring-0 runs no Android
//! runtime, and the kernel does not execute Dalvik bytecode. The bounded
//! DEX interpreter, the APK/AXML/ARSC parsers, Binder mediation, JNI
//! bridging and the view/draw stack live in the Ring-3 crates
//! `crates/interos-android-format` (pure parsers) and `crates/interos-acr`
//! (unprivileged runtime), served by one ACR service process
//! (`userspace/system-service`: `run_acr` / `run_acr_app_runtime`).
//! The kernel does not provide a separate Ring-3 process per application --
//! there is no second, independent Android process per app; the isolation and
//! capability enforcement that every Android application's execution runs
//! under belong to that single Ring-3 service's process, not to Ring-0.
//!
//! The former Ring-0 submodules (apk, binder, bionic, bridge, dex, draw,
//! framework, inflate, jni, looper, manifest, resources, runtime, vfs, view,
//! window, xml) plus the `AndroidRuntime` container and its `init()`
//! self-test were removed as unreachable dead code (ACR audit finding
//! ACR-05): they were compiled but never called from any kernel path, and
//! each had a live Ring-3 implementation. The previous module doc claimed
//! this module "does not execute Dalvik bytecode itself" while `init()`
//! executed DEX bytecode in Ring-0; that contradiction is resolved by the
//! deletion -- the executor is gone, and the claim above now describes the
//! code that remains.
//!
//! The shared Android runtime crate's re-export and its x86 dependency edge
//! were removed: no x86 kernel path consumed them (`signing` below carries
//! its own `pk_verify`). The crate remains for its real consumer, the
//! AArch64 kernel's sandbox; do not re-add the x86 edge "for parity".
//!
pub mod signing;