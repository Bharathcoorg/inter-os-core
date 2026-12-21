// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Package identifier validation, copied in enforcement from the architecture
//! parser.
//!
//! WHY only this: the blob store must reject unsafe ids before it names a file
//! or writes a journal record, and that rule needs no parser, signatures or
//! policy. The full RAPP parser and its verifier remain architecture-side until
//! their crypto dependencies can move; duplicating the six id rules here keeps
//! the storage layer honest without pulling that surface into the core.

/// The largest accepted package identifier length in bytes.
pub const RAPP_MAX_PACKAGE_ID_LEN: usize = 32;

/// Validates a package identifier for kernel storage, parsing, and path safety.
///
/// Enforces non-empty UTF-8 within `1..=RAPP_MAX_PACKAGE_ID_LEN` bytes,
/// rejecting path separators (`/`, `\`), parent traversal (`..`), and
/// embedded NUL bytes (`\0`).
pub fn is_valid_package_id(package_id: &str) -> bool {
    let bytes = package_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= RAPP_MAX_PACKAGE_ID_LEN
        && !bytes.contains(&0)
        && !package_id.contains('/')
        && !package_id.contains('\\')
        && !package_id.contains("..")
}