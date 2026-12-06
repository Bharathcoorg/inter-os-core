// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};

#[inline(never)]
pub(crate) fn zeroize_bytes(buffer: &mut [u8]) {
    for byte in buffer.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    black_box(buffer.as_mut_ptr());
}

#[inline(never)]
pub(crate) fn zeroize_i16(buffer: &mut [i16]) {
    for element in buffer.iter_mut() {
        unsafe {
            core::ptr::write_volatile(element, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    black_box(buffer.as_mut_ptr());
}

#[inline(never)]
pub(crate) fn zeroize_u64(buffer: &mut [u64]) {
    for element in buffer.iter_mut() {
        unsafe {
            core::ptr::write_volatile(element, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    black_box(buffer.as_mut_ptr());
}
