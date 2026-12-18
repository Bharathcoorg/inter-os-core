// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use core::hint::black_box;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{compiler_fence, Ordering};

/// A value whose contents can be wiped without relying on ordinary stores.
///
/// Implementing this recursively for slices also covers the fixed-size
/// polynomial vectors used by ML-KEM and ML-DSA. Each scalar write is volatile;
/// the fence and `black_box` keep the wipe observable to the compiler.
pub(crate) trait Zeroize {
    fn zeroize(&mut self);
}

macro_rules! impl_zeroize_scalar {
    ($($type:ty),+ $(,)?) => {
        $(
            impl Zeroize for $type {
                fn zeroize(&mut self) {
                    unsafe {
                        core::ptr::write_volatile(self, 0);
                    }
                }
            }
        )+
    };
}

impl_zeroize_scalar!(u8, i16, i32, u32, u64);

impl<T: Zeroize> Zeroize for [T] {
    fn zeroize(&mut self) {
        for element in self.iter_mut() {
            element.zeroize();
        }
        compiler_fence(Ordering::SeqCst);
        black_box(self.as_mut_ptr());
    }
}

impl<T: Zeroize, const N: usize> Zeroize for [T; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

/// Owns secret working state and wipes it on every scope exit, including early
/// returns and errors. There is deliberately no `clone` or `into_inner`: a
/// secret must not silently acquire another owner that outlives the wipe.
pub(crate) struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    pub(crate) const fn new(value: T) -> Self {
        Zeroizing(value)
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[inline(never)]
pub(crate) fn zeroize_bytes(buffer: &mut [u8]) {
    buffer.zeroize();
}

#[inline(never)]
pub(crate) fn zeroize_i16(buffer: &mut [i16]) {
    buffer.zeroize();
}

#[inline(never)]
pub(crate) fn zeroize_u64(buffer: &mut [u64]) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicBool;

    // WHY a static and not a shared handle: the crate is `#![no_std]` and its
    // `alloc` feature is off by default -- deliberately, because the kernel's
    // feature unification would otherwise drag the allocator into every app
    // that links this crate. So there is no reference-counted pointer to hand
    // a second handle through. A static atomic is enough for what the case
    // needs: only this module's cases touch it, and each one sets it before
    // it reads it.
    static WIPED: AtomicBool = AtomicBool::new(false);

    struct Spy;

    impl Zeroize for Spy {
        fn zeroize(&mut self) {
            WIPED.store(true, Ordering::SeqCst);
        }
    }

    fn return_early() -> Result<(), ()> {
        let _secret = Zeroizing::new(Spy);
        Err(())
    }

    #[test]
    fn scoped_zeroization_runs_on_return_and_early_error() {
        WIPED.store(false, Ordering::SeqCst);
        {
            let _secret = Zeroizing::new(Spy);
        }
        assert!(
            WIPED.load(Ordering::SeqCst),
            "normal scope exit did not wipe the secret"
        );

        WIPED.store(false, Ordering::SeqCst);
        assert_eq!(return_early(), Err(()));
        assert!(
            WIPED.load(Ordering::SeqCst),
            "early error exit did not wipe the secret"
        );
    }

    #[test]
    fn nested_polynomial_buffers_are_wiped() {
        let mut polynomials = [[0x5a5ai16; 4]; 3];
        polynomials.zeroize();
        assert!(polynomials
            .iter()
            .flatten()
            .all(|coefficient| *coefficient == 0));
    }
}
