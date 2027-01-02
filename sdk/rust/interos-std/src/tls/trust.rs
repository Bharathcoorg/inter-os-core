// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The TLS trust anchors installed on this device, read from the kernel.
//!
//! A chain verifies only against an anchor the operator put on this device. The
//! OS ships none, so a device that never had one installed verifies nothing --
//! this module reads whatever is there, and the caller says honestly what it
//! found. See the kernel's `crypto::tls_trust` for who may install an anchor and
//! where the store lives.
//!
//! WHY the table is `static mut` rather than a value the caller owns:
//! [`crate::tls::DefaultCertVerifier::with_roots`] takes `&'a [&'a [u8]]`, and the
//! verifier a client builds has to outlive the handshake that consumes it. A
//! self-referential struct cannot be returned by value, so the anchor bytes and
//! the borrowed views of them sit in static storage the browser process owns for
//! its whole life -- the same shape `image.rs` uses for its decode scratch buffers.
//!
//! WHY a reload writes the whole table before handing out the views: the views
//! this module returns stay valid across a reload because the buffers they point
//! to are never moved. Reloading replaces the bytes in place, so a client that
//! kept an older view reads the new anchor instead of the one it asked for. The
//! browser therefore reloads immediately before it builds a verifier and holds no
//! view across a reload.

use crate::{tls_trust_count, tls_trust_read, TLS_TRUST_ANCHOR_BYTES, TLS_TRUST_MAX_ANCHORS};

/// One anchor as the kernel handed it over, with the bytes past its end ignored.
#[derive(Clone, Copy)]
struct Slot {
    der: [u8; TLS_TRUST_ANCHOR_BYTES],
    len: usize,
}

const EMPTY_SLOT: Slot = Slot {
    der: [0u8; TLS_TRUST_ANCHOR_BYTES],
    len: 0,
};

const EMPTY_REF: &[u8] = &[];

static mut ANCHOR_SLOTS: [Slot; TLS_TRUST_MAX_ANCHORS] = [EMPTY_SLOT; TLS_TRUST_MAX_ANCHORS];
static mut ANCHOR_VIEWS: [&'static [u8]; TLS_TRUST_MAX_ANCHORS] = [EMPTY_REF; TLS_TRUST_MAX_ANCHORS];

/// Why the store could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The kernel would not answer. Either this process was not granted
    /// `tls.trust.read`, or the image it runs on predates the trust store. The
    /// anchors on the device are unknown, which is not the same as there being
    /// none, so a client must not report an empty store here.
    Refused,
    /// Kernel and userspace disagree about how big the store is: the kernel
    /// named more anchors than this table has slots, or answered with more bytes
    /// than a slot can hold. Reading on would verify against part of the store
    /// and present the missing anchors as if they were absent.
    SizeMismatch,
}

impl ReadError {
    pub const fn message(self) -> &'static str {
        match self {
            ReadError::Refused => "the kernel refused to read the device trust store",
            ReadError::SizeMismatch => "the device trust store is larger than this client can hold",
        }
    }
}

/// Reads every anchor the device holds and returns the table a verifier consumes.
///
/// An empty return value is a real answer: the operator has installed nothing, so
/// no chain can verify on this device. A caller that renders a page should say
/// that in those words rather than blaming the peer's certificate.
///
/// WHY the whole store is read on every call: the operator can install or revoke
/// an anchor from the console at any moment, and a client that cached the store at
/// startup would keep refusing a chain it could verify after that line was typed.
pub fn load() -> Result<&'static [&'static [u8]], ReadError> {
    let count = tls_trust_count().map_err(|_| ReadError::Refused)?;
    if count > TLS_TRUST_MAX_ANCHORS {
        return Err(ReadError::SizeMismatch);
    }

    let slots = unsafe { &mut *core::ptr::addr_of_mut!(ANCHOR_SLOTS) };
    let views = unsafe { &mut *core::ptr::addr_of_mut!(ANCHOR_VIEWS) };

    for position in 0..count {
        let slot = &mut slots[position];
        slot.len = 0;
        let read = tls_trust_read(position, &mut slot.der).map_err(|_| ReadError::Refused)?;
        if read > TLS_TRUST_ANCHOR_BYTES {
            return Err(ReadError::SizeMismatch);
        }
        slot.len = read;
        // The bytes live in static storage that this process never moves, so the
        // view outlives every handshake it is used for. See the module comment.
        views[position] = unsafe { core::slice::from_raw_parts(slot.der.as_ptr(), read) };
    }
    // Slots past the end read as no anchor at all, so a store that shrank since
    // the last load cannot leave an old view behind for a client to trust.
    for position in count..TLS_TRUST_MAX_ANCHORS {
        views[position] = EMPTY_REF;
        slots[position].len = 0;
    }

    let loaded = unsafe { &*core::ptr::addr_of!(ANCHOR_VIEWS) };
    Ok(&loaded[..count])
}

/// Builds a [`crate::tls::DefaultCertVerifier`] backed by a fresh live read of
/// the kernel trust store so console anchor installs/revocations take effect
/// without reboot.
///
/// NOTE: OCSP is out of scope; use `verify_chain_with_crls` with DER CRLs for
/// revocation checking.
pub fn verifier_for_host<'a>(
    hostname: &'a str,
) -> Result<crate::tls::DefaultCertVerifier<'a>, ReadError> {
    let roots = load()?;
    Ok(crate::tls::DefaultCertVerifier::for_host(hostname).with_roots(roots))
}

/// How trustworthy the device clock is for judging a certificate's validity
/// window.
///
/// WHY this is a named state and not a bool: "the clock answered" and "the clock
/// can be vouched for" are different facts, and a screen that showed a verified
/// validity window from a clock the platform cannot attest to would be claiming
/// more than the device knows. The platform truth here is stated plainly in the
/// variants: there is no independently verifiable time source on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockValidity {
    /// The device's clock answered no instant, so a validity window cannot be
    /// judged at all.
    Unavailable,
    /// The device's clock answered an instant, but the platform has no
    /// independently verifiable time source to vouch for it: under QEMU the
    /// CMOS RTC is emulated from the host clock, and the guest cannot tell a
    /// correct host time from a wrong one (the platform's own docs record the
    /// same limitation for the compatibility runtime's instruction-count clock).
    /// A validity window judged against this instant inherits that limitation,
    /// and is never reported as a verified window.
    Synthetic,
}

impl ClockValidity {
    /// The console-ready description of this state.
    pub const fn message(self) -> &'static str {
        match self {
            ClockValidity::Unavailable => "the device's clock answered no instant",
            ClockValidity::Synthetic => {
                "the device's clock answered, but the platform has no independently verifiable time source to vouch for it"
            }
        }
    }
}

/// The revocation-checking state of the path that judged a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlStatus {
    /// No CRL was supplied to the verifier on this path, so revocation is not
    /// checked. OCSP is out of scope for this platform; a caller that wants
    /// revocation checking supplies DER CRLs through `verify_chain_with_crls`.
    NotChecked,
}

impl CrlStatus {
    /// The console-ready description of this state.
    pub const fn message(self) -> &'static str {
        match self {
            CrlStatus::NotChecked => {
                "revocation is not checked on this path (no CRL supplied; OCSP is out of scope)"
            }
        }
    }
}

/// The trust facts a client shows alongside its anchor state: how many anchors
/// the device holds, how trustworthy the clock is that the validity window is
/// judged against, and whether revocation is checked.
///
/// WHY the count is an `Option`: the same discipline [`load`] keeps -- a refused
/// read leaves the device's holdings unknown, which is not the same as zero, and
/// a screen must not fold the two together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustStatus {
    /// The number of anchors the device's trust store holds, or `None` when the
    /// kernel refused the read.
    pub anchor_count: Option<usize>,
    /// The clock-validity state the validity window is judged against.
    pub clock: ClockValidity,
    /// The revocation-checking state of this path.
    pub crl: CrlStatus,
}

/// Reads the device's trust facts for display.
///
/// WHY the anchor count is read through the same syscall the loader uses: it is
/// the one read the client is already granted (`tls.trust.read`), so no new
/// authority is taken and no fetch path changes. WHY the clock is read here:
/// it is the same reading the fetch path makes before it hands the verifier an
/// instant, and a client that could not read the clock has no instant to judge
/// a window with -- which is the honest `Unavailable`, not a guessed window.
///
/// The CRL state is a fact about this path, not a measurement: the plain
/// anchor-verification path supplies no CRL, so it reports `NotChecked` rather
/// than implying revocation was judged.
pub fn status() -> TrustStatus {
    let anchor_count = match tls_trust_count() {
        Ok(count) => Some(count),
        Err(_) => None,
    };
    let clock = match crate::rtc::Reading::now().and_then(|reading| reading.unix_utc()) {
        Some(_instant) => ClockValidity::Synthetic,
        None => ClockValidity::Unavailable,
    };
    TrustStatus {
        anchor_count,
        clock,
        crl: CrlStatus::NotChecked,
    }
}
